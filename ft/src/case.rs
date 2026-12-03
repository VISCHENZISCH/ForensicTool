//! L'affaire : un fichier SQLite (`<ID>.ftcase`) qui porte preuves, constats, indicateurs,
//! chronologie, jobs et un journal d'audit chaîné (chaque ligne scelle la précédente).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::evidence::Hashed;
use crate::module::RunOutput;
use crate::util::now;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS roots(path TEXT PRIMARY KEY, added_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, root TEXT NOT NULL, size INTEGER NOT NULL,
  sha256 TEXT NOT NULL, md5 TEXT NOT NULL, hashed_at TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'intacte', verified_at TEXT);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, module TEXT NOT NULL, options TEXT NOT NULL, status TEXT NOT NULL,
  started_at TEXT NOT NULL, finished_at TEXT, error TEXT, findings INTEGER NOT NULL DEFAULT 0, extra TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, job INTEGER NOT NULL, module TEXT NOT NULL, type TEXT NOT NULL, file TEXT NOT NULL,
  severity TEXT NOT NULL, alerts INTEGER NOT NULL, digest TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS iocs(kind TEXT NOT NULL, value TEXT NOT NULL, sources TEXT NOT NULL, job INTEGER NOT NULL,
  PRIMARY KEY(kind, value));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, event_type TEXT NOT NULL,
  description TEXT NOT NULL, job INTEGER NOT NULL, UNIQUE(ts, source, description));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, user TEXT NOT NULL, command TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_ajout_seul_u BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit en ajout seul'); END;
CREATE TRIGGER IF NOT EXISTS audit_ajout_seul_d BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit en ajout seul'); END;
";

pub type Res<T> = Result<T, String>;

fn e(err: rusqlite::Error) -> String {
    format!("base de l'affaire : {err}")
}

pub fn connect(path: &Path) -> Res<Connection> {
    let conn = Connection::open(path).map_err(e)?;
    conn.busy_timeout(Duration::from_secs(30)).map_err(e)?;
    conn.execute_batch(SCHEMA).map_err(e)?;
    Ok(conn)
}

pub struct Case {
    pub id: String,
    pub path: PathBuf,
    pub conn: Connection,
}

/// Identifiant d'affaire sûr comme nom de fichier (pas de « / », pas de « .. »).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && !id.starts_with('.')
}

impl Case {
    pub fn file(dir: &Path, id: &str) -> PathBuf {
        dir.join(format!("{id}.ftcase"))
    }

    pub fn create(dir: &Path, id: &str, examiner: &str, organization: &str) -> Res<Case> {
        if !valid_id(id) {
            return Err(format!("identifiant d'affaire invalide : {id} (lettres, chiffres, - _ . seulement)"));
        }
        std::fs::create_dir_all(dir).map_err(|err| err.to_string())?;
        let path = Self::file(dir, id);
        if path.exists() {
            return Err(format!("l'affaire {id} existe déjà : case open {id}"));
        }
        let conn = connect(&path)?;
        for (k, v) in [("case_id", id), ("examiner", examiner), ("organization", organization), ("opened_at", &now()), ("tool", crate::TOOL)] {
            set_meta(&conn, k, v)?;
        }
        Ok(Case { id: id.to_string(), path, conn })
    }

    pub fn open(dir: &Path, id: &str) -> Res<Case> {
        let path = Self::file(dir, id);
        if !valid_id(id) || !path.exists() {
            return Err(format!("affaire introuvable : {id}"));
        }
        Ok(Case { id: id.to_string(), conn: connect(&path)?, path })
    }

    pub fn export_dir(&self) -> PathBuf {
        self.path.with_extension("exports")
    }
}

pub fn list_cases(dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|f| f.file_name().to_str().and_then(|n| n.strip_suffix(".ftcase")).map(str::to_string))
        .collect();
    ids.sort();
    ids
}

pub fn meta(conn: &Connection, key: &str) -> String {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional().ok().flatten().unwrap_or_default()
}

pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Res<()> {
    conn.execute("INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![key, value])
        .map_err(e)?;
    Ok(())
}

// ---------- Audit : chaîne d'empreintes, en ajout seul ----------

fn seal(prev: &str, ts: &str, user: &str, command: &str) -> String {
    let mut h = Sha256::new();
    for part in [prev, ts, user, command] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    format!("{:x}", h.finalize())
}

pub fn audit(conn: &Connection, user: &str, command: &str) -> Res<()> {
    let prev: String = conn
        .query_row("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
        .optional()
        .map_err(e)?
        .unwrap_or_else(|| "0".repeat(64));
    let ts = now();
    let hash = seal(&prev, &ts, user, command);
    conn.execute("INSERT INTO audit(ts, user, command, prev, hash) VALUES(?1, ?2, ?3, ?4, ?5)", params![ts, user, command, prev, hash])
        .map_err(e)?;
    Ok(())
}

type AuditRow = (i64, String, String, String, String, String);

/// Nombre de lignes vérifiées, ou l'identifiant de la première ligne altérée.
pub fn verify_audit(conn: &Connection) -> Res<Result<usize, i64>> {
    let mut stmt = conn.prepare("SELECT id, ts, user, command, prev, hash FROM audit ORDER BY id").map_err(e)?;
    let rows = stmt
        .query_map([], |r| -> rusqlite::Result<AuditRow> { Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)) })
        .map_err(e)?;
    let mut expected_prev = "0".repeat(64);
    let mut count = 0;
    for row in rows {
        let (id, ts, user, command, prev, hash) = row.map_err(e)?;
        if prev != expected_prev || seal(&prev, &ts, &user, &command) != hash {
            return Ok(Err(id));
        }
        expected_prev = hash;
        count += 1;
    }
    Ok(Ok(count))
}

// ---------- Preuves ----------

#[derive(Debug, Clone)]
pub struct Evidence {
    pub id: i64,
    pub path: String,
    pub size: i64,
    pub sha256: String,
    pub md5: String,
    pub hashed_at: String,
    pub tags: String,
    pub status: String,
}

/// Enregistre une preuve ; `false` si elle l'était déjà (son empreinte d'origine est gardée).
pub fn add_evidence(conn: &Connection, h: &Hashed, root: &str, tags: &str) -> Res<bool> {
    let n = conn
        .execute(
            "INSERT OR IGNORE INTO evidence(path, root, size, sha256, md5, hashed_at, tags) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![h.path.to_string_lossy(), root, h.size as i64, h.sha256, h.md5, h.hashed_at, tags],
        )
        .map_err(e)?;
    conn.execute("INSERT OR IGNORE INTO roots(path, added_at) VALUES(?1, ?2)", params![root, now()]).map_err(e)?;
    Ok(n == 1)
}

fn row_evidence(r: &rusqlite::Row) -> rusqlite::Result<Evidence> {
    Ok(Evidence {
        id: r.get(0)?,
        path: r.get(1)?,
        size: r.get(2)?,
        sha256: r.get(3)?,
        md5: r.get(4)?,
        hashed_at: r.get(5)?,
        tags: r.get(6)?,
        status: r.get(7)?,
    })
}

pub fn all_evidence(conn: &Connection) -> Res<Vec<Evidence>> {
    let mut stmt = conn.prepare("SELECT id, path, size, sha256, md5, hashed_at, tags, status FROM evidence ORDER BY id").map_err(e)?;
    let rows = stmt.query_map([], row_evidence).map_err(e)?.collect::<Result<Vec<_>, _>>().map_err(e)?;
    Ok(rows)
}

/// Sélection de preuves : `all`, `tag:dc01`, `3`, `1,4-7`, ou un préfixe de chemin.
pub fn select(conn: &Connection, selector: &str) -> Res<Vec<Evidence>> {
    let all = all_evidence(conn)?;
    let sel = selector.trim();
    if sel.is_empty() || sel == "all" {
        return Ok(all);
    }
    if let Some(tag) = sel.strip_prefix("tag:") {
        return Ok(all.into_iter().filter(|ev| ev.tags.split(',').any(|t| t == tag)).collect());
    }
    if sel.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '-') {
        let mut ids = Vec::new();
        for part in sel.split(',').filter(|p| !p.is_empty()) {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            let (a, b): (i64, i64) = (a.parse().map_err(|_| format!("sélection invalide : {part}"))?, b.parse().map_err(|_| format!("sélection invalide : {part}"))?);
            ids.extend(a..=b);
        }
        return Ok(all.into_iter().filter(|ev| ids.contains(&ev.id)).collect());
    }
    let prefix = std::fs::canonicalize(sel).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| sel.to_string());
    Ok(all.into_iter().filter(|ev| ev.path.starts_with(&prefix)).collect())
}

pub fn roots(conn: &Connection) -> Res<Vec<String>> {
    let mut stmt = conn.prepare("SELECT path FROM roots ORDER BY path").map_err(e)?;
    let rows = stmt.query_map([], |r| r.get(0)).map_err(e)?.collect::<Result<Vec<_>, _>>().map_err(e)?;
    Ok(rows)
}

pub fn tag(conn: &Connection, ids: &[i64], tag: &str) -> Res<usize> {
    let mut n = 0;
    for id in ids {
        n += conn
            .execute(
                "UPDATE evidence SET tags = CASE WHEN tags = '' THEN ?1 WHEN (',' || tags || ',') LIKE ('%,' || ?1 || ',%') THEN tags ELSE tags || ',' || ?1 END WHERE id = ?2",
                params![tag, id],
            )
            .map_err(e)?;
    }
    Ok(n)
}

pub fn set_status(conn: &Connection, id: i64, status: &str) -> Res<()> {
    conn.execute("UPDATE evidence SET status = ?1, verified_at = ?2 WHERE id = ?3", params![status, now(), id]).map_err(e)?;
    Ok(())
}

// ---------- Jobs et résultats ----------

pub fn start_job(conn: &Connection, module: &str, options: &Value) -> Res<i64> {
    conn.execute("INSERT INTO jobs(module, options, status, started_at) VALUES(?1, ?2, 'en cours', ?3)", params![module, options.to_string(), now()])
        .map_err(e)?;
    Ok(conn.last_insert_rowid())
}

pub fn finish_job(conn: &Connection, job: i64, status: &str, error: Option<&str>, findings: usize, extra: &Value) -> Res<()> {
    conn.execute(
        "UPDATE jobs SET status = ?1, error = ?2, findings = ?3, finished_at = ?4, extra = ?5 WHERE id = ?6",
        params![status, error, findings as i64, now(), extra.to_string(), job],
    )
    .map_err(e)?;
    Ok(())
}

fn alerts_of(finding: &Value) -> i64 {
    finding["metadata"].as_object().map(|m| m.keys().filter(|k| k.starts_with("[ALERTE]")).count() as i64).unwrap_or(0)
}

/// Range les constats, indicateurs et événements d'un job ; rend le nombre de constats nouveaux.
pub fn store(conn: &Connection, job: i64, module: &str, out: &RunOutput) -> Res<usize> {
    let tx = conn.unchecked_transaction().map_err(e)?;
    let mut fresh = 0;
    for f in &out.findings {
        let kind = f["type"].as_str().unwrap_or("?");
        if kind == "timeline" {
            continue; // la chronologie vit dans la table events, recalculée au rapport
        }
        for ev in f["extra"]["timeline_events"].as_array().into_iter().flatten() {
            let ts = ev["timestamp"].as_str().unwrap_or("");
            if !ts.is_empty() {
                tx.execute(
                    "INSERT OR IGNORE INTO events(ts, source, event_type, description, job) VALUES(?1, ?2, ?3, ?4, ?5)",
                    params![ts, ev["source"].as_str().unwrap_or(""), ev["event_type"].as_str().unwrap_or(""), ev["description"].as_str().unwrap_or(""), job],
                )
                .map_err(e)?;
            }
        }
        let data = f.to_string();
        let digest = format!("{:x}", Sha256::digest(format!("{module}\0{data}").as_bytes()));
        fresh += tx
            .execute(
                "INSERT OR IGNORE INTO findings(job, module, type, file, severity, alerts, digest, data) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![job, module, kind, f["file"].as_str().unwrap_or(""), f["severity"].as_str().unwrap_or("info"), alerts_of(f), digest, data],
            )
            .map_err(e)?;
    }
    for ioc in &out.iocs {
        tx.execute(
            "INSERT INTO iocs(kind, value, sources, job) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(kind, value) DO UPDATE SET sources = excluded.sources WHERE length(excluded.sources) > length(iocs.sources)",
            params![ioc["kind"].as_str().unwrap_or(""), ioc["value"].as_str().unwrap_or(""), ioc["sources"].to_string(), job],
        )
        .map_err(e)?;
    }
    tx.commit().map_err(e)?;
    Ok(fresh)
}

/// Rapport au format ReportModel du paquet Python, reconstruit depuis l'affaire.
pub fn report_json(conn: &Connection) -> Res<Value> {
    let mut stmt = conn.prepare("SELECT data FROM findings WHERE type NOT IN ('correlation', 'timeline') ORDER BY id").map_err(e)?;
    let findings: Vec<Value> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(e)?
        .filter_map(Result::ok)
        .filter_map(|d| serde_json::from_str(&d).ok())
        .collect();
    let (mut skipped, mut notes, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    let mut stmt = conn.prepare("SELECT extra FROM jobs WHERE extra IS NOT NULL ORDER BY id").map_err(e)?;
    for extra in stmt.query_map([], |r| r.get::<_, String>(0)).map_err(e)?.filter_map(Result::ok) {
        let v: Value = serde_json::from_str(&extra).unwrap_or(Value::Null);
        skipped.extend(v["skipped"].as_array().cloned().unwrap_or_default());
        notes.extend(v["notes"].as_array().cloned().unwrap_or_default());
        errors.extend(v["errors"].as_array().cloned().unwrap_or_default());
    }
    let evidence: Vec<Value> = all_evidence(conn)?
        .into_iter()
        .map(|ev| {
            json!({"file": ev.path, "size": ev.size, "sha256": ev.sha256, "md5": ev.md5, "hashed_at": ev.hashed_at,
                   "changed_during_analysis": ev.status == "modifiée"})
        })
        .collect();
    let opt = |k: &str| {
        let v = meta(conn, k);
        if v.is_empty() { Value::Null } else { Value::String(v) }
    };
    Ok(json!({
        "tool": crate::TOOL, "timestamp": now(), "total": findings.len(), "findings": findings,
        "skipped_files": skipped, "scan_notes": notes, "analysis_errors": errors, "evidence": evidence,
        "case_id": opt("case_id"), "examiner": opt("examiner"), "organization": opt("organization"),
        "started_at": opt("opened_at"), "finished_at": now(), "analysis_host": crate::host(),
        "analysis_user": std::env::var("USER").ok(), "command_line": ["ft"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_chain_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "INC-1", "j.dupont", "CERT").unwrap();
        for cmd in ["case new INC-1", "evidence add /p", "run"] {
            audit(&case.conn, "j.dupont", cmd).unwrap();
        }
        assert_eq!(verify_audit(&case.conn).unwrap(), Ok(3));
        // Le déclencheur refuse la modification ; on le retire pour simuler un attaquant
        case.conn.execute_batch("DROP TRIGGER audit_ajout_seul_u; UPDATE audit SET command = 'rien' WHERE id = 2;").unwrap();
        assert_eq!(verify_audit(&case.conn).unwrap(), Err(2));
    }

    #[test]
    fn audit_rows_cannot_be_edited() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "INC-2", "", "").unwrap();
        audit(&case.conn, "a", "x").unwrap();
        assert!(case.conn.execute("DELETE FROM audit", []).is_err());
    }

    #[test]
    fn case_ids_cannot_escape_the_cases_folder() {
        assert!(!valid_id("../etc"));
        assert!(!valid_id("a/b"));
        assert!(valid_id("INC-2026-042"));
    }

    #[test]
    fn selection_by_tag_ids_and_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let case = Case::create(dir.path(), "INC-3", "", "").unwrap();
        for i in 0..5 {
            let h = Hashed { path: PathBuf::from(format!("/p/f{i}")), size: 1, sha256: "a".into(), md5: "b".into(), hashed_at: now() };
            add_evidence(&case.conn, &h, "/p", if i < 2 { "dc01" } else { "" }).unwrap();
        }
        assert_eq!(select(&case.conn, "tag:dc01").unwrap().len(), 2);
        assert_eq!(select(&case.conn, "1,3-5").unwrap().len(), 4);
        assert_eq!(select(&case.conn, "all").unwrap().len(), 5);
    }
}
