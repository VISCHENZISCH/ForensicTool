//! Modules natifs Rust : rapides, sans dépendance Python.

use std::fs::File;
use std::io::Read;
use std::sync::atomic::Ordering;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde_json::{json, Value};

use crate::module::{Module, ModuleInfo, OptSpec, RunCtx, RunOutput};

const CHUNK: usize = 4 << 20;
const MAX_HITS_PER_FILE: usize = 200;

/// Balayage d'indicateurs : cherche une liste d'IOC (IP, domaines, empreintes, chemins,
/// noms de fichiers) dans chaque preuve, octet par octet, insensible à la casse.
pub struct IocSweep {
    info: ModuleInfo,
    options: Vec<OptSpec>,
}

impl IocSweep {
    pub fn new() -> Self {
        IocSweep {
            info: ModuleInfo {
                path: "hunt/ioc_sweep".into(),
                description: "Cherche une liste d'indicateurs dans toutes les preuves (automate Aho-Corasick, une lecture par fichier)".into(),
                mitre: vec![],
                engine: "rust".into(),
                reliability: "élevée (correspondance exacte)".into(),
            },
            options: vec![
                OptSpec::new("EVIDENCE", true, Some("all"), "preuves : all, tag:X, 3,5-7 ou préfixe de chemin"),
                OptSpec::new("IOCS", false, None, "fichier d'indicateurs, un par ligne (# pour commenter)"),
                OptSpec::new("VALUES", false, None, "indicateurs séparés par des virgules"),
                OptSpec::new("MAX_MB", false, Some("1024"), "lecture maximale par preuve, en Mo"),
            ],
        }
    }
}

fn load_iocs(ctx: &RunCtx) -> Result<Vec<String>, String> {
    let mut iocs: Vec<String> = ctx.opt("VALUES").split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
    let file = ctx.opt("IOCS");
    if !file.is_empty() {
        let text = std::fs::read_to_string(file).map_err(|e| format!("IOCS illisible ({file}) : {e}"))?;
        iocs.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string));
    }
    iocs.retain(|i| i.len() >= 4); // trop court : correspondances fortuites partout
    iocs.sort();
    iocs.dedup();
    if iocs.is_empty() {
        return Err("aucun indicateur : set VALUES a,b ou set IOCS fichier.txt (4 caractères minimum)".into());
    }
    Ok(iocs)
}

/// (indicateur, position) trouvés dans un fichier ; le recouvrement entre blocs évite de
/// rater un indicateur coupé en deux, sans jamais charger le fichier entier.
pub fn sweep_file(path: &str, matcher: &AhoCorasick, longest: usize, max_bytes: u64) -> std::io::Result<(Vec<(usize, u64)>, bool)> {
    let mut file = File::open(path)?;
    let overlap = longest.saturating_sub(1);
    let mut buf = vec![0u8; CHUNK + overlap];
    let (mut kept, mut offset, mut read_total) = (0usize, 0u64, 0u64);
    let mut hits = Vec::new();
    loop {
        let n = file.read(&mut buf[kept..])?;
        if n == 0 {
            break;
        }
        read_total += n as u64;
        let len = kept + n;
        for m in matcher.find_overlapping_iter(&buf[..len]) {
            // Une correspondance entièrement dans le recouvrement a déjà été vue au bloc précédent
            if m.end() > kept && hits.len() < MAX_HITS_PER_FILE {
                hits.push((m.pattern().as_usize(), offset + m.start() as u64));
            }
        }
        let keep = overlap.min(len);
        buf.copy_within(len - keep..len, 0);
        offset += (len - keep) as u64;
        kept = keep;
        if read_total >= max_bytes {
            return Ok((hits, true));
        }
    }
    Ok((hits, false))
}

impl Module for IocSweep {
    fn info(&self) -> &ModuleInfo {
        &self.info
    }
    fn options(&self) -> &[OptSpec] {
        &self.options
    }
    fn run(&self, ctx: &RunCtx) -> Result<RunOutput, String> {
        let iocs = load_iocs(ctx)?;
        let matcher = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&iocs)
            .map_err(|e| e.to_string())?;
        let longest = iocs.iter().map(String::len).max().unwrap_or(1);
        let max_bytes = ctx.opt("MAX_MB").parse::<u64>().unwrap_or(1024) << 20;
        let mut out = RunOutput::default();
        let mut seen: std::collections::BTreeMap<usize, Vec<String>> = Default::default();
        for ev in &ctx.evidence {
            if ctx.cancel.load(Ordering::Relaxed) {
                return Err("job annulé".into());
            }
            match sweep_file(&ev.path, &matcher, longest, max_bytes) {
                Ok((hits, truncated)) => {
                    if truncated {
                        out.notes.push(Value::from(format!("{} : lu jusqu'à MAX_MB seulement", ev.path)));
                    }
                    if hits.is_empty() {
                        continue;
                    }
                    let mut counts: std::collections::BTreeMap<usize, usize> = Default::default();
                    for (p, _) in &hits {
                        *counts.entry(*p).or_default() += 1;
                        seen.entry(*p).or_default().push(ev.path.clone());
                    }
                    let summary: Vec<String> = counts.iter().map(|(p, n)| format!("{} ({n})", iocs[*p])).collect();
                    out.findings.push(json!({
                        "type": "ioc_sweep", "file": ev.path, "severity": "élevé",
                        "metadata": {"SHA-256": ev.sha256, "MD5": ev.md5, "[ALERTE] Indicateurs trouvés": summary.join(", ")},
                        "extra": {"hits": hits.iter().map(|(p, off)| json!({"ioc": iocs[*p], "offset": off})).collect::<Vec<_>>()},
                        "incomplete": if truncated { vec!["lecture limitée par MAX_MB"] } else { Vec::<&str>::new() },
                    }));
                }
                Err(e) => out.errors.push(json!({"module": "hunt/ioc_sweep", "file": ev.path, "error": "IOError", "message": e.to_string()})),
            }
        }
        for (p, files) in seen {
            out.iocs.push(json!({"kind": "balayage", "value": iocs[p], "sources": ["hunt/ioc_sweep"], "files": files.len()}));
        }
        out.message = Some(format!("{} preuve(s) balayée(s), {} avec au moins un indicateur", ctx.evidence.len(), out.findings.len()));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indicator_split_across_blocks_is_found_once() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("big.bin");
        let ioc = "203.0.113.42";
        let mut data = vec![b'x'; CHUNK - 5];
        data.extend_from_slice(ioc.as_bytes()); // à cheval sur la frontière des blocs
        data.extend_from_slice(&vec![b'y'; 1000]);
        data.extend_from_slice(b"EVIL.EXE");
        std::fs::write(&f, data).unwrap();
        let pats = [ioc, "evil.exe"];
        let m = AhoCorasickBuilder::new().ascii_case_insensitive(true).build(pats).unwrap();
        let (hits, truncated) = sweep_file(f.to_str().unwrap(), &m, 12, u64::MAX).unwrap();
        assert!(!truncated);
        assert_eq!(hits.iter().filter(|(p, _)| *p == 0).count(), 1);
        assert_eq!(hits.iter().find(|(p, _)| *p == 0).unwrap().1, (CHUNK - 5) as u64);
        assert!(hits.iter().any(|(p, _)| *p == 1));
    }
}
