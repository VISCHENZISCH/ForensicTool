//! La console `ft >` : commandes à la Metasploit, affaire courante, jobs en tâche de fond.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use serde_json::{json, Value};

use crate::case::{self, Case};
use crate::evidence;
use crate::module::{self, Module, RunCtx};
use crate::util::{clean, fail, info, ok, paint, severity_rank, split_args, table, warn, SEVERITIES};
use crate::Env;

pub const COMMANDS: &[(&str, &str)] = &[
    ("case", "case new ID [--examiner N] [--organization O] | open ID | list | info | close"),
    ("evidence", "evidence add CHEMIN [--tag T] | list [SÉL] | tag SÉL TAG | verify [SÉL]"),
    ("use", "use CHEMIN_MODULE : choisir un module (ex. analyze/windows/evtx)"),
    ("back", "back : quitter le module courant"),
    ("info", "info [CHEMIN_MODULE] : fiche du module"),
    ("show", "show modules | options"),
    ("set", "set OPTION VALEUR : option du module courant"),
    ("setg", "setg OPTION VALEUR : option globale (tous les modules)"),
    ("unset", "unset OPTION [-g]"),
    ("run", "run [-j] [OPTION=VALEUR ...] : lancer le module (-j : en tâche de fond)"),
    ("triage", "triage [-j] : le scan automatique sur toute l'affaire (analyze/triage)"),
    ("jobs", "jobs [-k ID] : jobs en cours, ou arrêter un job"),
    ("search", "search [type:analyze] [engine:rust] [mot] : chercher un module"),
    ("findings", "findings [--severity NIV] [--module M] [--limit N] | finding ID"),
    ("finding", "finding ID : détail d'un constat"),
    ("iocs", "iocs [TYPE] : indicateurs de l'affaire"),
    ("timeline", "timeline [--from DATE] [--grep MOT] [--limit N]"),
    ("audit", "audit [verify] : journal des commandes, chaîné par empreintes"),
    ("resource", "resource FICHIER.rc : exécuter un script de commandes"),
    ("help", "help : cette aide"),
    ("exit", "exit : quitter (attend les jobs en cours)"),
];

struct Job {
    id: i64,
    module: String,
    cancel: Arc<AtomicBool>,
    started: Instant,
    handle: Option<JoinHandle<Result<String, String>>>,
}

pub struct Console {
    pub env: Env,
    pub case: Option<Case>,
    modules: Option<Vec<Arc<dyn Module>>>,
    current: Option<Arc<dyn Module>>,
    local: BTreeMap<String, BTreeMap<String, String>>,
    global: BTreeMap<String, String>,
    jobs: Vec<Job>,
    user: String,
    threads: usize,
    pub failures: usize,
    pub altered: bool,
}

impl Console {
    pub fn new(env: Env) -> Self {
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        Console {
            env,
            case: None,
            modules: None,
            current: None,
            local: BTreeMap::new(),
            global: BTreeMap::new(),
            jobs: Vec::new(),
            user: std::env::var("USER").unwrap_or_else(|_| "inconnu".into()),
            threads,
            failures: 0,
            altered: false,
        }
    }

    pub fn prompt(&self) -> String {
        let mut p = String::from("ft");
        if let Some(c) = &self.case {
            p.push_str(&format!("({})", c.id));
        }
        if let Some(m) = &self.current {
            let path = &m.info().path;
            let (kind, rest) = path.split_once('/').unwrap_or((path.as_str(), ""));
            p.push_str(&format!(" {kind}({rest})"));
        }
        p + " > "
    }

    /// Mots proposés par la complétion : commandes, chemins de modules, options.
    pub fn words(&self) -> Vec<String> {
        let mut w: Vec<String> = COMMANDS.iter().map(|(c, _)| c.to_string()).collect();
        w.extend(["new", "open", "list", "info", "close", "add", "tag", "verify", "modules", "options", "-j", "-k"].map(String::from));
        if let Some(mods) = &self.modules {
            w.extend(mods.iter().map(|m| m.info().path.clone()));
        }
        if let Some(m) = &self.current {
            w.extend(m.options().iter().map(|o| o.name.clone()));
        }
        w
    }

    fn modules(&mut self) -> Result<&Vec<Arc<dyn Module>>, String> {
        if self.modules.is_none() {
            let mut mods: Vec<Arc<dyn Module>> = vec![Arc::new(crate::native::IocSweep::new()), Arc::new(crate::bridge::Triage::new())];
            match crate::bridge::discover(&self.env) {
                Ok(found) => mods.extend(found.into_iter().map(Arc::from)),
                Err(e) => warn(&format!("analyseurs Python indisponibles, seuls les modules natifs sont chargés : {e}")),
            }
            mods.extend(crate::bridge::reports().into_iter().map(Arc::from));
            mods.sort_by(|a, b| a.info().path.cmp(&b.info().path));
            self.modules = Some(mods);
        }
        Ok(self.modules.as_ref().unwrap())
    }

    fn find(&mut self, path: &str) -> Result<Arc<dyn Module>, String> {
        let path = path.trim_matches('/');
        self.modules()?
            .iter()
            .find(|m| m.info().path == path || m.info().path.ends_with(&format!("/{path}")))
            .cloned()
            .ok_or_else(|| format!("module inconnu : {path} (search pour chercher)"))
    }

    fn case(&self) -> Result<&Case, String> {
        self.case.as_ref().ok_or_else(|| "aucune affaire ouverte : case new ID ou case open ID".to_string())
    }

    /// Exécute une commande ; toute commande tapée sur une affaire ouverte est inscrite à l'audit.
    pub fn execute(&mut self, line: &str) -> bool {
        self.reap();
        let args = split_args(line);
        let Some(cmd) = args.first().map(String::as_str) else { return true };
        if let Some(c) = &self.case {
            if let Err(e) = case::audit(&c.conn, &self.user, line) {
                fail(&e);
            }
        }
        let rest = &args[1..];
        let result = match cmd {
            "exit" | "quit" => return false,
            "help" | "?" => {
                help();
                Ok(())
            }
            "case" => self.cmd_case(rest),
            "evidence" => self.cmd_evidence(rest),
            "use" => self.cmd_use(rest),
            "back" => {
                self.current = None;
                Ok(())
            }
            "info" => self.cmd_info(rest),
            "show" => self.cmd_show(rest),
            "set" | "setg" => self.cmd_set(cmd == "setg", rest),
            "unset" => self.cmd_unset(rest),
            "run" | "exploit" => self.cmd_run(rest),
            "triage" => {
                let previous = self.current.take();
                let r = self.find("analyze/triage").and_then(|m| {
                    self.current = Some(m);
                    self.cmd_run(rest)
                });
                self.current = previous;
                r
            }
            "jobs" => self.cmd_jobs(rest),
            "search" => self.cmd_search(rest),
            "findings" => self.cmd_findings(rest),
            "finding" => self.cmd_finding(rest),
            "iocs" => self.cmd_iocs(rest),
            "timeline" => self.cmd_timeline(rest),
            "audit" => self.cmd_audit(rest),
            "resource" => self.cmd_resource(rest),
            other => Err(format!("commande inconnue : {other} (help)")),
        };
        if let Err(e) = result {
            self.failures += 1;
            fail(&clean(&e));
        }
        true
    }

    // ---------- Affaires ----------

    fn cmd_case(&mut self, a: &[String]) -> Result<(), String> {
        let flag = |name: &str| a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).cloned().unwrap_or_default();
        match a.first().map(String::as_str) {
            Some("new") => {
                let id = a.get(1).ok_or("case new ID")?;
                let c = Case::create(&self.env.cases_dir, id, &flag("--examiner"), &flag("--organization"))?;
                case::audit(&c.conn, &self.user, &format!("case new {}", a[1..].join(" ")))?;
                ok(&format!("Affaire {id} créée : {}", c.path.display()));
                self.case = Some(c);
            }
            Some("open") => {
                let c = Case::open(&self.env.cases_dir, a.get(1).ok_or("case open ID")?)?;
                case::audit(&c.conn, &self.user, "case open")?;
                ok(&format!("Affaire {} ouverte", c.id));
                self.case = Some(c);
            }
            Some("list") | None => {
                let rows: Vec<Vec<String>> = case::list_cases(&self.env.cases_dir)
                    .into_iter()
                    .map(|id| {
                        let current = self.case.as_ref().is_some_and(|c| c.id == id);
                        vec![if current { "*".into() } else { String::new() }, id]
                    })
                    .collect();
                if rows.is_empty() {
                    info(&format!("Aucune affaire dans {}", self.env.cases_dir.display()));
                } else {
                    table(&["", "Affaire"], &rows);
                }
            }
            Some("info") => {
                let c = self.case()?;
                let count = |sql: &str| c.conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0).to_string();
                let rows = vec![
                    vec!["Affaire".into(), c.id.clone()],
                    vec!["Analyste".into(), case::meta(&c.conn, "examiner")],
                    vec!["Organisation".into(), case::meta(&c.conn, "organization")],
                    vec!["Ouverte le (UTC)".into(), case::meta(&c.conn, "opened_at")],
                    vec!["Fichier".into(), c.path.display().to_string()],
                    vec!["Exports".into(), c.export_dir().display().to_string()],
                    vec!["Preuves".into(), count("SELECT COUNT(*) FROM evidence")],
                    vec!["Constats".into(), count("SELECT COUNT(*) FROM findings")],
                    vec!["Indicateurs".into(), count("SELECT COUNT(*) FROM iocs")],
                    vec!["Événements".into(), count("SELECT COUNT(*) FROM events")],
                    vec!["Jobs".into(), count("SELECT COUNT(*) FROM jobs")],
                ];
                table(&["Champ", "Valeur"], &rows);
            }
            Some("close") => {
                self.wait_jobs();
                self.case = None;
                ok("Affaire fermée");
            }
            Some(other) => return Err(format!("case {other} : attendu new, open, list, info ou close")),
        }
        Ok(())
    }

    // ---------- Preuves ----------

    fn cmd_evidence(&mut self, a: &[String]) -> Result<(), String> {
        let threads = self.threads;
        let c = self.case.as_ref().ok_or("aucune affaire ouverte : case new ID ou case open ID")?;
        match a.first().map(String::as_str) {
            Some("add") => {
                let path = a.get(1).ok_or("evidence add CHEMIN [--tag T]")?;
                let tags = a.iter().position(|x| x == "--tag").and_then(|i| a.get(i + 1)).cloned().unwrap_or_default();
                let root = std::fs::canonicalize(path).map_err(|e| format!("preuve introuvable : {path} ({e})"))?;
                let case_dir = std::fs::canonicalize(c.path.parent().unwrap_or(Path::new("."))).unwrap_or_default();
                if case_dir.starts_with(&root) {
                    return Err("le dossier des affaires est dans le dossier des preuves : l'analyse y écrirait".into());
                }
                let files = evidence::collect(&root).map_err(|e| e.to_string())?;
                info(&format!("{} fichier(s) à hacher sur {threads} fil(s)", files.len()));
                let started = Instant::now();
                let (mut added, mut known, mut failed) = (0, 0, 0);
                let root_s = root.to_string_lossy();
                for r in evidence::hash_all(&files, threads, &AtomicBool::new(false)) {
                    match r {
                        Ok(h) => {
                            if case::add_evidence(&c.conn, &h, &root_s, &tags)? {
                                added += 1;
                            } else {
                                known += 1;
                            }
                        }
                        Err((p, e)) => {
                            failed += 1;
                            warn(&format!("illisible : {} ({e})", clean(&p.to_string_lossy())));
                        }
                    }
                }
                ok(&format!(
                    "{added} preuve(s) hachée(s) (SHA-256 et MD5, UTC) en {:.1} s ; {known} déjà connue(s) ; {failed} illisible(s)",
                    started.elapsed().as_secs_f64()
                ));
            }
            Some("list") | None => {
                let rows: Vec<Vec<String>> = case::select(&c.conn, a.get(1).map(String::as_str).unwrap_or("all"))?
                    .into_iter()
                    .map(|e| vec![e.id.to_string(), e.status, human(e.size), e.sha256[..16.min(e.sha256.len())].to_string(), e.tags, e.path])
                    .collect();
                table(&["Id", "État", "Taille", "SHA-256", "Étiquettes", "Chemin"], &rows);
            }
            Some("tag") => {
                let (sel, t) = (a.get(1).ok_or("evidence tag SÉL TAG")?, a.get(2).ok_or("evidence tag SÉL TAG")?);
                if t.contains(',') || t.is_empty() {
                    return Err("une étiquette sans virgule".into());
                }
                let ids: Vec<i64> = case::select(&c.conn, sel)?.iter().map(|e| e.id).collect();
                ok(&format!("{} preuve(s) étiquetée(s) {t}", case::tag(&c.conn, &ids, t)?));
            }
            Some("verify") => {
                let selected = case::select(&c.conn, a.get(1).map(String::as_str).unwrap_or("all"))?;
                let (mut intact, mut changed, mut missing) = (0, 0, 0);
                let paths: Vec<PathBuf> = selected.iter().map(|e| PathBuf::from(&e.path)).collect();
                let hashed = evidence::hash_all(&paths, threads, &AtomicBool::new(false));
                for (ev, r) in selected.iter().zip(hashed) {
                    let status = match r {
                        Ok(h) if h.sha256 == ev.sha256 => {
                            intact += 1;
                            "intacte"
                        }
                        Ok(_) => {
                            changed += 1;
                            warn(&format!("MODIFIÉE : {}", clean(&ev.path)));
                            "modifiée"
                        }
                        Err(_) => {
                            missing += 1;
                            warn(&format!("absente : {}", clean(&ev.path)));
                            "absente"
                        }
                    };
                    case::set_status(&c.conn, ev.id, status)?;
                }
                let msg = format!("{intact} intacte(s), {changed} modifiée(s), {missing} absente(s)");
                if changed > 0 {
                    self.altered = true;
                }
                if changed + missing > 0 {
                    return Err(format!("intégrité compromise : {msg}"));
                }
                ok(&msg);
            }
            Some(other) => return Err(format!("evidence {other} : attendu add, list, tag ou verify")),
        }
        Ok(())
    }

    // ---------- Modules ----------

    fn cmd_use(&mut self, a: &[String]) -> Result<(), String> {
        let m = self.find(a.first().ok_or("use CHEMIN_MODULE")?)?;
        self.current = Some(m);
        Ok(())
    }

    fn cmd_info(&mut self, a: &[String]) -> Result<(), String> {
        let m = match a.first() {
            Some(p) => self.find(p)?,
            None => self.current.clone().ok_or("info CHEMIN_MODULE, ou use un module d'abord")?,
        };
        let i = m.info();
        println!("\n  {}\n  {}\n", paint("1", &i.path), clean(&i.description));
        println!("  Moteur      : {}", i.engine);
        if !i.mitre.is_empty() {
            println!("  MITRE       : {}", i.mitre.join(", "));
        }
        if !i.reliability.is_empty() {
            println!("  Fiabilité   : {}", i.reliability);
        }
        println!();
        self.show_options(&m);
        Ok(())
    }

    fn show_options(&self, m: &Arc<dyn Module>) {
        let local = self.local.get(&m.info().path).cloned().unwrap_or_default();
        let rows: Vec<Vec<String>> = m
            .options()
            .iter()
            .map(|o| {
                let current = local.get(&o.name).or_else(|| self.global.get(&o.name)).cloned().or_else(|| o.default.clone()).unwrap_or_default();
                vec![o.name.clone(), current, if o.required { "oui".into() } else { "non".into() }, o.help.clone()]
            })
            .collect();
        table(&["Option", "Valeur", "Requise", "Description"], &rows);
    }

    fn cmd_show(&mut self, a: &[String]) -> Result<(), String> {
        match a.first().map(String::as_str) {
            Some("modules") | None => {
                let rows: Vec<Vec<String>> =
                    self.modules()?.iter().map(|m| vec![m.info().path.clone(), m.info().engine.clone(), m.info().description.clone()]).collect();
                table(&["Module", "Moteur", "Description"], &rows);
            }
            Some("options") => match self.current.clone() {
                Some(m) => self.show_options(&m),
                None => {
                    let rows: Vec<Vec<String>> = self.global.iter().map(|(k, v)| vec![k.clone(), v.clone()]).collect();
                    table(&["Option globale", "Valeur"], &rows);
                }
            },
            Some(other) => return Err(format!("show {other} : attendu modules ou options")),
        }
        Ok(())
    }

    fn cmd_set(&mut self, global: bool, a: &[String]) -> Result<(), String> {
        let name = a.first().ok_or("set OPTION VALEUR")?.to_uppercase();
        let value = a[1..].join(" ");
        if global {
            self.global.insert(name.clone(), value.clone());
        } else {
            let m = self.current.clone().ok_or("aucun module : use CHEMIN_MODULE, ou setg pour une option globale")?;
            if !m.options().iter().any(|o| o.name == name) {
                return Err(format!("{} n'a pas d'option {name} (show options)", m.info().path));
            }
            self.local.entry(m.info().path.clone()).or_default().insert(name.clone(), value.clone());
        }
        println!("  {name} => {}", clean(&value));
        Ok(())
    }

    fn cmd_unset(&mut self, a: &[String]) -> Result<(), String> {
        let name = a.first().ok_or("unset OPTION [-g]")?.to_uppercase();
        if a.iter().any(|x| x == "-g") {
            self.global.remove(&name);
        } else if let Some(m) = &self.current {
            self.local.entry(m.info().path.clone()).or_default().remove(&name);
        }
        Ok(())
    }

    fn cmd_run(&mut self, a: &[String]) -> Result<(), String> {
        let m = self.current.clone().ok_or("aucun module : use CHEMIN_MODULE")?;
        let background = a.iter().any(|x| x == "-j");
        let mut local = self.local.get(&m.info().path).cloned().unwrap_or_default();
        for kv in a.iter().filter(|x| x.contains('=')) {
            let (k, v) = kv.split_once('=').unwrap();
            local.insert(k.to_uppercase(), v.to_string());
        }
        let options = module::resolve(m.as_ref(), &local, &self.global)?;
        let c = self.case()?;
        let evidence = if m.uses_evidence() { case::select(&c.conn, options.get("EVIDENCE").map(String::as_str).unwrap_or("all"))? } else { vec![] };
        if m.uses_evidence() && evidence.is_empty() {
            return Err("aucune preuve ne correspond à EVIDENCE (evidence list)".into());
        }
        let roots = case::roots(&c.conn)?;
        let job = case::start_job(&c.conn, &m.info().path, &json!(options))?;
        let task = Task { job, module: m.clone(), options, evidence, roots, db: c.path.clone(), export_dir: c.export_dir(), env: self.env.clone() };
        let cancel = Arc::new(AtomicBool::new(false));
        if background {
            let flag = cancel.clone();
            let handle = std::thread::spawn(move || task.execute(flag));
            info(&format!("Job {job} lancé en tâche de fond ({})", m.info().path));
            self.jobs.push(Job { id: job, module: m.info().path.clone(), cancel, started: Instant::now(), handle: Some(handle) });
            return Ok(());
        }
        info(&format!("Job {job} : {}", m.info().path));
        task.execute(cancel).map(|msg| ok(&msg))
    }

    fn reap(&mut self) {
        for j in self.jobs.iter_mut().filter(|j| j.handle.as_ref().is_some_and(|h| h.is_finished())) {
            match j.handle.take().unwrap().join() {
                Ok(Ok(msg)) => ok(&format!("Job {} terminé : {msg}", j.id)),
                Ok(Err(e)) => {
                    self.failures += 1;
                    fail(&format!("Job {} en échec : {}", j.id, clean(&e)));
                }
                Err(_) => fail(&format!("Job {} interrompu", j.id)),
            }
        }
        self.jobs.retain(|j| j.handle.is_some());
    }

    /// Code de sortie du mode batch, aligné sur la CLI Python : 2 preuve altérée,
    /// 3 menace élevée ou critique, 1 commande ou job en échec, 0 rien à signaler.
    pub fn exit_code(&self) -> i32 {
        let threat = self.case.as_ref().is_some_and(|c| {
            c.conn
                .query_row("SELECT COUNT(*) FROM findings WHERE severity IN ('élevé', 'critique')", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                > 0
        });
        if self.altered {
            2
        } else if threat {
            3
        } else if self.failures > 0 {
            1
        } else {
            0
        }
    }

    pub fn wait_jobs(&mut self) {
        if !self.jobs.is_empty() {
            info(&format!("Attente de {} job(s) en cours…", self.jobs.len()));
        }
        while !self.jobs.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(100));
            self.reap();
        }
    }

    fn cmd_jobs(&mut self, a: &[String]) -> Result<(), String> {
        if let Some(i) = a.iter().position(|x| x == "-k") {
            let id: i64 = a.get(i + 1).and_then(|s| s.parse().ok()).ok_or("jobs -k ID")?;
            let job = self.jobs.iter().find(|j| j.id == id).ok_or(format!("job {id} introuvable"))?;
            job.cancel.store(true, Ordering::Relaxed);
            warn(&format!("Arrêt du job {id} demandé"));
            return Ok(());
        }
        let rows: Vec<Vec<String>> = self.jobs.iter().map(|j| vec![j.id.to_string(), j.module.clone(), format!("{:.0} s", j.started.elapsed().as_secs_f64())]).collect();
        if rows.is_empty() {
            info("Aucun job en cours");
        } else {
            table(&["Job", "Module", "Durée"], &rows);
        }
        Ok(())
    }

    fn cmd_search(&mut self, a: &[String]) -> Result<(), String> {
        let terms: Vec<String> = a.iter().map(|t| t.to_lowercase()).collect();
        let rows: Vec<Vec<String>> = self
            .modules()?
            .iter()
            .filter(|m| {
                let i = m.info();
                terms.iter().all(|t| match t.split_once(':') {
                    Some(("type", v)) => i.path.starts_with(&format!("{v}/")),
                    Some(("engine", v)) => i.engine == v,
                    Some(("mitre", v)) => i.mitre.iter().any(|x| x.to_lowercase().starts_with(v)),
                    Some(("name", v)) => i.path.contains(v),
                    _ => i.path.contains(t.as_str()) || i.description.to_lowercase().contains(t.as_str()),
                })
            })
            .map(|m| vec![m.info().path.clone(), m.info().engine.clone(), m.info().description.clone()])
            .collect();
        table(&["Module", "Moteur", "Description"], &rows);
        Ok(())
    }

    // ---------- Résultats ----------

    fn cmd_findings(&mut self, a: &[String]) -> Result<(), String> {
        let c = self.case()?;
        let flag = |name: &str| a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).cloned();
        let min = flag("--severity").map(|s| severity_rank(&s)).unwrap_or(0);
        let module = flag("--module").unwrap_or_default();
        let limit: usize = flag("--limit").and_then(|s| s.parse().ok()).unwrap_or(50);
        let mut stmt = c.conn.prepare("SELECT id, severity, module, type, file, alerts FROM findings ORDER BY id").map_err(|e| e.to_string())?;
        let mut rows: Vec<(usize, Vec<String>)> = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?)))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .filter(|(_, sev, m, ..)| severity_rank(sev) >= min && m.contains(&module))
            .map(|(id, sev, m, t, f, n)| {
                let name = Path::new(&f).file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or(f);
                (severity_rank(&sev), vec![id.to_string(), sev, n.to_string(), m, t, name])
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.0));
        let total = rows.len();
        let rows: Vec<Vec<String>> = rows.into_iter().take(limit).map(|(_, r)| r).collect();
        table(&["Id", "Gravité", "Alertes", "Module", "Type", "Fichier"], &rows);
        if total > limit {
            info(&format!("{} de plus : --limit {total}", total - limit));
        }
        Ok(())
    }

    fn cmd_finding(&mut self, a: &[String]) -> Result<(), String> {
        let c = self.case()?;
        let id: i64 = a.first().and_then(|s| s.parse().ok()).ok_or("finding ID")?;
        let data: String = c.conn.query_row("SELECT data FROM findings WHERE id = ?1", [id], |r| r.get(0)).map_err(|_| format!("constat {id} introuvable"))?;
        let v: Value = serde_json::from_str(&data).map_err(|e| e.to_string())?;
        println!("\n  {} · {}  ({})\n", paint("1", v["type"].as_str().unwrap_or("?")), clean(v["file"].as_str().unwrap_or("")), v["severity"].as_str().unwrap_or("info"));
        for (k, val) in v["metadata"].as_object().into_iter().flatten() {
            let text = val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string());
            let key = if k.starts_with("[ALERTE]") { paint("31", k) } else { k.clone() };
            println!("  {key:<34} {}", clean(&text).replace('\n', "\n                                     "));
        }
        for limit in v["incomplete"].as_array().into_iter().flatten() {
            println!("  {} {}", paint("33", "Limite :"), clean(limit.as_str().unwrap_or("")));
        }
        Ok(())
    }

    fn cmd_iocs(&mut self, a: &[String]) -> Result<(), String> {
        let c = self.case()?;
        let kind = a.first().cloned().unwrap_or_default();
        let mut stmt = c.conn.prepare("SELECT kind, value, sources FROM iocs ORDER BY length(sources) DESC, kind, value").map_err(|e| e.to_string())?;
        let rows: Vec<Vec<String>> = stmt
            .query_map([], |r| Ok(vec![r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?]))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .filter(|r| kind.is_empty() || r[0] == kind)
            .map(|mut r| {
                let sources: Vec<String> = serde_json::from_str(&r[2]).unwrap_or_default();
                r[2] = sources.join(", ");
                r
            })
            .collect();
        table(&["Type", "Valeur", "Sources"], &rows);
        Ok(())
    }

    fn cmd_timeline(&mut self, a: &[String]) -> Result<(), String> {
        let c = self.case()?;
        let flag = |name: &str| a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).cloned();
        let from = flag("--from").unwrap_or_default().replace(' ', "T");
        let grep = flag("--grep").unwrap_or_default().to_lowercase();
        let limit: usize = flag("--limit").and_then(|s| s.parse().ok()).unwrap_or(100);
        let mut stmt = c.conn.prepare("SELECT ts, source, description FROM events WHERE ts >= ?1 ORDER BY ts").map_err(|e| e.to_string())?;
        let rows: Vec<Vec<String>> = stmt
            .query_map([&from], |r| Ok(vec![r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?]))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .filter(|r| grep.is_empty() || r[2].to_lowercase().contains(&grep))
            .take(limit)
            .map(|mut r| {
                r[0] = r[0].chars().take(19).collect::<String>().replace('T', " ");
                r
            })
            .collect();
        table(&["Heure (UTC)", "Source", "Événement"], &rows);
        Ok(())
    }

    fn cmd_audit(&mut self, a: &[String]) -> Result<(), String> {
        let c = self.case()?;
        if a.first().map(String::as_str) == Some("verify") {
            return match case::verify_audit(&c.conn)? {
                Ok(n) => {
                    ok(&format!("Journal d'audit intact : {n} ligne(s), chaîne d'empreintes vérifiée"));
                    Ok(())
                }
                Err(id) => Err(format!("journal d'audit ALTÉRÉ à partir de la ligne {id}")),
            };
        }
        let mut stmt = c.conn.prepare("SELECT id, ts, user, command FROM audit ORDER BY id DESC LIMIT 30").map_err(|e| e.to_string())?;
        let mut rows: Vec<Vec<String>> = stmt
            .query_map([], |r| Ok(vec![r.get::<_, i64>(0)?.to_string(), r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?]))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        rows.reverse();
        table(&["N°", "Heure (UTC)", "Compte", "Commande"], &rows);
        Ok(())
    }

    fn cmd_resource(&mut self, a: &[String]) -> Result<(), String> {
        let path = a.first().ok_or("resource FICHIER.rc")?;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path} : {e}"))?;
        for line in text.lines() {
            for cmd in crate::util::split_commands(line) {
                println!("{}{cmd}", paint("2", &self.prompt()));
                if !self.execute(&cmd) {
                    break;
                }
            }
        }
        Ok(())
    }
}

/// Ce qu'il faut pour exécuter un module hors de la console (thread de job).
struct Task {
    job: i64,
    module: Arc<dyn Module>,
    options: BTreeMap<String, String>,
    evidence: Vec<case::Evidence>,
    roots: Vec<String>,
    db: PathBuf,
    export_dir: PathBuf,
    env: Env,
}

impl Task {
    fn execute(self, cancel: Arc<AtomicBool>) -> Result<String, String> {
        let conn = case::connect(&self.db)?;
        let path = self.module.info().path.clone();
        let ctx = RunCtx {
            options: &self.options,
            evidence: self.evidence.clone(),
            roots: self.roots.clone(),
            case_db: self.db.clone(),
            export_dir: self.export_dir.clone(),
            env: &self.env,
            cancel,
        };
        let started = Instant::now();
        match self.module.run(&ctx) {
            Ok(out) => {
                let fresh = case::store(&conn, self.job, &path, &out)?;
                if out.findings.is_empty() && out.errors.is_empty() {
                    let extra = json!({"notes": out.notes});
                    case::finish_job(&conn, self.job, "terminé", None, 0, &extra)?;
                    return Ok(out.message.unwrap_or_else(|| format!("aucun constat ({:.1} s)", started.elapsed().as_secs_f64())));
                }
                let extra = json!({"skipped": out.skipped, "notes": out.notes, "errors": out.errors});
                case::finish_job(&conn, self.job, "terminé", None, out.findings.len(), &extra)?;
                let alerts: usize = out.findings.iter().map(|f| f["metadata"].as_object().map(|m| m.keys().filter(|k| k.starts_with("[ALERTE]")).count()).unwrap_or(0)).sum();
                let worst = out.findings.iter().filter_map(|f| f["severity"].as_str()).max_by_key(|s| severity_rank(s)).unwrap_or("info");
                let mut msg = format!(
                    "{} constat(s) dont {fresh} nouveau(x), {alerts} alerte(s), gravité max {worst}, {} erreur(s) de module, {:.1} s",
                    out.findings.len(),
                    out.errors.len(),
                    started.elapsed().as_secs_f64()
                );
                if let Some(m) = out.message {
                    msg = format!("{msg}\n    {m}");
                }
                Ok(msg)
            }
            Err(e) => {
                let _ = case::finish_job(&conn, self.job, "échec", Some(&e), 0, &Value::Null);
                Err(e)
            }
        }
    }
}

fn human(bytes: i64) -> String {
    let b = bytes as f64;
    match bytes {
        n if n >= 1 << 30 => format!("{:.1} Go", b / f64::from(1u32 << 30)),
        n if n >= 1 << 20 => format!("{:.1} Mo", b / f64::from(1u32 << 20)),
        n if n >= 1 << 10 => format!("{:.1} Ko", b / 1024.0),
        n => format!("{n} o"),
    }
}

pub fn help() {
    println!();
    let rows: Vec<Vec<String>> = COMMANDS.iter().map(|(c, h)| vec![c.to_string(), h.to_string()]).collect();
    table(&["Commande", "Usage"], &rows);
    println!("\n  Gravités : {}. Sélection de preuves : all, tag:X, 3,5-7, ou préfixe de chemin.", SEVERITIES.join(" < "));
}
