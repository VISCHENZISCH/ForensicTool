//! Modules adossés aux analyseurs Python existants, via `python -m forensic_analyzer.bridge`.
//!
//! Le pont est sans état : chaque appel reçoit ses chemins sur stdin et rend un seul document
//! JSON sur stdout. Ses journaux (stderr) sont gardés pour expliquer un échec.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;

use crate::module::{Module, ModuleInfo, OptSpec, RunCtx, RunOutput};
use crate::Env;

const STDERR_TAIL: usize = 15;

/// Appelle le pont ; tue le processus Python si le job est annulé.
pub fn call(env: &Env, args: &[String], stdin: Option<String>, export_root: Option<&Path>, cancel: &AtomicBool) -> Result<Value, String> {
    let mut cmd = Command::new(&env.python);
    cmd.arg("-m").arg("forensic_analyzer.bridge");
    if let Some(root) = export_root {
        cmd.arg("--export-root").arg(root);
    }
    cmd.args(args)
        .current_dir(&env.project)
        .env("PYTHONPATH", &env.project)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|err| format!("Python introuvable ({}) : {err}", env.python.display()))?;
    let mut input = child.stdin.take().expect("stdin");
    let feed = std::thread::spawn(move || {
        let _ = input.write_all(stdin.unwrap_or_default().as_bytes());
    });
    let mut out = child.stdout.take().expect("stdout");
    let mut err = child.stderr.take().expect("stderr");
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("job annulé".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let _ = feed.join();
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    if !status.success() {
        let tail: Vec<&str> = stderr.lines().rev().take(STDERR_TAIL).collect::<Vec<_>>().into_iter().rev().collect();
        return Err(format!("le pont Python a échoué ({status}) :\n{}", tail.join("\n")));
    }
    serde_json::from_str(stdout.trim()).map_err(|e| format!("réponse du pont illisible : {e}"))
}

fn output_from(value: &Value) -> RunOutput {
    let report = &value["report"];
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    RunOutput {
        findings: list(&report["findings"]),
        iocs: list(&value["iocs"]),
        skipped: list(&report["skipped_files"]),
        notes: list(&report["scan_notes"]),
        errors: list(&report["analysis_errors"]),
        message: None,
    }
}

fn evidence_paths(ctx: &RunCtx) -> String {
    Value::from(ctx.evidence.iter().map(|ev| ev.path.clone()).collect::<Vec<_>>()).to_string()
}

/// Range un analyseur sous un chemin lisible : `analyze/<domaine>/<nom>`.
fn module_path(name: &str) -> String {
    let group = match name {
        "evtx" | "registry" | "winexec" => "windows",
        "linux_artifacts" => "linux",
        "pcap" | "ids" | "nmap" => "network",
        "log_analyzer" | "webshell" => "logs",
        "binaire_pe" | "binaire_elf" | "strings" => "binary",
        "pdf" | "office" => "documents",
        "chromium" | "firefox_places" | "firefox_cookies" => "browser",
        "disk" | "memory" | "carving" => "system",
        _ => "files",
    };
    let short = match name {
        "binaire_pe" => "pe",
        "binaire_elf" => "elf",
        "linux_artifacts" => "artifacts",
        "winexec" => "execution",
        other => other,
    };
    format!("analyze/{group}/{short}")
}

pub struct PyModule {
    info: ModuleInfo,
    options: Vec<OptSpec>,
    analyzer: String,
    takes_directory: bool,
}

impl Module for PyModule {
    fn info(&self) -> &ModuleInfo {
        &self.info
    }
    fn options(&self) -> &[OptSpec] {
        &self.options
    }
    fn run(&self, ctx: &RunCtx) -> Result<RunOutput, String> {
        let args = vec!["run".to_string(), self.analyzer.clone()];
        let input = if self.takes_directory {
            Value::from(vec![ctx.opt("ROOT").to_string()]).to_string()
        } else {
            if ctx.evidence.is_empty() {
                return Err("aucune preuve sélectionnée (evidence add, puis set EVIDENCE)".into());
            }
            evidence_paths(ctx)
        };
        call(ctx.env, &args, Some(input), Some(&ctx.export_dir), &ctx.cancel).map(|v| output_from(&v))
    }
}

/// Le scan automatique actuel : chaque preuve confiée à tous les modules qui la reconnaissent.
pub struct Triage {
    info: ModuleInfo,
    options: Vec<OptSpec>,
}

impl Triage {
    pub fn new() -> Self {
        Triage {
            info: ModuleInfo {
                path: "analyze/triage".into(),
                description: "Tous les analyseurs adaptés à chaque preuve, puis revue transverse (manifeste, ransomware, texte)".into(),
                mitre: vec![],
                engine: "python".into(),
                reliability: "élevée".into(),
            },
            options: vec![OptSpec::new("EVIDENCE", false, Some("all"), "preuves : all, tag:X, 3,5-7 ou préfixe de chemin")],
        }
    }
}

impl Module for Triage {
    fn info(&self) -> &ModuleInfo {
        &self.info
    }
    fn options(&self) -> &[OptSpec] {
        &self.options
    }
    fn run(&self, ctx: &RunCtx) -> Result<RunOutput, String> {
        // Toute l'affaire : les dossiers d'origine, pour que la revue transverse voie l'ensemble
        let input = if ctx.opt("EVIDENCE") == "all" { Value::from(ctx.roots.clone()).to_string() } else { evidence_paths(ctx) };
        call(ctx.env, &["triage".to_string()], Some(input), Some(&ctx.export_dir), &ctx.cancel).map(|v| output_from(&v))
    }
}

pub struct Report {
    info: ModuleInfo,
    options: Vec<OptSpec>,
    format: &'static str,
}

const REPORTS: [(&str, &str, &str); 7] = [
    ("html", "rapport.html", "Rapport d'enquête HTML : synthèse direction, matrice ATT&CK, chronologie, constats"),
    ("pdf", "rapport.pdf", "Rapport d'enquête PDF (même contenu que le HTML)"),
    ("json", "rapport.json", "Rapport complet en JSON"),
    ("csv", "chronologie.csv", "Chronologie CSV (Timeline Explorer, Excel)"),
    ("ecs", "constats.ndjson", "Constats et chronologie en NDJSON Elastic Common Schema (SIEM)"),
    ("misp", "iocs.misp.json", "Événement MISP (indicateurs), fichier à importer"),
    ("timesketch", "chronologie.jsonl", "Chronologie JSONL pour Timesketch"),
];

pub fn reports() -> Vec<Box<dyn Module>> {
    REPORTS
        .iter()
        .map(|(format, default, description)| {
            Box::new(Report {
                info: ModuleInfo {
                    path: format!("report/{format}"),
                    description: (*description).into(),
                    mitre: vec![],
                    engine: "python".into(),
                    reliability: String::new(),
                },
                options: vec![OptSpec::new("OUTPUT", true, Some(default), "fichier de sortie (un nom seul va dans le dossier d'exports de l'affaire)")],
                format,
            }) as Box<dyn Module>
        })
        .collect()
}

impl Module for Report {
    fn info(&self) -> &ModuleInfo {
        &self.info
    }
    fn options(&self) -> &[OptSpec] {
        &self.options
    }
    fn run(&self, ctx: &RunCtx) -> Result<RunOutput, String> {
        let conn = crate::case::connect(&ctx.case_db)?;
        let report = crate::case::report_json(&conn)?;
        std::fs::create_dir_all(&ctx.export_dir).map_err(|e| e.to_string())?;
        let output = Path::new(ctx.opt("OUTPUT"));
        let target = if output.is_absolute() { output.to_path_buf() } else { ctx.export_dir.join(output) };
        let args = vec!["report".to_string(), self.format.to_string(), target.to_string_lossy().into_owned()];
        let answer = call(ctx.env, &args, Some(report.to_string()), Some(&ctx.export_dir), &ctx.cancel)?;
        Ok(RunOutput { message: Some(format!("Rapport écrit : {}", answer["path"].as_str().unwrap_or("?"))), ..RunOutput::default() })
    }
}

/// Modules Python déclarés par le pont (`list`).
pub fn discover(env: &Env) -> Result<Vec<Box<dyn Module>>, String> {
    let answer = call(env, &["list".to_string()], None, None, &AtomicBool::new(false))?;
    let mut modules: Vec<Box<dyn Module>> = Vec::new();
    for a in answer["analyzers"].as_array().into_iter().flatten() {
        let name = a["name"].as_str().unwrap_or_default().to_string();
        let takes_directory = a["takes_directory"].as_bool().unwrap_or(false);
        let mut options = vec![if takes_directory {
            OptSpec::new("ROOT", true, None, "racine d'un système de fichiers extrait ou monté")
        } else {
            OptSpec::new("EVIDENCE", true, Some("all"), "preuves : all, tag:X, 3,5-7 ou préfixe de chemin")
        }];
        if a["heavy"].as_bool().unwrap_or(false) {
            options.push(OptSpec::new("NOTE", false, None, "module lourd : une preuve à la fois"));
        }
        let extensions: Vec<&str> = a["extensions"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let description = a["description"].as_str().unwrap_or_default();
        modules.push(Box::new(PyModule {
            info: ModuleInfo {
                path: module_path(&name),
                description: if extensions.is_empty() { description.to_string() } else { format!("{description} ({})", extensions.join(" ")) },
                mitre: vec![],
                engine: "python".into(),
                reliability: String::new(),
            },
            options,
            analyzer: name,
            takes_directory,
        }));
    }
    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzers_get_readable_paths() {
        assert_eq!(module_path("evtx"), "analyze/windows/evtx");
        assert_eq!(module_path("binaire_pe"), "analyze/binary/pe");
        assert_eq!(module_path("linux_artifacts"), "analyze/linux/artifacts");
    }
}
