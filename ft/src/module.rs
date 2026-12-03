//! Contrat d'un module : identité, options déclarées, exécution sur un contexte.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde_json::Value;

use crate::case::Evidence;

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    /// Chemin dans l'arbre : `analyze/windows/evtx`, `hunt/ioc_sweep`, `report/html`
    pub path: String,
    pub description: String,
    pub mitre: Vec<String>,
    /// Moteur : « rust » (natif) ou « python » (analyseur existant via le pont)
    pub engine: String,
    pub reliability: String,
}

#[derive(Debug, Clone)]
pub struct OptSpec {
    pub name: String,
    pub required: bool,
    pub default: Option<String>,
    pub help: String,
}

impl OptSpec {
    pub fn new(name: &str, required: bool, default: Option<&str>, help: &str) -> Self {
        OptSpec { name: name.into(), required, default: default.map(Into::into), help: help.into() }
    }
}

/// Ce que reçoit un module : options validées, preuves choisies (lecture seule), affaire.
pub struct RunCtx<'a> {
    pub options: &'a BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
    pub roots: Vec<String>,
    pub case_db: PathBuf,
    pub export_dir: PathBuf,
    pub env: &'a crate::Env,
    pub cancel: Arc<AtomicBool>,
}

impl RunCtx<'_> {
    pub fn opt(&self, name: &str) -> &str {
        self.options.get(name).map(String::as_str).unwrap_or("")
    }
}

#[derive(Debug, Default)]
pub struct RunOutput {
    pub findings: Vec<Value>,
    pub iocs: Vec<Value>,
    pub skipped: Vec<Value>,
    pub notes: Vec<Value>,
    pub errors: Vec<Value>,
    /// Message de fin pour l'analyste (chemin d'un rapport écrit, par exemple)
    pub message: Option<String>,
}

pub trait Module: Send + Sync {
    fn info(&self) -> &ModuleInfo;
    fn options(&self) -> &[OptSpec];
    fn run(&self, ctx: &RunCtx) -> Result<RunOutput, String>;
    /// Le module lit-il des preuves de l'affaire (option EVIDENCE) ?
    fn uses_evidence(&self) -> bool {
        self.options().iter().any(|o| o.name == "EVIDENCE")
    }
}

/// Valeurs effectives : option du module, sinon option globale (`setg`), sinon défaut.
pub fn resolve(module: &dyn Module, local: &BTreeMap<String, String>, global: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut missing = Vec::new();
    for spec in module.options() {
        let value = local.get(&spec.name).or_else(|| global.get(&spec.name)).cloned().or_else(|| spec.default.clone());
        match value {
            Some(v) if !v.is_empty() => {
                out.insert(spec.name.clone(), v);
            }
            _ if spec.required => missing.push(spec.name.clone()),
            _ => {}
        }
    }
    if missing.is_empty() {
        Ok(out)
    } else {
        Err(format!("option(s) requise(s) non renseignée(s) : {}", missing.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy(ModuleInfo, Vec<OptSpec>);
    impl Module for Dummy {
        fn info(&self) -> &ModuleInfo {
            &self.0
        }
        fn options(&self) -> &[OptSpec] {
            &self.1
        }
        fn run(&self, _ctx: &RunCtx) -> Result<RunOutput, String> {
            Ok(RunOutput::default())
        }
    }

    #[test]
    fn local_beats_global_beats_default_and_required_is_enforced() {
        let info = ModuleInfo { path: "hunt/x".into(), description: String::new(), mitre: vec![], engine: "rust".into(), reliability: String::new() };
        let m = Dummy(info, vec![OptSpec::new("A", true, None, ""), OptSpec::new("B", false, Some("d"), ""), OptSpec::new("C", false, Some("d"), "")]);
        let mut local = BTreeMap::new();
        let mut global = BTreeMap::new();
        assert!(resolve(&m, &local, &global).unwrap_err().contains('A'));
        global.insert("A".into(), "g".into());
        global.insert("B".into(), "g".into());
        local.insert("A".into(), "l".into());
        let r = resolve(&m, &local, &global).unwrap();
        assert_eq!((r["A"].as_str(), r["B"].as_str(), r["C"].as_str()), ("l", "g", "d"));
    }
}
