//! `ft` : console DFIR à la manière de Metasploit, au-dessus des analyseurs de Forensic Analyzer.
//!
//!     ft                                   console interactive
//!     ft -x "case new INC-1; evidence add /preuves; triage; use report/html; run"
//!     ft -r procedure.rc                   script de commandes
//!
//! Variables : FT_PROJECT (dépôt Python), FT_PYTHON (interpréteur), FT_CASES (dossier des affaires).

mod bridge;
mod case;
mod console;
mod evidence;
mod module;
mod native;
mod util;

use std::path::{Path, PathBuf};

use rustyline::completion::Completer;
use rustyline::error::ReadlineError;
use rustyline::{Context, Helper, Highlighter, Hinter, Validator};

pub const TOOL: &str = concat!("ForensicTool ft ", env!("CARGO_PKG_VERSION"), " (console Rust)");

#[derive(Debug, Clone)]
pub struct Env {
    pub python: PathBuf,
    pub project: PathBuf,
    pub cases_dir: PathBuf,
}

pub fn host() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "inconnu".into())
}

/// Dossier du paquet Python : FT_PROJECT, sinon le premier parent (du dossier courant ou de
/// l'exécutable) qui contient `forensic_analyzer/`.
fn find_project() -> PathBuf {
    if let Some(p) = std::env::var_os("FT_PROJECT") {
        return PathBuf::from(p);
    }
    let starts = [std::env::current_dir().ok(), std::env::current_exe().ok()];
    for start in starts.into_iter().flatten() {
        for dir in start.ancestors() {
            if dir.join("forensic_analyzer").join("__init__.py").is_file() {
                return dir.to_path_buf();
            }
        }
    }
    PathBuf::from(".")
}

fn find_python(project: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("FT_PYTHON") {
        return PathBuf::from(p);
    }
    let venv = if cfg!(windows) { project.join("venv/Scripts/python.exe") } else { project.join("venv/bin/python") };
    if venv.is_file() {
        venv
    } else {
        PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
    }
}

#[derive(Helper, Highlighter, Hinter, Validator)]
struct FtHelper {
    words: Vec<String>,
}

impl Completer for FtHelper {
    type Candidate = String;
    fn complete(&self, line: &str, pos: usize, _ctx: &Context<'_>) -> rustyline::Result<(usize, Vec<String>)> {
        let start = line[..pos].rfind(' ').map(|i| i + 1).unwrap_or(0);
        let word = &line[start..pos];
        let mut found: Vec<String> = self.words.iter().filter(|w| w.starts_with(word)).cloned().collect();
        found.sort();
        found.dedup();
        Ok((start, found))
    }
}

fn banner() {
    println!(
        "\n  {}  {}\n  {}\n",
        util::paint("1;36", "ForensicTool"),
        util::paint("2", TOOL),
        util::paint("2", "Hors ligne par défaut · preuves hachées avant lecture · help pour l'aide")
    );
}

fn interactive(con: &mut console::Console) {
    banner();
    let mut rl = match rustyline::Editor::<FtHelper, rustyline::history::DefaultHistory>::new() {
        Ok(rl) => rl,
        Err(e) => {
            util::fail(&format!("terminal indisponible : {e}"));
            return;
        }
    };
    rl.set_helper(Some(FtHelper { words: con.words() }));
    let history = con.env.cases_dir.join(".ft_history");
    let _ = rl.load_history(&history);
    loop {
        if let Some(h) = rl.helper_mut() {
            h.words = con.words();
        }
        match rl.readline(&con.prompt()) {
            Ok(line) => {
                let _ = rl.add_history_entry(line.as_str());
                if !util::split_commands(&line).into_iter().all(|cmd| con.execute(&cmd)) {
                    break;
                }
            }
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => break,
            Err(e) => {
                util::fail(&e.to_string());
                break;
            }
        }
    }
    let _ = std::fs::create_dir_all(&con.env.cases_dir);
    let _ = rl.save_history(&history);
}

fn usage() {
    println!("usage : ft [-x \"CMD; CMD\"] [-r SCRIPT.rc] [--cases DOSSIER] [--version]");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
        console::help();
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{TOOL}");
        return;
    }
    let project = find_project();
    let env = Env {
        python: find_python(&project),
        // Absolu : le pont Python tourne depuis le dépôt, un chemin relatif y écrirait les exports
        cases_dir: {
            let dir = flag("--cases").or_else(|| std::env::var("FT_CASES").ok()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("cases"));
            std::path::absolute(&dir).unwrap_or(dir)
        },
        project,
    };
    let mut con = console::Console::new(env);
    let mut script: Vec<String> = Vec::new();
    if let Some(cmds) = flag("-x") {
        script.extend(util::split_commands(&cmds));
    }
    if let Some(path) = flag("-r") {
        match std::fs::read_to_string(&path) {
            Ok(text) => script.extend(text.lines().flat_map(util::split_commands)),
            Err(e) => {
                util::fail(&format!("{path} : {e}"));
                std::process::exit(4);
            }
        }
    }
    if script.is_empty() {
        interactive(&mut con);
        con.wait_jobs();
        return;
    }
    // Mode batch : la console affiche chaque commande, comme un script .rc de Metasploit
    for cmd in script {
        println!("{}{cmd}", util::paint("2", &con.prompt()));
        if !con.execute(&cmd) {
            break;
        }
    }
    con.wait_jobs();
    std::process::exit(con.exit_code());
}
