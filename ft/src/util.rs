//! Petits outils partagés : horodatage UTC, affichage sûr, découpage des commandes.

use std::io::IsTerminal;
use std::sync::OnceLock;

/// Heure UTC au format ISO 8601, à la seconde (« 2026-12-03T08:01:00Z »).
pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Texte venu des preuves, rendu inoffensif pour le terminal : une séquence d'échappement
/// cachée dans un nom de fichier ne doit ni effacer l'écran ni falsifier l'affichage.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() && c != '\n' && c != '\t' { '\u{FFFD}' } else { c })
        .collect()
}

fn colors() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal())
}

pub fn paint(code: &str, text: &str) -> String {
    if colors() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn ok(msg: &str) {
    println!("{} {msg}", paint("32", "[+]"));
}
pub fn info(msg: &str) {
    println!("{} {msg}", paint("36", "[*]"));
}
pub fn warn(msg: &str) {
    println!("{} {msg}", paint("33", "[!]"));
}
pub fn fail(msg: &str) {
    eprintln!("{} {msg}", paint("31", "[-]"));
}

/// Sépare une ligne en commandes sur les « ; » hors guillemets (`ft -x "a; b"`, scripts .rc).
pub fn split_commands(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match (c, quote) {
            ('"' | '\'', None) => {
                quote = Some(c);
                cur.push(c);
            }
            (q, Some(open)) if q == open => {
                quote = None;
                cur.push(c);
            }
            (';', None) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && !s.starts_with('#')).collect()
}

/// Découpe une commande en mots, guillemets simples ou doubles respectés.
pub fn split_args(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in cmd.chars() {
        match (c, quote) {
            ('"' | '\'', None) => {
                quote = Some(c);
                started = true;
            }
            (q, Some(open)) if q == open => quote = None,
            (w, None) if w.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            _ => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// Tableau aligné ; les cellules longues sont coupées, jamais les colonnes.
pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    const MAX: usize = 60;
    let cut = |s: &str| -> String {
        let s = clean(s).replace('\n', " ");
        let n = s.chars().count();
        if n > MAX && s.starts_with('/') {
            "…".to_string() + &s.chars().skip(n - (MAX - 1)).collect::<String>() // la fin d'un chemin est la partie utile
        } else if n > MAX {
            s.chars().take(MAX - 1).collect::<String>() + "…"
        } else {
            s
        }
    };
    let rows: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(|c| cut(c)).collect()).collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        let parts: Vec<String> = cells.iter().enumerate().map(|(i, c)| format!("{c:<w$}", w = widths[i])).collect();
        println!("  {}", parts.join("  ").trim_end());
    };
    line(headers.iter().map(|h| h.to_string()).collect());
    line(widths.iter().map(|w| "─".repeat(*w)).collect());
    for r in rows {
        line(r);
    }
}

pub const SEVERITIES: [&str; 5] = ["info", "faible", "moyen", "élevé", "critique"];

pub fn severity_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_split_outside_quotes_only() {
        assert_eq!(split_commands(r#"set A "x;y"; run ; # note"#), vec![r#"set A "x;y""#, "run"]);
    }

    #[test]
    fn args_keep_quoted_spaces() {
        assert_eq!(split_args(r#"evidence add "/mnt/mes preuves" --tag dc01"#), vec!["evidence", "add", "/mnt/mes preuves", "--tag", "dc01"]);
    }

    #[test]
    fn terminal_escapes_are_neutralized() {
        assert_eq!(clean("a\x1b[2Jb"), "a\u{FFFD}[2Jb");
    }
}
