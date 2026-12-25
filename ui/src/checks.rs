//! Add-on checks: listed and switched through `vorwatch-checks`, so the rules live in one place.
//! The dashboard cannot add or edit a check; that is done on the command line.

use crate::render::{self, esc, Ctx};
use serde::Deserialize;
use std::fmt::Write;
use std::path::Path;
use std::process::Command;

#[derive(Deserialize)]
struct Check {
    id: String,
    title: String,
    severity: String,
    fix: String,
    enabled: bool,
    applies: bool,
}

#[derive(Deserialize)]
struct Problem {
    file: String,
    why: String,
}

#[derive(Deserialize)]
struct List {
    checks: Vec<Check>,
    problems: Vec<Problem>,
}

fn good_id(s: &str) -> bool {
    (2..=64).contains(&s.len()) && !s.starts_with('-') && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn run(dir: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    let bin = std::env::var_os("VORWATCH_CHECKS_BIN").unwrap_or_else(|| "/usr/local/bin/vorwatch-checks".into());
    Command::new("python3").arg("-I").arg(bin).args(args).env("VORWATCH_DIR", dir).output().map_err(|_| "python3 or vorwatch-checks could not be run".into())
}

fn list(dir: &Path) -> Result<List, String> {
    let out = run(dir, &["list", "--json"])?;
    serde_json::from_slice(&out.stdout).map_err(|_| "vorwatch-checks did not answer".into())
}

/// `turn` is "enable" or "disable"; anything else is refused
pub fn switch(dir: &Path, id: &str, turn: &str) -> Result<(), String> {
    if !good_id(id) || !matches!(turn, "enable" | "disable") {
        return Err("Choose a check and enable or disable.".into());
    }
    let out = run(dir, &[turn, id])?;
    if out.status.success() {
        Ok(())
    } else {
        Err("Not saved. Is that check installed, and may the dashboard write to the data folder?".into())
    }
}

fn body(l: &List, csrf: Option<&str>) -> String {
    let mut o = String::new();
    for p in &l.problems {
        let _ = write!(o, "<section class=\"notice\"><p>Not used: {}: {}</p></section>", esc(&p.file), esc(&p.why));
    }
    if l.checks.is_empty() {
        o.push_str("<div class=\"empty\"><h3>No add-on checks installed</h3><p>Add one on the server: <code>vorwatch checks add FILE</code></p></div>");
        return o;
    }
    o.push_str("<div class=\"card table\"><table><thead><tr><th>Check</th><th>Severity</th><th>State</th><th>Fix</th><th></th></tr></thead><tbody>");
    for c in &l.checks {
        let state = if !c.enabled { "Disabled" } else if c.applies { "Enabled" } else { "Skipped: not this distribution" };
        let turn = if c.enabled { "disable" } else { "enable" };
        let button = csrf.map_or(String::new(), |v| format!(
            "<form method=\"post\" action=\"/checks\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><input type=\"hidden\" name=\"turn\" value=\"{turn}\"><button type=\"submit\">{}</button></form>",
            esc(v), esc(&c.id), if c.enabled { "Disable" } else { "Enable" }));
        let _ = write!(o, "<tr><td>{}<br><span class=\"sub mono\">{}</span></td><td>{}</td><td>{state}</td><td>{}</td><td>{button}</td></tr>",
            esc(&c.title), esc(&c.id), esc(&c.severity), esc(&c.fix));
    }
    o.push_str("</tbody></table></div>");
    o
}

pub fn page(c: &Ctx, dir: Option<&Path>) -> String {
    let csrf = c.user.filter(|_| c.may("POST", "/checks")).map(|u| u.csrf.as_str());
    let mut o = match dir.map(list) {
        None => "<div class=\"empty\"><h3>Sample data</h3><p>Add-on checks are listed for a real data folder.</p></div>".into(),
        Some(Ok(l)) => body(&l, csrf),
        Some(Err(e)) => format!("<section class=\"notice\"><p>Not read: {}</p></section>", esc(&e)),
    };
    if csrf.is_none() {
        o.push_str("<p class=\"sub\">Switching a check needs a team member with the admin role, or use <code>vorwatch checks enable|disable</code>.</p>");
    }
    render::shell(c, "/checks", "Checks", "Your own add-on checks. Built-in checks are not listed here.", &o, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_ids_and_two_words() {
        for id in ["", "a", "--json", "a b", "a;b", "../x", "A1"] {
            assert!(switch(Path::new("."), id, "disable").is_err(), "{id}");
        }
        assert!(switch(Path::new("."), "ok-id", "add").is_err());
    }

    #[test]
    fn text_is_escaped_and_no_button_without_a_token() {
        let l: List = serde_json::from_str(r#"{"checks":[{"id":"x1","title":"<b>","severity":"low","fix":"\"q\"","enabled":true,"applies":true}],"problems":[]}"#).unwrap();
        let plain = body(&l, None);
        assert!(plain.contains("&lt;b&gt;") && !plain.contains("<form"));
        assert!(body(&l, Some("tok")).contains("name=\"csrf\" value=\"tok\""));
    }
}
