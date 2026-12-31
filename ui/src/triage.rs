//! decisions.json, shared with `vorwatch triage`: what has been judged and until when. Writing it is the only
//! change the dashboard makes. The ids here are the same ones `vorwatch triage` computes.

use crate::data::{Aside, Finding, Snapshot};
use ring::digest;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};

const ASIDE: [&str; 4] = ["not_affected", "false_positive", "resolved", "accepted"];
const JUSTIFY: [&str; 9] = [
    "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
    "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
];
const MAX_SIZE: u64 = 1024 * 1024;

pub fn path(dir: &Path) -> PathBuf {
    std::env::var_os("VORWATCH_DECISIONS").map(PathBuf::from).unwrap_or_else(|| dir.join("decisions.json"))
}

/// the file and line of "path:line", written the way triage writes paths
fn place(w: &str) -> (String, u64) {
    let (p, line) = match w.rsplit_once(':') {
        Some((p, n)) if !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) => (p, n.parse().unwrap_or(0)),
        _ => (w, 0),
    };
    let p = p.replace('\\', "/");
    (p.strip_prefix("./").unwrap_or(&p).to_string(), line)
}

fn id(text: String) -> String {
    let d = digest::digest(&digest::SHA256, text.as_bytes());
    let hex: String = d.as_ref().iter().map(|x| format!("{x:02x}")).collect();
    format!("v{}", &hex[..11])
}

pub fn library_id(at: &str, package: &str, advisories: &[String]) -> String {
    let first = advisories.iter().min_by_key(|i| (!i.starts_with("CVE-"), i.as_str())).map_or("", String::as_str);
    id(format!("vuln|{}|{package}|{first}", place(at).0))
}

pub fn fingerprint(check: &str, at: &str, what: &str) -> String {
    let (p, line) = place(at);
    let lower = what.to_lowercase();
    let secret_word = lower.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|x| x == "secret");
    let secret = matches!(check, "secrets" | "git") || secret_word || ["looks like it contains", "private key", "api key"].iter().any(|k| lower.contains(k));
    let mut title = String::new();
    let mut digits = false;
    for c in lower.chars() {
        if !c.is_ascii_digit() {
            title.push(c);
        } else if !digits {
            title.push('N');
        }
        digits = c.is_ascii_digit();
    }
    id(format!("{}|{p}|{title}|{line}", if secret { "secret" } else { "other" }))
}

/// Ok(empty) when there is no file; Err when it is there but unusable
fn read(path: &Path) -> Result<Vec<Value>, String> {
    let bad = || "decisions.json cannot be used".to_string();
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Ok(m) if m.is_file() && m.len() <= MAX_SIZE => {
            std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).ok_or_else(bad)
        }
        _ => Err(bad()),
    }
}

fn text<'a>(d: &'a Value, k: &str) -> &'a str {
    d.get(k).and_then(Value::as_str).unwrap_or("")
}

fn date(t: i64) -> String {
    crate::render::when(t.max(1))[..10].to_string()
}

fn unchanged(file: &str, sha: &str) -> bool {
    if sha.is_empty() || !std::fs::metadata(file).is_ok_and(|m| m.is_file() && m.len() <= MAX_SIZE) {
        return false;
    }
    let Ok(body) = std::fs::read(file) else { return false };
    let hash = ring::digest::digest(&ring::digest::SHA256, &body);
    hash.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>() == sha
}

fn applies(d: &Value, f: &Finding) -> bool {
    // a verdict with an anchor follows its statement, which only `vorwatch triage` can check: the line in its id
    // may hold something else by now, so here it holds only while the file is unchanged
    if d.get("anchor").is_some() && !unchanged(text(d, "file"), text(d, "file_sha")) {
        return false;
    }
    let wanted = text(d, "id");
    if wanted == f.id {
        return true;
    }
    let version = text(d, "version");
    !f.package.is_empty() && f.advisories.iter().any(|a| a == wanted) && text(d, "package").eq_ignore_ascii_case(&f.package) && (version.is_empty() || version == f.version)
}

/// the same rules as triage for which decisions count at all
fn usable(d: &Value, latest: &str) -> bool {
    let (state, until) = (text(d, "state"), text(d, "expires"));
    let dated = until.is_empty() || (until.len() == 10 && until.bytes().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == b'-' } else { c.is_ascii_digit() }));
    !text(d, "id").is_empty()
        && dated
        && (ASIDE.contains(&state) || state == "in_triage" || state == "exploitable")
        && (!ASIDE.contains(&state) || !text(d, "detail").trim().is_empty())
        && (state != "accepted" || (!until.is_empty() && until <= latest))
        && (text(d, "justification").is_empty() || JUSTIFY.contains(&text(d, "justification")))
        && (state != "not_affected" || !text(d, "justification").is_empty())
        && (state != "resolved" || !text(d, "version").is_empty())
}

/// moves findings with a decision in force to `aside`; the last matching one wins, an expired one does not count
pub fn apply(s: &mut Snapshot, path: &Path, now: i64) {
    let list = match read(path) {
        Ok(l) => l,
        Err(e) => return s.not_checked.push(format!("{e}, so nothing was set aside")),
    };
    let today = date(now);
    let latest = date(now + 366 * 86400);
    let list: Vec<&Value> = list.iter().filter(|d| usable(d, &latest)).collect();
    if list.is_empty() {
        return;
    }
    for f in std::mem::take(&mut s.findings) {
        match list.iter().rev().find(|d| applies(d, &f)) {
            Some(d) if ASIDE.contains(&text(d, "state")) && (text(d, "expires").is_empty() || text(d, "expires") >= today.as_str()) => {
                let until = text(d, "expires");
                s.aside.push(Aside {
                    finding: f,
                    state: text(d, "state").into(),
                    until: if until.is_empty() { "changed".into() } else { until.into() },
                    reason: crate::data::clean(text(d, "detail")),
                    by: crate::data::clean(text(d, "by")),
                });
            }
            _ => s.findings.push(f),
        }
    }
}

/// adds one "accepted until" decision; an unusable file is never overwritten
pub fn suppress(path: &Path, id: &str, reason: &str, days: i64, by: &str, now: i64) -> Result<(), String> {
    let mut list = read(path)?;
    list.push(json!({ "id": id, "state": "accepted", "detail": reason, "expires": date(now + days * 86400), "by": by }));
    let body = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_SIZE {
        return Err("decisions.json is full".into());
    }
    let tmp = path.with_extension("json.tmp");
    let fail = |e: std::io::Error| format!("cannot write decisions.json ({})", e.kind());
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp).map_err(fail)?;
    f.write_all(body.as_bytes()).and_then(|()| f.sync_all()).map_err(fail)?;
    std::fs::rename(&tmp, path).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_anchored_verdict_is_not_matched_by_id() {
        let f = &crate::data::demo().findings[0];
        assert!(applies(&json!({ "id": f.id }), f));
        assert!(!applies(&json!({ "id": f.id, "anchor": "a0" }), f));
        let file = std::env::temp_dir().join(format!("vorwatch-ui-anchor-{}", std::process::id()));
        std::fs::write(&file, b"abc").unwrap();
        let d = json!({ "id": f.id, "anchor": "a0", "file": file.to_str().unwrap(),
                        "file_sha": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" });
        assert!(applies(&d, f));
        std::fs::write(&file, b"abcd").unwrap();
        assert!(!applies(&d, f));
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn a_verdict_the_command_would_refuse_is_not_applied() {
        let d = |state: &str, extra: Value| {
            let mut v = json!({ "id": "x", "state": state, "detail": "why", "expires": "2030-06-01" });
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            usable(&v, "2030-12-31")
        };
        assert!(d("accepted", json!({})));
        assert!(!d("accepted", json!({ "expires": "2032-01-01" })));
        assert!(!d("not_affected", json!({})));
        assert!(d("not_affected", json!({ "justification": "code_not_present" })));
        assert!(!d("false_positive", json!({ "justification": "because" })));
    }

    #[test]
    fn suppressions_expire_and_damage_is_kept() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-dec-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut s = crate::data::demo();
        let (all, first) = (s.findings.len(), s.findings[0].id.clone());
        let t = 1_798_000_000;
        suppress(&p, &first, "known, fix planned", 2, "oli", t).unwrap();
        apply(&mut s, &p, t + 86400);
        assert_eq!((s.findings.len(), s.aside.len(), s.aside[0].by.as_str()), (all - 1, 1, "oli"));
        let mut later = crate::data::demo();
        apply(&mut later, &p, t + 5 * 86400);
        assert_eq!((later.findings.len(), later.aside.len()), (all, 0));
        std::fs::write(&p, "{broken").unwrap();
        assert!(suppress(&p, &first, "r", 1, "oli", t).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{broken");
        let _ = std::fs::remove_file(p);
    }
}
