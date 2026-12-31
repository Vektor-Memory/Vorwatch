//! decisions.json, shared with `vorwatch triage`: what has been judged and until when. Writing it is the only
//! change the dashboard makes. The ids here are the same ones `vorwatch triage` computes.

use crate::data::{Aside, Finding, Snapshot};
use ring::digest;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ASIDE: [&str; 4] = ["not_affected", "false_positive", "resolved", "accepted"];
pub const JUSTIFY: [&str; 9] = [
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
    // a number here read as "no end date" or "any version"; `vorwatch triage` refuses it
    let texts = ["expires", "version"].iter().all(|k| d.get(*k).is_none_or(|v| v.is_string() || v.is_null()));
    !text(d, "id").is_empty()
        && texts
        && dated
        && (ASIDE.contains(&state) || state == "in_triage" || state == "exploitable")
        && (!ASIDE.contains(&state) || !text(d, "detail").trim().is_empty())
        && (state != "accepted" || (!until.is_empty() && until <= latest))
        && (text(d, "justification").is_empty() || JUSTIFY.contains(&text(d, "justification")))
        && (state != "not_affected" || !text(d, "justification").is_empty())
        && (state != "resolved" || !text(d, "version").is_empty())
}

/// the last decision in `list` that applies to the finding
fn deciding<'a>(list: &[&'a Value], named: &HashMap<&str, Vec<usize>>, f: &Finding) -> Option<&'a Value> {
    let advisories = f.advisories.iter().filter(|_| !f.package.is_empty()).map(String::as_str);
    std::iter::once(f.id.as_str()).chain(advisories)
        .filter_map(|key| named.get(key)?.iter().rev().copied().find(|&i| applies(list[i], f)))
        .max()
        .map(|i| list[i])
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
    // a decision can only apply to a finding whose id or advisory it names: look those up, not the whole list
    let mut named: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, d) in list.iter().enumerate() {
        named.entry(text(d, "id")).or_default().push(i);
    }
    for f in std::mem::take(&mut s.findings) {
        match deciding(&list, &named, &f) {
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

/// the states the dashboard offers; `resolved` needs a version and is left to `vorwatch triage`
pub const OFFERED: [(&str, &str); 3] = [("accepted", "Accepted risk"), ("false_positive", "False positive"), ("not_affected", "Not affected")];

pub struct Verdict<'a> {
    pub state: &'a str,
    /// empty unless one was chosen; `not_affected` needs one
    pub justification: &'a str,
    pub reason: &'a str,
    /// always ends: without the anchor only `vorwatch triage` computes, a code finding is held by its line
    pub days: i64,
}

#[cfg(unix)]
fn try_lock(f: &std::fs::File) -> bool {
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    // LOCK_EX | LOCK_NB
    unsafe { flock(std::os::fd::AsRawFd::as_raw_fd(f), 2 | 4) == 0 }
}

#[cfg(windows)]
fn try_lock(f: &std::fs::File) -> bool {
    #[repr(C)]
    struct Overlapped {
        internal: [usize; 2],
        offset: [u32; 2],
        event: usize,
    }
    extern "system" {
        fn LockFileEx(file: *mut std::ffi::c_void, flags: u32, reserved: u32, low: u32, high: u32, at: *mut Overlapped) -> i32;
    }
    let mut at = Overlapped { internal: [0; 2], offset: [0; 2], event: 0 };
    // exclusive and fail at once, on the first byte: the one `vorwatch triage` locks
    unsafe { LockFileEx(std::os::windows::io::AsRawHandle::as_raw_handle(f), 2 | 1, 0, 1, 0, &mut at) != 0 }
}

/// one writer of decisions.json at a time, `vorwatch triage` included. The system lock on <file>.lock ends with its
/// process, so a lock file left behind stops nobody; it is never removed. Held until the file is dropped.
fn lock(path: &Path, wait: Duration) -> Result<std::fs::File, String> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let name = PathBuf::from(name);
    if std::fs::symlink_metadata(&name).is_ok_and(|m| !m.is_file()) {
        return Err("cannot write decisions.json (its lock file is not a plain file)".into());
    }
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let f = o.open(&name).map_err(|e| format!("cannot write decisions.json ({})", e.kind()))?;
    let end = Instant::now() + wait;
    while !try_lock(&f) {
        if Instant::now() >= end {
            return Err("decisions.json is being written by another program, so nothing was recorded".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(f)
}

const WAIT: Duration = Duration::from_secs(10);

/// one decision for each finding, in one write; nothing is written unless all of them would count
pub fn set_aside(path: &Path, ids: &[String], v: &Verdict, by: &str, now: i64) -> Result<(), String> {
    let mut new = Vec::new();
    for id in ids {
        let mut d = json!({ "id": id, "state": v.state, "detail": v.reason, "expires": date(now + v.days * 86400), "by": by });
        if !v.justification.is_empty() {
            d["justification"] = json!(v.justification);
        }
        if !OFFERED.iter().any(|s| s.0 == v.state) || !usable(&d, &date(now + 366 * 86400)) {
            return Err("that state and justification are not accepted (not affected needs a justification)".into());
        }
        new.push(d);
    }
    let _held = lock(path, WAIT)?;
    append(path, new)
}

/// ends the decision in force on a finding: a later `in_triage` entry wins over it, and the record stays
pub fn undo(path: &Path, f: &Finding, by: &str, now: i64) -> Result<(), String> {
    let _held = lock(path, WAIT)?;
    let list = read(path)?;
    let latest = date(now + 366 * 86400);
    let Some(old) = list.iter().rev().find(|d| usable(d, &latest) && applies(d, f)) else {
        return Err("no decision is in force on that finding".into());
    };
    // what decides which findings it matches is carried over, so the new entry matches the same ones
    let mut d = json!({ "state": "in_triage", "detail": "set aside undone", "by": by });
    for key in ["id", "package", "version", "anchor", "file", "file_sha"] {
        if let Some(value) = old.get(key) {
            d[key] = value.clone();
        }
    }
    append(path, vec![d])
}

/// an unusable file is never overwritten; the caller holds the lock
fn append(path: &Path, new: Vec<Value>) -> Result<(), String> {
    let mut list = read(path)?;
    list.extend(new);
    let body = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_SIZE {
        return Err("decisions.json is full".into());
    }
    // not `vorwatch triage`'s decisions.json.tmp: removing that while it is being written loses or damages the file
    let tmp = path.with_extension(format!("json.ui-{}.tmp", std::process::id()));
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
        assert!(!d("false_positive", json!({ "expires": 20200101 })));
        assert!(!d("false_positive", json!({ "version": 1 })));
    }

    fn accepted(reason: &str, days: i64) -> Verdict<'_> {
        Verdict { state: "accepted", justification: "", reason, days }
    }

    /// `vorwatch triage` reads what was written: it drops a set-aside line and keeps it again after an undo
    #[test]
    fn the_command_reads_verdicts_and_undo() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let line = "FIND\tfiles\tHIGH\t/var/www/a.sql\tdatabase dump in a web folder\twhy\tfix";
        let (scan, dec) = (dir.join("scan.txt"), dir.join("decisions.json"));
        std::fs::write(&scan, format!("{line}\n")).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bin/vorwatch-triage");
        let run = || {
            ["python3", "python"].iter().find_map(|p| {
                std::process::Command::new(p).arg(&script).arg("filter").arg(&scan).arg("--decisions").arg(&dec)
                    .env("VORWATCH_DIR", &dir).output().ok().filter(|o| o.status.success())
            }).map(|o| String::from_utf8_lossy(&o.stdout).contains("database dump"))
        };
        let mut f = crate::data::demo().findings[0].clone();
        f.id = fingerprint("files", "/var/www/a.sql", "database dump in a web folder");
        let t = crate::server::now();
        let v = Verdict { state: "not_affected", justification: "code_not_present", reason: "gone", days: 9 };
        set_aside(&dec, &[f.id.clone()], &v, "oli", t).unwrap();
        let Some(listed) = run() else { return eprintln!("skipped: no python to run vorwatch triage") };
        assert!(!listed, "set aside for the command too");
        undo(&dec, &f, "ada", t).unwrap();
        assert_eq!(run(), Some(true), "back after the undo");
        let kept = read(&dec).unwrap();
        assert_eq!((kept.len(), text(&kept[0], "state"), text(&kept[1], "state")), (2, "not_affected", "in_triage"));
        assert!(undo(&dir.join("none.json"), &f, "ada", t).is_err());
        let bad = Verdict { justification: "", ..v };
        assert!(set_aside(&dec, &[f.id], &bad, "oli", t).is_err());
        assert_eq!(read(&dec).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_index_picks_the_same_decision_as_reading_the_whole_list() {
        let mut f = crate::data::demo().findings[0].clone();
        (f.id, f.package, f.version, f.advisories) = ("v1".into(), "npm:a".into(), "1".into(), vec!["GHSA-1".into(), "CVE-1".into()]);
        let all = [
            json!({ "id": "v1" }), json!({ "id": "CVE-1", "package": "npm:a" }), json!({ "id": "GHSA-1", "package": "npm:a", "version": "2" }),
            json!({ "id": "v1", "anchor": "a" }), json!({ "id": "other" }), json!({ "id": "GHSA-1", "package": "NPM:A" }),
        ];
        // every order of every prefix length, by rotation
        for turn in 0..all.len() {
            for len in 0..=all.len() {
                let list: Vec<&Value> = all.iter().cycle().skip(turn).take(len).collect();
                let mut named: HashMap<&str, Vec<usize>> = HashMap::new();
                list.iter().enumerate().for_each(|(i, d)| named.entry(text(d, "id")).or_default().push(i));
                assert_eq!(deciding(&list, &named, &f), list.iter().rev().find(|d| applies(d, &f)).copied());
            }
        }
    }

    /// `vorwatch triage` writes through decisions.json.tmp: a save here must not take that file away mid-write
    #[test]
    fn the_commands_half_written_file_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-tmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (dec, theirs) = (dir.join("decisions.json"), dir.join("decisions.json.tmp"));
        std::fs::write(&theirs, "[{").unwrap();
        set_aside(&dec, &["v1".into()], &accepted("r", 1), "oli", 1_798_000_000).unwrap();
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "[{");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// the dashboard and `vorwatch triage` saving at once: every decision of both is kept
    #[test]
    fn saves_here_and_by_the_command_at_once_are_all_kept() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dec = dir.join("decisions.json");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bin/vorwatch-triage");
        let python = ["python3", "python"].into_iter()
            .find(|p| std::process::Command::new(p).args(["-c", ""]).status().is_ok_and(|s| s.success()));
        let Some(python) = python else { return eprintln!("skipped: no python to run vorwatch triage") };

        // held here: the command waits, and gives its turn up to nobody
        let held = lock(&dec, WAIT).unwrap();
        assert!(lock(&dec, Duration::from_millis(50)).is_err());
        let command = |n: usize| {
            std::process::Command::new(python).arg(&script).args(["decide", &format!("CVE-2026-{n:04}"), "npm:a", "false_positive", "--detail", "cli"])
                .arg("--decisions").arg(&dec).env("VORWATCH_DIR", &dir).stdout(std::process::Stdio::null()).spawn().unwrap()
        };
        let mut first = command(0);
        std::thread::sleep(Duration::from_millis(1500));
        assert!(first.try_wait().unwrap().is_none() && !dec.exists(), "the command did not wait for the lock");
        drop(held);
        assert!(first.wait().unwrap().success());

        let mut others: Vec<_> = (1..12).map(command).collect();
        let mut here = 0;
        while here < 40 || others.iter_mut().any(|c| c.try_wait().unwrap().is_none()) {
            set_aside(&dec, &[format!("v{here}")], &accepted("ui", 1), "oli", 1_798_000_000).unwrap();
            here += 1;
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(others.iter_mut().all(|c| c.wait().unwrap().success()));
        assert_eq!(read(&dec).unwrap().len(), 12 + here);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn suppressions_expire_and_damage_is_kept() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-dec-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut s = crate::data::demo();
        let (all, first) = (s.findings.len(), s.findings[0].id.clone());
        let t = 1_798_000_000;
        set_aside(&p, &[first.clone()], &accepted("known, fix planned", 2), "oli", t).unwrap();
        apply(&mut s, &p, t + 86400);
        assert_eq!((s.findings.len(), s.aside.len(), s.aside[0].by.as_str()), (all - 1, 1, "oli"));
        let mut later = crate::data::demo();
        apply(&mut later, &p, t + 5 * 86400);
        assert_eq!((later.findings.len(), later.aside.len()), (all, 0));
        std::fs::write(&p, "{broken").unwrap();
        assert!(set_aside(&p, &[first], &accepted("r", 1), "oli", t).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{broken");
        let _ = std::fs::remove_file(p);
    }
}
