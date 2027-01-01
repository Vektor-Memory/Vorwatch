//! Reads the files Vorwatch keeps in its data folder. Nothing here writes anything.
//! Every string is cleaned and redacted on the way in, so pages, reports and messages never carry a secret value.

use serde::Deserialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// largest part of any one file that is read (the end of it)
const MAX_FILE: u64 = 4 * 1024 * 1024;
const MAX_ALERTS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sev {
    Critical,
    High,
    Medium,
    Low,
    Unrated,
}

impl Sev {
    pub const ALL: [Sev; 5] = [Sev::Critical, Sev::High, Sev::Medium, Sev::Low, Sev::Unrated];
    pub fn parse(s: &str) -> Sev {
        match s {
            "CRITICAL" => Sev::Critical,
            "HIGH" => Sev::High,
            "MEDIUM" | "MODERATE" => Sev::Medium,
            "LOW" => Sev::Low,
            _ => Sev::Unrated,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Sev::Critical => "CRITICAL",
            Sev::High => "HIGH",
            Sev::Medium => "MEDIUM",
            Sev::Low => "LOW",
            Sev::Unrated => "UNRATED",
        }
    }
    /// a different shape per level, so severity never depends on colour
    pub fn shape(self) -> &'static str {
        match self {
            Sev::Critical => "\u{25C6}",
            Sev::High => "\u{25B2}",
            Sev::Medium => "\u{25A0}",
            Sev::Low => "\u{25CF}",
            Sev::Unrated => "\u{25CB}",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub source: &'static str,
    pub check: String,
    pub sev: Sev,
    pub title: String,
    pub place: String,
    pub why: String,
    pub fix: String,
    /// served, public, local, blocked, dormant or unknown
    pub exposure: String,
    pub note: String,
    pub tried: String,
    pub first: String,
    /// the id `vorwatch triage` gives this finding
    pub id: String,
    /// advisory ids, "ecosystem:name" and version: libraries only
    pub advisories: Vec<String>,
    pub package: String,
    pub version: String,
}

/// a finding that a decision in decisions.json sets aside
#[derive(Debug, Clone)]
pub struct Aside {
    pub finding: Finding,
    pub state: String,
    pub until: String,
    pub reason: String,
    pub by: String,
}

impl Finding {
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.source, self.check, self.place, self.title)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Fixed {
    pub check: String,
    #[serde(rename = "where")]
    pub place: String,
    pub what: String,
    pub fixed: String,
    pub first: String,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub time: String,
    pub message: String,
    pub sev: Sev,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Point {
    pub time: i64,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
}

/// one recorded outside call
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Call {
    pub time: String,
    pub service: String,
    pub to: String,
    pub sent: String,
}

#[derive(Debug, Default)]
pub struct Snapshot {
    pub cve: crate::cve::Data,
    /// newest first, at most 50
    pub calls: Vec<Call>,
    /// backup-status.json, written by vorwatch-backup; None when backup checks were never run
    pub backups: Option<Backups>,
    /// (group, ran|off|error, text) from the posture checks
    pub posture: Vec<(String, String, String)>,
    pub findings: Vec<Finding>,
    pub aside: Vec<Aside>,
    pub fixed: Vec<Fixed>,
    pub not_checked: Vec<String>,
    /// results in the lower-precision tier, not in `findings`
    pub extra_tier: u32,
    pub alerts: Vec<Alert>,
    pub history: Vec<Point>,
    /// per project folder results and their trend
    pub projects: crate::projects::Data,
    /// (advisory, place) of libraries the history shows as running
    pub projects_running: Vec<(String, String)>,
    /// time of the last application scan, seconds since 1970; 0 if unknown
    pub scanned_at: i64,
    /// what was found in the data folder; empty means "no data", which is not the same as "clean"
    pub sources: Vec<&'static str>,
    /// how many admin URLs the last scan tested, when the scan says
    pub admin_tested: Option<u32>,
}

/// the same record for every backup tool
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Backups {
    /// time of the last check, seconds since 1970; 0 if there was none
    pub checked: i64,
    /// why the checks do not run any more, when they do not
    pub error: String,
    pub backups: Vec<Backup>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Backup {
    pub name: String,
    pub tool: String,
    /// ok, warning, problem; anything else counts as unknown
    pub state: String,
    pub last_success: Option<i64>,
    pub checks: Vec<BackupCheck>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct BackupCheck {
    /// ok, problem, note or unknown
    pub state: String,
    pub text: String,
    pub severity: String,
    pub fix: String,
}

fn backups(text: &str) -> Option<Backups> {
    let mut b: Backups = serde_json::from_str(text).ok()?;
    b.error = clean(&b.error);
    b.backups.truncate(51);
    for x in &mut b.backups {
        x.name = clean(&x.name);
        x.tool = clean(&x.tool);
        for c in &mut x.checks {
            c.text = clean(&c.text);
            c.fix = clean(&c.fix);
        }
    }
    Some(b)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Scan {
    time: i64,
    findings: Vec<ScanFind>,
    fixed: Vec<Fixed>,
    errors: Vec<ScanErr>,
    tested: Tested,
    #[serde(rename = "extraTier")]
    extra_tier: ExtraTier,
}

/// lower-precision results: listed by `vorwatch app --extra-tier`, counted here
#[derive(Deserialize, Default)]
#[serde(default)]
struct ExtraTier {
    count: u32,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Tested {
    admin: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ScanFind {
    check: String,
    sev: String,
    #[serde(rename = "where")]
    place: String,
    what: String,
    why: String,
    fix: String,
    exposure: String,
    note: String,
    tried: String,
    first: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ScanErr {
    check: String,
    message: String,
}

fn secretish_name(n: &str) -> bool {
    let n = n.to_ascii_lowercase();
    ["secret", "token", "password", "passwd", "apikey", "api_key", "api-key", "access_key", "private_key", "_key"]
        .iter()
        .any(|k| n.contains(k))
}

fn looks_like_key(w: &str) -> bool {
    const PREFIX: [&str; 12] = ["sk-", "sk_live_", "rk_live_", "ghp_", "gho_", "ghs_", "github_pat_", "glpat-", "xox", "AKIA", "AIza", "eyJ"];
    let w = w.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    w.len() >= 16 && PREFIX.iter().any(|p| w.starts_with(p))
}

/// "123456789:AA..." as Telegram bot tokens are written
fn bot_token(w: &str) -> bool {
    w.split_once(':').is_some_and(|(a, b)| {
        a.len() >= 6 && a.bytes().all(|c| c.is_ascii_digit()) && b.len() >= 30 && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    })
}

fn redact_word(w: &str) -> String {
    if bot_token(w) || w.split(['=', ':', ',', '"', '\'']).any(looks_like_key) {
        return "[redacted]".into();
    }
    // credentials and query strings inside addresses
    if let Some(i) = w.find("://") {
        let (head, rest) = w.split_at(i + 3);
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (mut host, tail) = (rest[..end].to_string(), &rest[end..]);
        if let Some(at) = host.rfind('@') {
            host = format!("[redacted]{}", &host[at..]);
        }
        // the path of a chat webhook is itself the secret
        let lower = host.to_ascii_lowercase();
        if (lower.contains("hooks.slack.com") || lower.contains("discord.com") || lower.contains("api.telegram.org")) && tail.len() > 1 {
            return format!("{head}{host}/[redacted]");
        }
        let tail = match tail.find('?') {
            Some(q) => format!("{}?[redacted]", &tail[..q]),
            None => tail.to_string(),
        };
        return format!("{head}{host}{tail}");
    }
    if let Some(i) = w.find('=') {
        let (name, value) = (&w[..i], &w[i + 1..]);
        if secretish_name(name) && value.len() >= 4 {
            return format!("{name}=[redacted]");
        }
    }
    // password:value and "password":"value"
    if let Some((name, value)) = w.split_once(':') {
        let bare = name.trim_matches(['"', '\'', '{', ',']);
        if secretish_name(bare) && !bare.contains(['/', '.', '-']) && value.trim_matches(['"', '\'', ',', '}']).len() >= 4 {
            return format!("{name}:[redacted]");
        }
    }
    w.to_string()
}

/// drop control and text-direction characters, then mask anything that looks like a secret value
pub fn clean(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control() && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}' | '\u{FEFF}'))
        .take(1500)
        .collect();
    if s.contains("PRIVATE KEY-----") {
        return "[redacted private key]".into();
    }
    // most values hold nothing any rule below can match: no ':' or '=', no long word, no option or bearer word
    if !s.contains([':', '=']) && s.split(' ').all(|w| w.len() < 16 && !w.starts_with("--")) && !s.as_bytes().windows(6).any(|w| w.eq_ignore_ascii_case(b"bearer")) {
        return s;
    }
    let mut out = Vec::new();
    let mut hide_next = false;
    for w in s.split(' ') {
        if hide_next && w.len() >= 8 {
            out.push("[redacted]".to_string());
        } else {
            out.push(redact_word(w));
        }
        let l = w.to_ascii_lowercase();
        hide_next = matches!(l.as_str(), "bearer" | "--password" | "--token" | "--secret" | "password:" | "passwd:" | "token:" | "secret:" | "api_key:" | "apikey:")
            // name = value, written with spaces
            || ((l == "=" || l == ":") && out.len() > 1 && secretish_name(&out[out.len() - 2]))
            || (l == "basic" && out.len() > 1 && out[out.len() - 2].eq_ignore_ascii_case("authorization:"));
    }
    out.join(" ")
}

fn limit(path: &Path) -> u64 {
    if path.ends_with("cve-history.json") {
        8 * MAX_FILE
    } else {
        MAX_FILE
    }
}

fn read_tail(path: &Path) -> Option<String> {
    let limit = limit(path);
    // a link is not followed: whoever owns the data folder must not choose what else is shown
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut f = File::open(path).ok()?;
    if meta.len() > limit {
        f.seek(SeekFrom::Start(meta.len() - limit)).ok()?;
    }
    let mut buf = Vec::new();
    f.take(limit).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

pub fn load(dir: &Path) -> Snapshot {
    read_dir_with(dir, |_| ())
}

/// what tells one version of a file from another; anything that cannot be looked at is its own value
type Stamp = Option<(u64, Option<std::time::SystemTime>, bool, (i64, i64, u64))>;

fn stamp(path: &Path) -> Stamp {
    let m = std::fs::symlink_metadata(path).ok()?;
    // change time and inode also catch a permission change or a replaced file of the same size and time
    #[cfg(unix)]
    let more = {
        use std::os::unix::fs::MetadataExt;
        (m.ctime(), m.ctime_nsec(), m.ino())
    };
    #[cfg(not(unix))]
    let more = (0, 0, 0);
    Some((m.len(), m.modified().ok(), m.is_file(), more))
}

struct Kept {
    dir: std::path::PathBuf,
    /// set-aside decisions expire by date
    day: i64,
    files: Vec<(std::path::PathBuf, Stamp)>,
    snapshot: Arc<Snapshot>,
}

/// `load`, reused while every file it looked at is as it was
pub fn load_cached(dir: &Path) -> Arc<Snapshot> {
    static KEPT: Mutex<Option<Kept>> = Mutex::new(None);
    // held while loading, so requests arriving together parse the files once
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let day = crate::server::now().div_euclid(86400);
    if let Some(k) = kept.as_ref() {
        if k.dir == dir && k.day == day && k.files.iter().all(|(p, s)| stamp(p) == *s) {
            return k.snapshot.clone();
        }
    }
    let decisions = crate::triage::path(dir);
    let mut files = vec![(decisions.clone(), stamp(&decisions))];
    // each stamp is taken before its file is read, so a write during the load is seen next time
    let snapshot = Arc::new(read_dir_with(dir, |p| files.push((p.to_path_buf(), stamp(p)))));
    *kept = Some(Kept { dir: dir.to_path_buf(), day, files, snapshot: snapshot.clone() });
    snapshot
}

fn read_dir_with(dir: &Path, mut seen: impl FnMut(&Path)) -> Snapshot {
    let seen = std::cell::RefCell::new(&mut seen);
    // results and errors; of a log (.log, .jsonl) the end is what is wanted
    let cut = std::cell::RefCell::new(Vec::new());
    let mut s = from_reader(|name| {
        let p = dir.join(name);
        (seen.borrow_mut())(&p);
        // the end of a log is still a log; the end of a JSON file is nothing
        if name.ends_with(".json") && std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file() && m.len() > limit(&p)) {
            return Err(format!("is over {} MB, too large for the dashboard, so it is not loaded", limit(&p) >> 20));
        }
        match read_tail(&p) {
            Some(t) => {
                if name.ends_with(".txt") && std::fs::symlink_metadata(&p).is_ok_and(|m| m.len() > limit(&p)) {
                    cut.borrow_mut().push(format!("{name} is over {} MB, so only its end is read and what comes before is not shown", limit(&p) >> 20));
                }
                Ok(Some(t))
            }
            // "not there" is fine; anything else (usually permissions) must be shown
            None => match std::fs::symlink_metadata(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Err("could not be read (check file permissions)".into()),
            },
        }
    });
    s.not_checked.extend(cut.into_inner());
    s.not_checked.dedup();
    if let Some(h) = &s.cve.history {
        s.projects_running = h.entries.iter().filter(|e| e.run == "running" && e.gone.is_empty()).map(|e| (e.id.clone(), e.place.clone())).collect();
    }
    crate::triage::apply(&mut s, &crate::triage::path(dir), crate::server::now());
    s
}

/// sample data built into the binary, for --demo
pub fn demo() -> Snapshot {
    from_reader(|name| {
        Ok(match name {
            "app-scan.json" => Some(include_str!("../demo/app-scan.json")),
            "vuln-cache.txt" => Some(include_str!("../demo/vuln-cache.txt")),
            "kev-cache.txt" => Some(include_str!("../demo/kev-cache.txt")),
            "epss-cache.json" => Some(include_str!("../demo/epss-cache.json")),
            "cve-history.json" => Some(include_str!("../demo/cve-history.json")),
            "app-history.jsonl" => Some(include_str!("../demo/app-history.jsonl")),
            "libs-findings.txt" => Some(include_str!("../demo/libs-findings.txt")),
            "projects.json" => Some(include_str!("../demo/projects.json")),
            "projects-history.jsonl" => Some(include_str!("../demo/projects-history.jsonl")),
            "libs-stats.txt" => Some("npm: 214 packages from 1 source(s)"),
            "software-findings.txt" => Some(include_str!("../demo/software-findings.txt")),
            "software-error-state.txt" => Some(include_str!("../demo/software-error-state.txt")),
            "alerts.log" => Some(include_str!("../demo/alerts.log")),
            "backup-status.json" => Some(include_str!("../demo/backup-status.json")),
            _ => None,
        }
        .map(str::to_string))
    })
}

/// "does any line added so far end with this?" without reading every line: kept back to front and sorted
#[derive(Default)]
struct Endings(std::collections::BTreeSet<String>);

impl Endings {
    fn add(&mut self, line: &str) {
        self.0.insert(line.chars().rev().collect());
    }

    fn has(&self, end: &str) -> bool {
        let back: String = end.chars().rev().collect();
        self.0.range(back.clone()..).next().is_some_and(|x| x.starts_with(&back))
    }
}

fn from_reader(read: impl Fn(&str) -> Result<Option<String>, String>) -> Snapshot {
    let mut s = Snapshot::default();
    let mut unreadable = Vec::new();
    let mut get = |name: &'static str, sources: &mut Vec<&'static str>| match read(name) {
        Ok(Some(t)) => {
            sources.push(name);
            Some(t)
        }
        Ok(None) => None,
        Err(why) => {
            unreadable.push(format!("{name} {why}"));
            None
        }
    };

    let mut text_only = false;
    let json = get("app-scan.json", &mut s.sources);
    match json.as_deref().map(serde_json::from_str::<Scan>) {
        Some(Ok(scan)) => app_from_json(&mut s, scan),
        other => {
            if other.is_some() {
                // a source is a file whose results are shown
                s.sources.retain(|x| *x != "app-scan.json");
                s.not_checked.push("app-scan.json is damaged, so it is not loaded".into());
            }
            // written by Vorwatch without the JSON export: four lines per finding
            if let Some(t) = get("app-findings.txt", &mut s.sources) {
                app_from_text(&mut s, &t);
                text_only = true;
            }
        }
    }
    if let Some(t) = get("libs-findings.txt", &mut s.sources) {
        libs(&mut s, &t);
    }
    get("libs-stats.txt", &mut s.sources);
    if let Some(t) = get("projects.json", &mut s.sources) {
        if !crate::projects::read(&mut s.projects, &t) {
            s.not_checked.push("projects.json is damaged, so project results are not shown".into());
        }
    }
    if let Some(t) = get("projects-history.jsonl", &mut s.sources) {
        crate::projects::read_history(&mut s.projects, &t);
    }
    type Reader = fn(&mut crate::cve::Data, &str);
    let cve_files: [(&'static str, Reader); 4] = [
        ("system-advisories.txt", crate::cve::read_advisories),
        ("vuln-cache.txt", crate::cve::read_os_cache),
        ("kev-cache.txt", crate::cve::read_kev),
        ("epss-cache.json", crate::cve::read_epss),
    ];
    for (name, read_into) in cve_files {
        if let Some(t) = get(name, &mut s.sources) {
            read_into(&mut s.cve, &t);
        }
    }
    if let Some(t) = get("cve-history.json", &mut s.sources) {
        crate::cve::read_history(&mut s.cve, &t);
    }
    get("software-stats.txt", &mut s.sources);
    if let Some(t) = get("software-findings.txt", &mut s.sources) {
        software(&mut s, &t);
    }
    let mut said = Endings::default();
    s.not_checked.iter().for_each(|x| said.add(x));
    for (file, what) in [("libs-error-state.txt", "libraries"), ("software-error-state.txt", "software"), ("app-error-state.txt", "applications")] {
        if let Some(t) = get(file, &mut s.sources) {
            for l in t.lines().filter(|l| !l.trim().is_empty()) {
                let l = clean(l);
                if !said.has(&l) {
                    let line = format!("{what}: {l}");
                    said.add(&line);
                    s.not_checked.push(line);
                }
            }
        }
    }
    if let Some(t) = get("alerts.log", &mut s.sources) {
        let mut a: Vec<Alert> = t.lines().filter_map(alert).collect();
        let skip = a.len().saturating_sub(MAX_ALERTS);
        a.drain(..skip);
        a.reverse();
        s.alerts = a;
    }
    if let Some(t) = get("extra-stats.txt", &mut s.sources) {
        for line in t.lines() {
            let p: Vec<&str> = line.splitn(3, '\t').collect();
            if p.len() == 3 {
                s.posture.push((clean(p[0]), clean(p[1]), clean(p[2])));
                if p[1] == "error" {
                    s.not_checked.push(format!("{}: {}", clean(p[0]), clean(p[2])));
                }
            }
        }
    }
    if let Some(t) = get("extra-findings.txt", &mut s.sources) {
        posture(&mut s, &t);
    }
    if let Some(t) = get("backup-status.json", &mut s.sources) {
        s.backups = backups(&t);
        if s.backups.is_none() {
            s.not_checked.push("backup-status.json is damaged, so backup results are not shown".into());
        }
    }
    if let Some(t) = get("outbound.jsonl", &mut s.sources) {
        s.calls = t.lines().rev().filter_map(|l| serde_json::from_str::<Call>(l).ok()).take(50)
            .map(|c| Call { time: clean(&c.time), service: clean(&c.service), to: clean(&c.to), sent: clean(&c.sent) }).collect();
    }
    if let Some(t) = get("app-history.jsonl", &mut s.sources) {
        s.history = t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    }
    s.not_checked.extend(unreadable);
    if text_only && s.not_checked.iter().any(|m| m.starts_with("app-scan.json ")) {
        s.not_checked.push("app-findings.txt is shown instead; it holds no reachability, dates or fixed findings".into());
    }
    s.findings.sort_by(|a, b| {
        let rank = |f: &Finding| match f.exposure.as_str() {
            "served" => 0,
            "public" => 1,
            "unknown" => 2,
            "local" => 3,
            _ => 4,
        };
        (a.sev, rank(a), &a.title).cmp(&(b.sev, rank(b), &b.title))
    });
    s
}

fn dash(s: &str) -> String {
    if s == "-" {
        String::new()
    } else {
        clean(s)
    }
}

fn app_from_json(s: &mut Snapshot, scan: Scan) {
    s.scanned_at = scan.time;
    s.admin_tested = scan.tested.admin;
    s.extra_tier = scan.extra_tier.count;
    for f in scan.findings {
        s.findings.push(Finding {
            id: crate::triage::fingerprint(&f.check, &f.place, &f.what),
            advisories: Vec::new(),
            package: String::new(),
            version: String::new(),
            source: "application",
            check: clean(&f.check),
            sev: Sev::parse(&f.sev),
            title: clean(&f.what),
            place: clean(&f.place),
            why: clean(&f.why),
            fix: clean(&f.fix),
            exposure: clean(&f.exposure),
            note: dash(&f.note),
            tried: dash(&f.tried),
            first: clean(&f.first),
        });
    }
    for x in scan.fixed {
        s.fixed.push(Fixed { check: clean(&x.check), place: clean(&x.place), what: clean(&x.what), fixed: clean(&x.fixed), first: clean(&x.first) });
    }
    for e in scan.errors {
        s.not_checked.push(format!("{}: {}", clean(&e.check), clean(&e.message)));
    }
}

fn app_from_text(s: &mut Snapshot, text: &str) {
    let mut open = false;
    for line in text.lines() {
        if let Some((sev, rest)) = line.split_once(" APP-WATCH: ") {
            let (check, rest) = rest.split_once(" - ").unwrap_or(("", rest));
            let (place, what) = rest.split_once(": ").unwrap_or(("", rest));
            open = true;
            s.findings.push(Finding {
                id: crate::triage::fingerprint(check, place, what),
                advisories: Vec::new(),
                package: String::new(),
                version: String::new(),
                source: "application",
                check: clean(check),
                sev: Sev::parse(sev),
                title: clean(what),
                place: clean(place),
                why: String::new(),
                fix: String::new(),
                exposure: "unknown".into(),
                note: String::new(),
                tried: String::new(),
                first: String::new(),
            });
        } else if let (true, Some(f)) = (open, s.findings.last_mut()) {
            let t = line.trim_start();
            if let Some(v) = t.strip_prefix("why it matters: ") {
                f.why = clean(v);
            } else if let Some(v) = t.strip_prefix("how to fix: ") {
                f.fix = clean(v);
            } else if let Some(v) = t.strip_prefix("tried: ") {
                f.tried = dash(v);
            }
        }
    }
}

/// FIND, ecosystem, name, version, advisory, severity, fixed in, where, CVEs
fn libs(s: &mut Snapshot, text: &str) {
    for line in text.lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 8 || p[0] != "FIND" {
            continue;
        }
        let cves = p.get(8).copied().unwrap_or("");
        // a fixed version starts with a digit (or v1.2); anything else is a sentence or a blank
        let holder = crate::cve::carrier(p[7]);
        let fix = if p[6].trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()) && !holder.is_empty() {
            format!("Update {holder}, which carries this copy of {}, to a release with {} or later. Installing {} on its own does not replace the copy.", p[2], p[6], p[2])
        } else if p[6].trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()) {
            format!("Upgrade {} to {} or later, then restart what uses it.", p[2], p[6])
        } else {
            format!("No fixed version is listed. Read https://osv.dev/vulnerability/{}", p[4])
        };
        let advisories: Vec<String> = std::iter::once(p[4]).chain(cves.split([',', ' ']).filter(|x| !x.is_empty())).map(str::to_string).collect();
        let package = p[2].to_lowercase();
        let fixed = if p[6].trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()) { clean(p[6]) } else { String::new() };
        s.findings.push(Finding {
            id: crate::triage::library_id(p[7], &package, &advisories),
            advisories,
            package: format!("{}:{package}", p[1]),
            version: p[3].to_string(),
            source: "library",
            check: clean(p[1]),
            sev: Sev::parse(p[5]),
            title: clean(&format!("{} {} has {}{}", p[2], p[3], p[4], if cves.is_empty() { String::new() } else { format!(" ({cves})") })),
            place: clean(p[7]),
            why: "A published vulnerability affects the installed version of this library.".into(),
            fix: clean(&fix),
            exposure: "unknown".into(),
            note: String::new(),
            tried: String::new(),
            first: String::new(),
        });
        if let Some(f) = s.findings.last() {
            s.cve.fixed.insert(f.key(), (fixed, clean(p[2])));
        }
    }
}

fn software(s: &mut Snapshot, text: &str) {
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (kind, msg) = line.split_once(": ").unwrap_or(("SOFTWARE", line));
        let (title, fix) = msg.split_once(" - ").unwrap_or((msg, "Upgrade to a supported release."));
        s.findings.push(Finding {
            id: crate::triage::fingerprint(kind, "this server", title),
            advisories: Vec::new(),
            package: String::new(),
            version: String::new(),
            source: "software",
            check: clean(kind),
            sev: if msg.contains("out of support") { Sev::High } else { Sev::Medium },
            title: clean(title),
            place: "this server".into(),
            why: "Old releases stop getting security fixes.".into(),
            fix: clean(fix),
            exposure: "unknown".into(),
            note: String::new(),
            tried: String::new(),
            first: String::new(),
        });
    }
}

/// group, check, severity, where, what, why, fix
fn posture(s: &mut Snapshot, text: &str) {
    for line in text.lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 7 {
            continue;
        }
        // lower precision: counted, not listed, as the command line does
        if p.get(7).is_some_and(|n| n.starts_with("extra tier")) {
            s.extra_tier += 1;
            continue;
        }
        s.findings.push(Finding {
            id: crate::triage::fingerprint(p[1], p[3], p[4]),
            advisories: Vec::new(),
            package: String::new(),
            version: String::new(),
            source: "posture",
            check: clean(p[0]),
            sev: Sev::parse(p[2]),
            title: clean(p[4]),
            place: clean(p[3]),
            why: clean(p[5]),
            fix: clean(p[6]),
            exposure: "unknown".into(),
            note: String::new(),
            tried: String::new(),
            first: String::new(),
        });
    }
}

/// "[2026-12-23 10:00:00 UTC] ALERT: message [T1190]"
fn alert(line: &str) -> Option<Alert> {
    let (time, msg) = line.strip_prefix('[')?.split_once("] ALERT: ")?;
    let has = |w: &[&str]| w.iter().any(|x| msg.contains(x));
    let sev = if has(&["threat blocklist", "KNOWN-BAD IP", "Critical file hash", "Rootkit scan", "Known Exploited", "ROOTKIT-SIGNS", "(CRITICAL)"]) {
        Sev::Critical
    } else if msg.starts_with("APP-WATCH") || has(&["(HIGH)", "-SCAN-ERROR", "Path-scanning", "EXPOSURE-WATCH"]) {
        Sev::High
    } else {
        Sev::Medium
    };
    Some(Alert { time: clean(time), message: clean(msg), sev })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endings_answer_like_reading_every_line() {
        let lines = ["libraries: npm: timed out", "a: \u{e9} x", "x"];
        let mut e = Endings::default();
        lines.iter().for_each(|l| e.add(l));
        for q in ["timed out", "npm: timed out", "\u{e9} x", "x", "libraries: npm: timed out", "out ", "y", "zlibraries: npm: timed out"] {
            assert_eq!(e.has(q), lines.iter().any(|l| l.ends_with(q)), "{q}");
        }
    }

    #[test]
    fn demo_loads_every_source() {
        let s = demo();
        assert!(s.findings.iter().any(|f| f.source == "application" && f.exposure == "served"));
        assert!(s.findings.iter().any(|f| f.source == "library" && f.sev == Sev::Critical));
        assert!(s.findings.iter().any(|f| f.source == "software"));
        assert!(!s.fixed.is_empty() && !s.alerts.is_empty() && !s.history.is_empty() && !s.not_checked.is_empty());
        assert_eq!(s.findings[0].sev, Sev::Critical);
    }

    #[test]
    fn text_results_are_read_when_there_is_no_json() {
        let s = from_reader(|n| {
            Ok((n == "app-findings.txt").then(|| {
                "HIGH APP-WATCH: files - /var/www/a.sql: database dump in a web folder\r\n      why it matters: anyone can fetch it\r\n      how to fix: move it\r\n      tried: -\r\n".to_string()
            }))
        });
        let f = &s.findings[0];
        assert_eq!((f.place.as_str(), f.fix.as_str(), f.tried.as_str()), ("/var/www/a.sql", "move it", ""));
    }

    #[test]
    fn secrets_are_masked() {
        for bad in [
            "remote https://bob:hunter2pass@github.com/x.git",
            "GET https://x.test/a?token=hunter2pass",
            "API_TOKEN=hunter2pass",
            "Authorization: Bearer hunter2passhunter2",
            "key ghp_hunter2passhunter2pass",
            "https://hooks.slack.com/services/T0/B0/hunter2pass",
            "password:hunter2pass",
            "{\"password\":\"hunter2pass\"}",
            "Password: hunter2pass",
            "mysql --password hunter2pass",
            "Authorization: Basic hunter2passhunter2",
            "AUTH=ghp_hunter2passhunter2pass",
            "123456789:hunter2passhunter2passhunter2pass",
        ] {
            assert!(!clean(bad).contains("hunter2"), "{bad} -> {}", clean(bad));
        }
        assert_eq!(clean("process.env.STRIPE_SECRET is compared"), "process.env.STRIPE_SECRET is compared");
        assert_eq!(clean("TOKEN-WATCH: CF_API_TOKEN has not been rotated"), "TOKEN-WATCH: CF_API_TOKEN has not been rotated");
        assert_eq!(clean("/srv/a/api_key.txt:1234 is readable"), "/srv/a/api_key.txt:1234 is readable");
        assert_eq!(clean("a\u{1b}[31m\u{202e}b"), "a[31mb");
    }

    #[test]
    fn extra_tier_posture_results_are_counted_not_listed() {
        let s = from_reader(|n| Ok((n == "extra-findings.txt").then(|| "config\tdocker\tLOW\t/srv/a:1\tx\tw\tf\textra tier\n".to_string())));
        assert_eq!((s.findings.len(), s.extra_tier), (0, 1));
    }

    #[test]
    fn posture_and_calls_are_read() {
        let s = from_reader(|n| {
            Ok(match n {
                "extra-findings.txt" => Some("config\tdocker\tHIGH\t/srv/a/Dockerfile:3\truns as root\tw\tf\nshort\tline\n"),
                "extra-stats.txt" => Some("config\tran\t2 files\nrepo\terror\tcould not read\ncloud\toff\tct is off\n"),
                "outbound.jsonl" => Some("{\"time\":\"t1\",\"service\":\"kev\",\"to\":\"www.cisa.gov\",\"sent\":\"nothing\"}\nbroken\n"),
                _ => None,
            }
            .map(str::to_string))
        });
        assert_eq!((s.findings.len(), s.findings[0].check.as_str(), s.calls.len(), s.posture.len()), (1, "config", 1, 3));
        assert!(s.not_checked.iter().any(|m| m == "repo: could not read"));
    }

    #[test]
    fn a_cut_findings_file_is_said_not_to_be_fully_checked() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-cut-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pad = "\n".repeat(MAX_FILE as usize + 1);
        let first = [
            ("libs-findings.txt", "FIND\tnpm\tfirst\t1.0\tGHSA-1\tCRITICAL\t2.0\t/srv/a\t\n"),
            ("app-findings.txt", "CRITICAL APP-WATCH: code - /srv/a.py:1: first\n"),
            ("extra-findings.txt", "config\tdocker\tHIGH\t/srv/Dockerfile:1\tfirst\tw\tf\n"),
            ("software-findings.txt", "SOFTWARE-EOL-WATCH: first is out of support\n"),
        ];
        for (name, row) in first {
            std::fs::write(dir.join(name), format!("{row}{pad}")).unwrap();
        }
        // a log is read from its end on purpose
        std::fs::write(dir.join("alerts.log"), &pad).unwrap();
        std::fs::write(dir.join("extra-stats.txt"), "config\tran\t2 files\n").unwrap();
        let s = load(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        for (name, _) in first {
            assert!(s.not_checked.iter().any(|m| m.starts_with(&format!("{name} is over 4 MB"))), "{name}: {:?}", s.not_checked);
        }
        assert!(!s.not_checked.iter().any(|m| m.starts_with("alerts.log")));
        for key in ["library", "software", "config", "code"] {
            assert!(crate::render::checked(&s, key).0 != crate::render::Checked::Yes, "{key}");
        }
    }

    #[test]
    fn backup_results_are_read_and_masked() {
        let load = |t: &'static str| from_reader(move |n| Ok((n == "backup-status.json").then(|| t.to_string())));
        let s = load(r#"{"schema":1,"checked":5,"told":[],"backups":[{"name":"a","tool":"restic","state":"ok","last_success":null,"extra":1,
            "checks":[{"id":"x","state":"note","text":"token=hunter2pass","severity":"","fix":""}]}]}"#);
        let b = s.backups.unwrap();
        assert_eq!((b.checked, b.backups.len(), b.backups[0].last_success), (5, 1, None));
        assert!(!b.backups[0].checks[0].text.contains("hunter2"));
        let s = load("{broken");
        assert!(s.backups.is_none() && s.not_checked[0].starts_with("backup-status.json is damaged"));
    }

    #[test]
    fn missing_folder_is_no_data() {
        let s = load(Path::new("definitely-not-here"));
        assert!(s.sources.is_empty() && s.findings.is_empty());
    }
}
