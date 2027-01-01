//! Reads the reports `vorwatch fleet export` writes, one NAME.json per server. Signatures are checked the same
//! way `vorwatch fleet view` does it. Nothing here writes or connects.

use crate::data::{clean, Sev};
use ring::hmac;
use serde_json::Value;
use std::fmt::Write;
use std::path::Path;

const LIMIT: u64 = 16 * 1024 * 1024;
const MAX_SERVERS: usize = 200;
const FILES: [&str; 4] = ["app-findings.txt", "libs-findings.txt", "software-findings.txt", "extra-findings.txt"];
const STALE: i64 = 36 * 3600;

pub struct Server {
    pub name: String,
    /// set when the report is not trusted or usable
    pub problem: String,
    pub notes: Vec<String>,
    /// severity, what, where
    pub findings: Vec<(Sev, String, String)>,
}

fn small_file(p: &Path, limit: u64) -> Option<String> {
    let m = std::fs::symlink_metadata(p).ok()?;
    (m.is_file() && m.len() <= limit).then(|| std::fs::read_to_string(p).ok()).flatten()
}

/// the body as Python writes it for signing: sorted keys, no spaces, ASCII only
fn canonical(body: &Value) -> String {
    let mut o = String::new();
    for c in body.to_string().chars() {
        if c < '\u{7f}' {
            o.push(c);
        } else {
            for u in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(o, "\\u{u:04x}");
            }
        }
    }
    o
}

fn good_name(n: &str) -> bool {
    n.len() <= 63 && n.starts_with(|c: char| c.is_ascii_alphanumeric()) && n.bytes().all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn one(folder: &Path, file: &str, now: i64, seen: &Value) -> Server {
    let stem = file.strip_suffix(".json").unwrap_or(file);
    let mut v = Server { name: clean(stem), problem: String::new(), notes: Vec::new(), findings: Vec::new() };
    let bad = |mut v: Server, why: &str| {
        v.problem = why.into();
        v
    };
    let Some(doc) = small_file(&folder.join(file), LIMIT).and_then(|t| serde_json::from_str::<Value>(&t).ok()) else {
        return bad(v, "could not be read");
    };
    let body = &doc["body"];
    let (Some(name), Some(stamp), Some(sources)) = (body["server"].as_str(), body["time"].as_i64(), body["sources"].as_object()) else {
        return bad(v, "unknown format");
    };
    if body["format"] != 1 || !good_name(name) {
        return bad(v, "unknown format");
    }
    if name != stem {
        return bad(v, "the file name does not match the server name inside it");
    }
    let own = folder.join("keys").join(format!("{name}.key"));
    let key_file = if own.is_file() { Some(own) } else { std::env::var_os("VORWATCH_FLEET_KEY_FILE").map(Into::into) };
    if let Some(k) = key_file {
        let key = small_file(&k, 4096).map(|k| k.trim().to_string()).filter(|k| k.len() >= 32);
        let sig = doc["hmac"].as_str().and_then(unhex);
        let right = key.zip(sig).is_some_and(|(k, s)| hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, k.as_bytes()), canonical(body).as_bytes(), &s).is_ok());
        if !right {
            return bad(v, "not signed with this server's key, so it was not read");
        }
    } else {
        v.notes.push("unsigned: anyone who can write the folder can change it".into());
    }
    if now.saturating_sub(stamp) > STALE {
        v.notes.push(format!("old report: {} hours", now.saturating_sub(stamp) / 3600));
    }
    if stamp.saturating_sub(now) > 600 {
        v.notes.push("its clock is ahead of this one".into());
    }
    if seen[name].as_i64().is_some_and(|t| stamp < t) {
        v.notes.push("this report is older than one seen before".into());
    }
    if FILES.iter().all(|n| sources.get(*n).is_none_or(Value::is_null)) {
        v.problem = "no scan results in it, so nothing was checked".into();
    }
    for n in FILES {
        let Some(s) = sources.get(n).filter(|s| !s.is_null()) else {
            let why = if sources.contains_key(n) { "never written" } else { "not sent (that server runs an older version)" };
            v.notes.push(format!("{n}: {why}"));
            continue;
        };
        let age = now.saturating_sub(s["checked"].as_i64().unwrap_or(0));
        if age > STALE {
            v.notes.push(format!("{n}: not updated for {} hours", age / 3600));
        }
        if s["cut"] == true {
            v.notes.push(format!("{n}: cut off"));
        }
        for line in s["lines"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let mut p: Vec<&str> = line.split('\t').collect();
            // an older server's app rows are "FIND SEV check - where: what"
            if p[0] == "FIND" && n == "app-findings.txt" && p.len() == 3 {
                let (check, rest) = p[2].split_once(" - ").unwrap_or(("", p[2]));
                let (place, what) = rest.split_once(": ").unwrap_or(("", rest));
                p = vec!["FIND", check, p[1], place, what];
            }
            match p[0] {
                "FIND" if n == "libs-findings.txt" && p.len() >= 8 => {
                    // the same title data.rs writes, so the two merge
                    let cves = p.get(8).filter(|c| !c.is_empty()).map_or(String::new(), |c| format!(" ({c})"));
                    v.findings.push((Sev::parse(p[5]), clean(&format!("{} {} has {}{cves}", p[2], p[3], p[4])), clean(p[7])))
                }
                "FIND" if p.len() >= 5 => v.findings.push((Sev::parse(p[2]), clean(p[4]), clean(p[3]))),
                "ERR" => v.notes.push(format!("{n} could not check: {}", clean(&p[1..].join(" ")))),
                _ => {}
            }
        }
    }
    v.findings.sort_by_key(|f| f.0);
    v
}

pub fn load(folder: &Path, now: i64) -> Vec<Server> {
    let seen: Value = small_file(&folder.join(".seen"), LIMIT).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let mut files: Vec<String> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".json"))
        .collect();
    files.sort();
    let mut out: Vec<Server> = files.iter().take(MAX_SERVERS).map(|f| one(folder, f, now, &seen)).collect();
    if files.len() > MAX_SERVERS {
        let problem = format!("{} more reports were not read (the limit is {MAX_SERVERS}), so their findings are missing here", files.len() - MAX_SERVERS);
        out.push(Server { name: "(not read)".into(), problem, notes: Vec::new(), findings: Vec::new() });
    }
    // `fleet pull` leaves .failed-NAME: the kept report is not current, and a never-collected server is still listed
    let mut failed: Vec<String> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok()?.strip_prefix(".failed-").map(str::to_string))
        .filter(|n| good_name(n))
        .collect();
    failed.sort();
    for name in &failed {
        match out.iter_mut().find(|v| v.name == *name) {
            Some(v) if v.problem.is_empty() => v.problem = "the last pull failed, so this report is not current".into(),
            Some(_) => {}
            // past the report limit: it has a report, which was not read
            None if files.iter().any(|f| f.strip_suffix(".json") == Some(name)) => {}
            None => out.push(Server { name: name.clone(), problem: "never collected: the last pull failed".into(), notes: Vec::new(), findings: Vec::new() }),
        }
    }
    for name in seen.as_object().into_iter().flat_map(|m| m.keys()) {
        if !files.iter().any(|f| f.strip_suffix(".json") == Some(name)) && !failed.contains(name) {
            out.push(Server { name: clean(name), problem: "seen before but its report is gone".into(), notes: Vec::new(), findings: Vec::new() });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_and_software_rows_show_from_new_and_older_servers() {
        let d = std::env::temp_dir().join(format!("vorwatch-ui-fleet-rows-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let report = "{\"body\":{\"format\":1,\"server\":\"web1\",\"time\":100,\"sources\":{\
\"app-findings.txt\":{\"checked\":100,\"cut\":false,\"lines\":[\"FIND\\tHIGH\\tfiles - /var/www/a.sql:1: dump\",\"FIND\\tcode\\tMEDIUM\\t/srv/a.py:3\\tshell\"]},\
\"software-findings.txt\":{\"checked\":100,\"cut\":false,\"lines\":[\"FIND\\tSOFTWARE-EOL-WATCH\\tHIGH\\tthis server\\tphp 7.4 is out of support\"]}}}}";
        std::fs::write(d.join("web1.json"), report).unwrap();
        let found: Vec<(String, String)> = load(&d, 200)[0].findings.iter().map(|f| (f.1.clone(), f.2.clone())).collect();
        let want = [("dump", "/var/www/a.sql:1"), ("php 7.4 is out of support", "this server"), ("shell", "/srv/a.py:3")];
        assert_eq!(found.len(), 3);
        assert!(want.iter().all(|w| found.iter().any(|f| f.0 == w.0 && f.1 == w.1)), "{found:?}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_changed_or_wrongly_signed_report_is_not_read() {
        let d = std::env::temp_dir().join(format!("vorwatch-ui-fleet-{}", std::process::id()));
        std::fs::create_dir_all(d.join("keys")).unwrap();
        let key = "k".repeat(32);
        std::fs::write(d.join("keys/web1.key"), format!("{key}\n")).unwrap();
        // signature made by Python's hmac over json.dumps(body, sort_keys=True, separators=(",", ":"))
        let body = "{\"format\":1,\"server\":\"web1\",\"time\":100,\"sources\":{\"libs-findings.txt\":{\"checked\":100,\"cut\":false,\"lines\":[\"FIND\\tnpm\\tcaf\u{e9}\\t1\\tCVE-1\\tHIGH\\t2\\t/a\"]}}}";
        let value: Value = serde_json::from_str(body).unwrap();
        assert!(canonical(&value).contains("caf\\u00e9"));
        let sig: String = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), canonical(&value).as_bytes()).as_ref().iter().map(|x| format!("{x:02x}")).collect();
        std::fs::write(d.join("web1.json"), format!("{{\"body\":{body},\"hmac\":\"{sig}\"}}")).unwrap();
        let v = load(&d, 200);
        assert_eq!((v[0].problem.as_str(), v[0].findings.len()), ("", 1));
        std::fs::write(d.join("web1.json"), format!("{{\"body\":{},\"hmac\":\"{sig}\"}}", body.replace("HIGH", "LOW"))).unwrap();
        let v = load(&d, 200);
        assert!(v[0].problem.contains("not signed") && v[0].findings.is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn reports_past_the_limit_are_said_to_be_unread() {
        let d = std::env::temp_dir().join(format!("vorwatch-ui-fleet-many-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..MAX_SERVERS + 2 {
            std::fs::write(d.join(format!("s{i:04}.json")), "{}").unwrap();
        }
        let v = load(&d, 200);
        assert!(v.iter().any(|s| s.problem.contains("2 more reports were not read")), "nothing says any were left out");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn posture_failed_pulls_and_replays_show() {
        let d = std::env::temp_dir().join(format!("vorwatch-ui-fleet-pull-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let report = "{\"body\":{\"format\":1,\"server\":\"web1\",\"time\":100,\"sources\":{\"extra-findings.txt\":{\"checked\":100,\"cut\":false,\
\"lines\":[\"FIND\\tdocker\\tHIGH\\t/etc/x\\t<b>ports\\tw\\tf\",\"ERR\\tinfra\\tno docker\"]}}}}";
        std::fs::write(d.join("web1.json"), report).unwrap();
        let v = load(&d, 200);
        assert_eq!((v[0].problem.as_str(), v[0].findings.len()), ("", 1));
        assert_eq!((v[0].findings[0].1.as_str(), v[0].findings[0].2.as_str()), ("<b>ports", "/etc/x"));
        assert!(v[0].notes.iter().any(|n| n.ends_with("could not check: infra no docker")));
        std::fs::write(d.join(".seen"), "{\"web1\":101,\"new\":5}").unwrap();
        for n in [".failed-web1", ".failed-new", ".failed-<x>"] {
            if !n.contains('<') || cfg!(unix) {
                std::fs::write(d.join(n), "1").unwrap();
            }
        }
        let v = load(&d, 200);
        assert_eq!(v.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["web1", "new"]);
        assert!(v[0].problem.contains("not current") && v[0].findings.len() == 1);
        assert!(v[0].notes.iter().any(|n| n.contains("older than one seen")));
        assert!(v[1].problem.starts_with("never collected"));
        let _ = std::fs::remove_dir_all(d);
    }
}
