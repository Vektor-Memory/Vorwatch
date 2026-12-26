//! Reads the reports `vorwatch fleet export` writes, one NAME.json per server. Signatures are checked the same
//! way `vorwatch fleet view` does it. Nothing here writes or connects.

use crate::data::{clean, Sev};
use ring::hmac;
use serde_json::Value;
use std::fmt::Write;
use std::path::Path;

const LIMIT: u64 = 16 * 1024 * 1024;
const MAX_SERVERS: usize = 200;
const FILES: [&str; 3] = ["app-findings.txt", "libs-findings.txt", "software-findings.txt"];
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
    for n in FILES {
        let Some(s) = sources.get(n).filter(|s| !s.is_null()) else {
            v.notes.push(format!("{n}: never written"));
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
            let p: Vec<&str> = line.split('\t').collect();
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
    for name in seen.as_object().into_iter().flat_map(|m| m.keys()) {
        if !files.iter().any(|f| f.strip_suffix(".json") == Some(name)) {
            out.push(Server { name: clean(name), problem: "seen before but its report is gone".into(), notes: Vec::new(), findings: Vec::new() });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
