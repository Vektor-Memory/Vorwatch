//! Optional forwarding of new high findings. Off unless an address is configured.
//! Addresses and tokens are secrets: they are never logged, shown or put in an error message.

use crate::data::{Sev, Snapshot};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const KEYS: [&str; 7] = [
    "VORWATCH_UI_WEBHOOK_URL",
    "VORWATCH_UI_SLACK_URL",
    "VORWATCH_UI_TELEGRAM_TOKEN",
    "VORWATCH_UI_TELEGRAM_CHAT_ID",
    "VORWATCH_UI_TELEGRAM_API",
    "VORWATCH_UI_INTERVAL",
    "VORWATCH_UI_STATE",
];

#[derive(Debug, PartialEq)]
pub enum Kind {
    Webhook,
    Slack,
    Telegram { chat: String },
}

pub struct Channel {
    pub name: &'static str,
    pub kind: Kind,
    url: String,
}

/// https only; plain http is allowed to this machine, for testing
fn safe(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

pub fn channels(cfg: &BTreeMap<String, String>) -> (Vec<Channel>, Vec<String>) {
    let get = |k: &str| cfg.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let (mut out, mut problems) = (Vec::new(), Vec::new());
    let mut wanted: Vec<(&'static str, Kind, String)> = Vec::new();
    if let Some(u) = get("VORWATCH_UI_WEBHOOK_URL") {
        wanted.push(("webhook", Kind::Webhook, u.into()));
    }
    if let Some(u) = get("VORWATCH_UI_SLACK_URL") {
        wanted.push(("slack", Kind::Slack, u.into()));
    }
    match (get("VORWATCH_UI_TELEGRAM_TOKEN"), get("VORWATCH_UI_TELEGRAM_CHAT_ID")) {
        (Some(t), Some(c)) => {
            let api = get("VORWATCH_UI_TELEGRAM_API").unwrap_or("https://api.telegram.org");
            if t.chars().all(|c| c.is_ascii_alphanumeric() || ":_-".contains(c)) {
                wanted.push(("telegram", Kind::Telegram { chat: c.into() }, format!("{}/bot{t}/sendMessage", api.trim_end_matches('/'))));
            } else {
                problems.push("telegram: the token has unexpected characters, so it is not used".into());
            }
        }
        (None, None) => {}
        _ => problems.push("telegram: both the token and the chat id are needed".into()),
    }
    for (name, kind, url) in wanted {
        if safe(&url) {
            out.push(Channel { name, kind, url });
        } else {
            problems.push(format!("{name}: the address must start with https://, so it is not used"));
        }
    }
    (out, problems)
}

/// (key, line) for everything worth forwarding
fn items(s: &Snapshot) -> Vec<(String, String)> {
    let findings = s.findings.iter().filter(|f| f.sev <= Sev::High).map(|f| {
        (f.key(), format!("{} {} - {} ({})", f.sev.label(), f.title, f.place, crate::render::exposure(&f.exposure).0))
    });
    // live attack signs exist only as alerts
    let alerts = s.alerts.iter().filter(|a| a.sev == Sev::Critical).map(|a| (format!("alert|{}|{}", a.time, a.message), format!("CRITICAL {}", a.message)));
    findings.chain(alerts).map(|(k, v)| (k.replace(['\n', '\r'], " "), v)).collect()
}

fn post(c: &Channel, host: &str, lines: &[&str]) -> Result<(), String> {
    let mut text = format!("Vorwatch on {host}: {} new high finding(s)\n", lines.len());
    for l in lines.iter().take(10) {
        text.push_str(&format!("- {}\n", l.chars().take(250).collect::<String>()));
    }
    if lines.len() > 10 {
        text.push_str(&format!("and {} more, see the dashboard\n", lines.len() - 10));
    }
    let body = match &c.kind {
        Kind::Webhook => serde_json::json!({"text": text, "content": text, "allowed_mentions": {"parse": []}}),
        Kind::Slack => serde_json::json!({"text": text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")}),
        Kind::Telegram { chat } => serde_json::json!({"chat_id": chat, "text": text, "disable_web_page_preview": true}),
    };
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(15)).build();
    match agent.post(&c.url).set("Content-Type", "application/json").send_string(&body.to_string()) {
        Ok(r) if (200..300).contains(&r.status()) => Ok(()),
        Ok(r) => Err(format!("answered {}", r.status())),
        Err(ureq::Error::Status(code, _)) => Err(format!("answered {code}")),
        // the error text would contain the address
        Err(ureq::Error::Transport(t)) => Err(format!("could not be reached ({:?})", t.kind())),
    }
}

pub struct Forwarder {
    pub channels: Vec<Channel>,
    pub state: PathBuf,
    pub host: String,
    /// the vorwatch-cloud helper and the data folder; None only in tests
    pub gate: Option<(PathBuf, PathBuf)>,
}

/// records the call and says yes, or says why nothing may be sent. No helper means nothing is sent.
fn allowed(gate: &Option<(PathBuf, PathBuf)>) -> Result<(), String> {
    let Some((helper, dir)) = gate else { return Ok(()) };
    if !helper.is_file() {
        return Err("not sent: the vorwatch-cloud helper is not installed, so the switches cannot be read".into());
    }
    match std::process::Command::new("python3").arg("-I").arg(helper).args(["gate", "ui-forward"]).env("VORWATCH_DIR", dir).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) if s.code() == Some(3) => Err("not sent: forwarding is switched off or offline mode is on".into()),
        _ => Err("not sent: the switches could not be checked".into()),
    }
}

impl Forwarder {
    /// One pass. The first pass for a channel only records what already exists.
    pub fn run(&self, s: &Snapshot) -> Vec<String> {
        let mut log = Vec::new();
        // no data is not a baseline: otherwise everything would be "new" later
        if s.sources.is_empty() {
            return log;
        }
        let old = match std::fs::read_to_string(&self.state) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return vec![format!("forwarding is paused: its record cannot be read ({})", e.kind())],
        };
        let mut seen: HashSet<String> = old.lines().map(str::to_string).collect();
        let items = items(s);
        // make sure the record can be written before sending, or every pass would send again
        if let Err(e) = save(&self.state, &seen) {
            return vec![format!("forwarding is paused: its record cannot be written ({})", e.kind())];
        }
        for c in &self.channels {
            let started = format!("{}\tstarted", c.name);
            let fresh: Vec<&(String, String)> = items.iter().filter(|(k, _)| !seen.contains(&format!("{}\t{k}", c.name))).collect();
            if seen.contains(&started) && !fresh.is_empty() {
                let lines: Vec<&str> = fresh.iter().map(|i| i.1.as_str()).collect();
                if let Err(e) = allowed(&self.gate).and_then(|()| post(c, &self.host, &lines)) {
                    log.push(format!("{}: {e}; will try again", c.name));
                    continue;
                }
                log.push(format!("{}: sent {} new finding(s)", c.name, lines.len()));
            }
            let keys: Vec<String> = fresh.iter().map(|(k, _)| format!("{}\t{k}", c.name)).collect();
            seen.extend(keys);
            seen.insert(started);
        }
        if let Err(e) = save(&self.state, &seen) {
            log.push(format!("the forwarding record could not be saved ({})", e.kind()));
        }
        log
    }
}

fn save(path: &Path, seen: &HashSet<String>) -> std::io::Result<()> {
    use std::io::Write;
    let mut lines: Vec<&str> = seen.iter().map(String::as_str).collect();
    lines.sort_unstable();
    let tmp = path.with_extension("new");
    let mut o = std::fs::OpenOptions::new();
    // a leftover or planted file (or link) is removed, never written through
    let _ = std::fs::remove_file(&tmp);
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&tmp)?.write_all((lines.join("\n") + "\n").as_bytes())?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::demo;
    use std::sync::mpsc;

    /// a local server that records each request and answers with the given status
    fn fake(status: u16) -> (String, mpsc::Receiver<(String, String)>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(Some(mut r)) = server.recv_timeout(Duration::from_secs(20)) {
                let mut body = String::new();
                let _ = r.as_reader().read_to_string(&mut body);
                let _ = tx.send((r.url().to_string(), body));
                let _ = r.respond(tiny_http::Response::empty(status));
            }
        });
        (url, rx)
    }

    fn cfg(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|p| (p.0.to_string(), p.1.to_string())).collect()
    }

    fn state(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-test-{}-{name}.txt", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn off_by_default_and_https_only() {
        assert!(channels(&cfg(&[])).0.is_empty());
        for bad in ["http://example.com/x", "http://127.0.0.1.example.com/x", "http://127.0.0.1@example.com/", "ftp://127.0.0.1/"] {
            let (c, p) = channels(&cfg(&[("VORWATCH_UI_WEBHOOK_URL", bad)]));
            assert!(c.is_empty() && p.len() == 1 && !p[0].contains(bad), "{bad}");
        }
    }

    #[test]
    fn only_new_findings_are_sent_to_each_channel() {
        let (url, rx) = fake(200);
        let (c, p) = channels(&cfg(&[
            ("VORWATCH_UI_WEBHOOK_URL", &format!("{url}/hook")),
            ("VORWATCH_UI_SLACK_URL", &format!("{url}/slack")),
            ("VORWATCH_UI_TELEGRAM_TOKEN", "123:abc"),
            ("VORWATCH_UI_TELEGRAM_CHAT_ID", "42"),
            ("VORWATCH_UI_TELEGRAM_API", &url),
        ]));
        assert!(p.is_empty());
        let f = Forwarder { channels: c, state: state("new"), host: "h".into(), gate: None };
        let mut s = demo();
        f.run(&s);
        assert!(rx.try_recv().is_err(), "the first pass is a baseline");
        let mut extra = s.findings[0].clone();
        extra.title = "brand <new> problem".into();
        s.findings.push(extra);
        f.run(&s);
        let got: Vec<_> = (0..3).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
        assert_eq!(got.iter().map(|g| g.0.as_str()).collect::<Vec<_>>(), ["/hook", "/slack", "/bot123:abc/sendMessage"]);
        assert!(got.iter().all(|g| g.1.contains("1 new high")));
        assert!(got[1].1.contains("brand &lt;new&gt; problem") && got[2].1.contains("\"chat_id\":\"42\""));
        f.run(&s);
        assert!(rx.try_recv().is_err(), "not sent twice");
        let _ = std::fs::remove_file(&f.state);
    }

    #[test]
    fn a_failed_send_is_retried_and_does_not_leak_the_address() {
        let (url, rx) = fake(500);
        let (c, _) = channels(&cfg(&[("VORWATCH_UI_WEBHOOK_URL", &format!("{url}/SECRETPATH"))]));
        let f = Forwarder { channels: c, state: state("fail"), host: "h".into(), gate: None };
        let mut s = demo();
        f.run(&s);
        let mut extra = s.findings[0].clone();
        extra.title = "another".into();
        s.findings.push(extra);
        for _ in 0..2 {
            let log = f.run(&s).join(" ");
            assert!(log.contains("will try again") && !log.contains("SECRETPATH"), "{log}");
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        let _ = std::fs::remove_file(&f.state);
    }
}
