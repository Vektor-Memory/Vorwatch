mod checks;
mod cve;
mod data;
mod fleet;
mod http;
mod notify;
mod projects;
mod proxy;
mod render;
mod sbom;
mod report;
mod server;
mod sla;
mod trend;
mod team;
mod totp;
mod triage;
mod users;
mod work;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const HELP: &str = "vorwatch-ui - local dashboard for Vorwatch (alert only)

  --data DIR        Vorwatch data folder (default: $VORWATCH_DIR, then ~/.vorwatch)
  --demo            show built-in sample data
  --port N          port (default 7878)
  --listen ADDR     loopback address to listen on (default 127.0.0.1)
  --allow-host H:P  also accept this Host header, for an SSH tunnel on another local port
  --config FILE     KEY=VALUE settings for forwarding (environment variables win)
  --totp-enable     add a second factor (authenticator app), then exit
  --totp-file FILE  where its secret is kept (default: ui-totp.secret in the data folder)
  --user NAME       with --totp-enable: a second factor for that team member only
  --fleet DIR       folder of `vorwatch fleet export` reports to show under Servers
  --help

Team sign-in (roles viewer, operator, admin), password read from the terminal or stdin:
  vorwatch-ui user add|role NAME --role ROLE [--data DIR]
  vorwatch-ui user passwd|disable|enable|remove NAME [--data DIR]
  vorwatch-ui user list [--data DIR]
Without a team, the access token signs in and nothing can be changed.

Turn the second factor off by deleting that file on the server.
Forwarding is off unless configured. See README.md.
The access token is made new at each start, unless VORWATCH_UI_TOKEN is set (24 or more letters and digits).
";

struct Args {
    data: Option<PathBuf>,
    demo: bool,
    port: u16,
    listen: IpAddr,
    hosts: Vec<String>,
    config: Option<PathBuf>,
    totp_file: Option<PathBuf>,
    totp_enable: bool,
    fleet: Option<PathBuf>,
    user: Option<String>,
}

fn args(list: impl IntoIterator<Item = String>) -> Result<Option<Args>, String> {
    let mut a = Args { data: None, demo: false, port: 7878, listen: IpAddr::from([127, 0, 0, 1]), hosts: Vec::new(), config: None, totp_file: None, totp_enable: false, fleet: None, user: None };
    let mut it = list.into_iter();
    while let Some(x) = it.next() {
        let mut value = || it.next().ok_or(format!("{x} needs a value"));
        match x.as_str() {
            "--help" | "-h" => return Ok(None),
            "--demo" => a.demo = true,
            "--totp-enable" => a.totp_enable = true,
            "--fleet" => a.fleet = Some(value()?.into()),
            "--user" => a.user = Some(value()?),
            "--totp-file" => a.totp_file = Some(value()?.into()),
            "--data" => a.data = Some(value()?.into()),
            "--config" => a.config = Some(value()?.into()),
            "--allow-host" => a.hosts.push(value()?),
            "--port" => a.port = value()?.parse().map_err(|_| "--port needs a number")?,
            "--listen" => a.listen = value()?.parse().map_err(|_| "--listen needs an IP address")?,
            _ => return Err(format!("unknown option {x}")),
        }
    }
    if !a.listen.is_loopback() {
        return Err("only loopback addresses are allowed; use an SSH tunnel for remote access".into());
    }
    Ok(Some(a))
}

/// settings besides the forwarding ones
const MORE_KEYS: [&str; 2] = ["VORWATCH_UI_SLA", "VORWATCH_UI_OWNERS"];

fn settings(file: Option<&PathBuf>, env: impl Fn(&str) -> Option<String>) -> Result<BTreeMap<String, String>, String> {
    let mut m = BTreeMap::new();
    if let Some(f) = file {
        let text = std::fs::read_to_string(f).map_err(|e| format!("cannot read the config file ({})", e.kind()))?;
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            if let Some((k, v)) = line.split_once('=') {
                if notify::KEYS.contains(&k.trim()) || MORE_KEYS.contains(&k.trim()) {
                    m.insert(k.trim().to_string(), v.trim().trim_matches(['"', '\'']).to_string());
                }
            }
        }
    }
    for k in notify::KEYS.into_iter().chain(MORE_KEYS) {
        if let Some(v) = env(k) {
            m.insert(k.to_string(), v);
        }
    }
    Ok(m)
}

fn token() -> Result<String, String> {
    if let Ok(t) = std::env::var("VORWATCH_UI_TOKEN") {
        if t.len() < 24 || !t.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("VORWATCH_UI_TOKEN needs 24 or more letters and digits".into());
        }
        return Ok(t);
    }
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).map_err(|_| "no random numbers available")?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| data::clean(h.trim()))
        .unwrap_or_else(|| "this server".into())
}

fn run() -> Result<(), String> {
    let mut list: Vec<String> = std::env::args().skip(1).collect();
    if list.first().is_some_and(|x| x == "user") {
        return users::command(list.split_off(1));
    }
    let Some(a) = args(list)? else {
        print!("{HELP}");
        return Ok(());
    };
    let dir = if a.demo {
        None
    } else {
        let d = a.data.clone().or_else(|| std::env::var_os("VORWATCH_DIR").map(PathBuf::from)).or_else(|| {
            std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(|h| PathBuf::from(h).join(".vorwatch"))
        });
        Some(d.ok_or("give the data folder with --data")?)
    };
    let mut totp_file = a.totp_file.clone().or_else(|| dir.as_ref().map(|d| d.join("ui-totp.secret")));
    if let Some(name) = &a.user {
        if !a.totp_enable || !team::good_name(name) {
            return Err("--user goes with --totp-enable and needs a team member's name".into());
        }
        totp_file = dir.as_ref().map(|d| server::user_totp(d, name));
    }
    if a.totp_enable {
        let p = totp_file.ok_or("give the secret file with --totp-file")?;
        let secret = totp::enable(&p)?;
        let name = hostname().replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.', "-");
        println!("Second factor on. Add this key to your authenticator app (time based, 6 digits):\n\n  {secret}\n");
        println!("  otpauth://totp/Vorwatch:{name}?secret={secret}&issuer=Vorwatch\n");
        println!("It is shown only now. To turn it off, delete {}", p.display());
        return Ok(());
    }
    let token = token()?;
    let listener = TcpListener::bind(SocketAddr::new(a.listen, a.port)).map_err(|e| format!("cannot listen: {e}"))?;
    let port = listener.local_addr().map_or(a.port, |s| s.port());
    let shown = SocketAddr::new(a.listen, port).to_string();
    let mut hosts = vec![shown.clone(), format!("localhost:{port}")];
    hosts.extend(a.hosts.clone());
    let host = hostname();
    let cfg = settings(a.config.as_ref(), |k| std::env::var(k).ok())?;
    if let Some(v) = cfg.get("VORWATCH_UI_SLA") {
        sla::set(sla::parse(v)?);
    }
    if let Some(v) = cfg.get("VORWATCH_UI_OWNERS") {
        work::set_owners(work::parse_owners(v)?);
    }
    let (channels, problems) = notify::channels(&cfg);
    for p in problems {
        eprintln!("forwarding: {p}");
    }
    let names = if dir.is_some() { channels.iter().map(|c| c.name).collect() } else { Vec::new() };
    let app = Arc::new(server::App { token: token.clone(), hosts, cookie: format!("vw_{port}"), dir: dir.clone(), hostname: host.clone(), channels: names, totp: totp_file.clone(), auth: Default::default(), team: Default::default(), fleet: a.fleet.clone() });
    if totp_file.as_deref().and_then(totp::load).is_some() {
        println!("Second factor is on: signing in also asks for a code.");
    }
    match (&dir, channels.is_empty()) {
        (Some(d), false) => {
            let state = cfg.get("VORWATCH_UI_STATE").map(PathBuf::from).unwrap_or_else(|| d.join("ui-forwarded.txt"));
            let every = cfg.get("VORWATCH_UI_INTERVAL").and_then(|v| v.parse().ok()).unwrap_or(300u64).max(5);
            println!("Forwarding new high findings to: {}", channels.iter().map(|c| c.name).collect::<Vec<_>>().join(", "));
            let helper = std::env::var_os("VORWATCH_CLOUD_BIN").map(PathBuf::from).unwrap_or_else(|| "/usr/local/bin/vorwatch-cloud".into());
            let f = notify::Forwarder { channels, state, host, gate: Some((helper, d.clone())) };
            let d = d.clone();
            std::thread::spawn(move || loop {
                for line in f.run(&data::load(&d)) {
                    eprintln!("forwarding: {line}");
                }
                std::thread::sleep(Duration::from_secs(every));
            });
        }
        (None, false) => println!("Demo mode: nothing is forwarded."),
        _ => {}
    }

    match &dir {
        Some(d) => println!("Reading {}", d.display()),
        None => println!("Showing sample data."),
    }
    if dir.as_deref().is_some_and(|d| d.join(server::TEAM_FILE).exists()) {
        println!("Team sign-in is on: open http://{shown}/ and use your name and password.");
    } else if std::env::var_os("VORWATCH_UI_TOKEN").is_some() {
        println!("Open http://{shown}/ and enter your token.");
    } else {
        // after the # the token stays in the browser: it is not sent in the address
        println!("Open http://{shown}/#{token}");
    }
    http::serve(listener, app);
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("vorwatch-ui: {e}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(l: &[&str]) -> Result<Option<Args>, String> {
        args(l.iter().map(|s| s.to_string()))
    }

    #[test]
    fn loopback_only() {
        assert!(a(&[]).unwrap().unwrap().listen.is_loopback());
        assert!(a(&["--listen", "::1"]).is_ok());
        assert!(a(&["--listen", "0.0.0.0"]).is_err());
        assert!(a(&["--listen", "192.168.1.5"]).is_err());
        assert!(a(&["--help"]).unwrap().is_none());
    }

    #[test]
    fn environment_wins_over_the_file() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-cfg-{}.conf", std::process::id()));
        std::fs::write(&p, "# c\nVORWATCH_UI_SLACK_URL=\"https://a\"\nOTHER=1\nVORWATCH_UI_INTERVAL=60\n").unwrap();
        let m = settings(Some(&p), |k| (k == "VORWATCH_UI_INTERVAL").then(|| "90".into())).unwrap();
        assert_eq!((m["VORWATCH_UI_SLACK_URL"].as_str(), m["VORWATCH_UI_INTERVAL"].as_str(), m.len()), ("https://a", "90", 2));
        let _ = std::fs::remove_file(p);
    }
}
