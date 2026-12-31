//! Team work: this server's open findings merged with the fleet reports, and who is doing what about each.
//! Only ui-work.json in the data folder is written. It changes no finding and hides none.

use crate::data::{clean, Sev, Snapshot};
use crate::fleet::Server;
use crate::render::{self, esc, Ctx};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_SIZE: u64 = 1024 * 1024;
const MAX_SHOWN: usize = 500;
pub const MAX_COMMENT: usize = 500;
pub const STATUSES: [(&str, &str); 4] = [("new", "New"), ("in_progress", "In progress"), ("waiting", "Waiting"), ("done", "Done")];

pub fn path(dir: &Path) -> PathBuf {
    dir.join("ui-work.json")
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Record {
    pub status: String,
    pub assignee: String,
    pub comment: String,
    pub by: String,
    pub at: i64,
}

pub type Records = BTreeMap<String, Record>;

/// Ok(empty) when there is no file; Err when it is there but unusable
pub fn read(path: &Path) -> Result<Records, String> {
    let bad = || "ui-work.json cannot be used".to_string();
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Records::new()),
        Ok(m) if m.is_file() && m.len() <= MAX_SIZE => std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).ok_or_else(bad),
        _ => Err(bad()),
    }
}

/// sets one record; "new" with nothing else removes it. An unusable file is never overwritten.
pub fn set(path: &Path, id: &str, r: Record) -> Result<(), String> {
    let mut all = read(path)?;
    if r.status == "new" && r.assignee.is_empty() && r.comment.is_empty() {
        all.remove(id);
    } else {
        all.insert(id.into(), r);
    }
    let body = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_SIZE {
        return Err("ui-work.json is full".into());
    }
    let tmp = path.with_extension("json.tmp");
    let fail = |e: std::io::Error| format!("cannot write ui-work.json ({})", e.kind());
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp).map_err(fail)?;
    f.write_all(body.as_bytes()).and_then(|()| f.sync_all()).map_err(fail)?;
    std::fs::rename(&tmp, path).map_err(fail)
}

/// path prefix to member, from VORWATCH_UI_OWNERS; only a suggestion, nothing is saved
pub type Owners = Vec<(String, String)>;

static OWNERS: std::sync::OnceLock<Owners> = std::sync::OnceLock::new();
thread_local!(static TEST_OWNERS: std::cell::RefCell<Option<Owners>> = const { std::cell::RefCell::new(None) });

/// "/srv/app=ada,/srv/app/web=oli"
pub fn parse_owners(text: &str) -> Result<Owners, String> {
    text.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|part| {
        part.rsplit_once('=')
            .map(|(p, m)| (p.trim().to_string(), m.trim().to_string()))
            .filter(|(p, m)| !p.is_empty() && crate::team::good_name(m))
            .ok_or_else(|| format!("VORWATCH_UI_OWNERS: \"{part}\" is not PATH=MEMBER"))
    }).collect()
}

pub fn set_owners(o: Owners) {
    let _ = OWNERS.set(o);
}

/// the longest prefix that ends at a path or line boundary
fn owner_of(owners: &Owners, place: &str) -> Option<String> {
    owners.iter()
        .filter(|(p, _)| place.strip_prefix(p.as_str()).is_some_and(|rest| p.ends_with('/') || rest.is_empty() || rest.starts_with(['/', ':'])))
        .max_by_key(|x| x.0.len())
        .map(|x| x.1.clone())
}

fn owners() -> Owners {
    TEST_OWNERS.with(|x| x.borrow().clone()).or_else(|| OWNERS.get().cloned()).unwrap_or_default()
}

pub struct Item {
    pub id: String,
    pub sev: Sev,
    pub what: String,
    pub place: String,
    pub servers: Vec<String>,
}

fn key(what: &str, place: &str) -> String {
    let d = digest::digest(&digest::SHA256, format!("{what}\n{place}").as_bytes());
    d.as_ref()[..8].iter().fold(String::from("w"), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

/// the same text at the same place is one item. Reports that failed their check carry no findings.
pub fn merged(s: &Snapshot, host: &str, fleet: &[Server]) -> Vec<Item> {
    let mut all: BTreeMap<String, Item> = BTreeMap::new();
    let mut add = |sev: Sev, what: &str, place: &str, server: &str| {
        let id = key(what, place);
        let i = all.entry(id.clone()).or_insert_with(|| Item { id, sev, what: what.into(), place: place.into(), servers: Vec::new() });
        i.sev = i.sev.min(sev);
        if !i.servers.iter().any(|x| x == server) {
            i.servers.push(server.into());
        }
    };
    s.findings.iter().for_each(|f| add(f.sev, &f.title, &f.place, host));
    for v in fleet {
        let name = if v.notes.iter().any(|n| n.starts_with("unsigned")) { format!("{} (unsigned)", v.name) } else { v.name.clone() };
        v.findings.iter().for_each(|f| add(f.0, &f.1, &f.2, &name));
    }
    let mut out: Vec<Item> = all.into_values().collect();
    out.sort_by(|a, b| (a.sev, &a.what, &a.place).cmp(&(b.sev, &b.what, &b.place)));
    out
}

fn record(all: &Records, id: &str) -> Record {
    let mut r = all.get(id).cloned().unwrap_or_default();
    if !STATUSES.iter().any(|s| s.0 == r.status) {
        r.status = "new".into();
    }
    (r.assignee, r.comment, r.by) = (clean(&r.assignee), clean(&r.comment), clean(&r.by));
    r
}

fn options(o: &mut String, list: impl IntoIterator<Item = (String, String)>, chosen: &str) {
    for (value, name) in list {
        let on = if value == chosen { " selected" } else { "" };
        let _ = write!(o, "<option value=\"{}\"{on}>{}</option>", esc(&value), esc(&name));
    }
}

fn statuses() -> impl Iterator<Item = (String, String)> {
    STATUSES.iter().map(|s| (s.0.to_string(), s.1.to_string()))
}

/// `members` are the active team members who can be given a finding
pub fn page(c: &Ctx, items: &[Item], fleet: &[Server], saved: &Result<Records, String>, members: &[String]) -> String {
    let none = Records::new();
    let records = saved.as_ref().unwrap_or(&none);
    let mut o = String::new();
    if let Err(e) = saved {
        let _ = write!(o, "<section class=\"notice\"><p>{}, so no status is shown and nothing can be saved.</p></section>", esc(e));
    }
    let unread: Vec<&str> = fleet.iter().filter(|v| !v.problem.is_empty()).map(|v| v.name.as_str()).collect();
    if !unread.is_empty() {
        let _ = write!(o, "<section class=\"notice\"><p>Not included, see Servers: {}.</p></section>", esc(&unread.join(", ")));
    }
    if !c.s.not_checked.is_empty() || fleet.iter().any(|v| !v.notes.is_empty()) {
        o.push_str("<section class=\"notice\"><p>Some reports have notes (not fully checked, old or unsigned). See Servers.</p></section>");
    }
    let editor = c.user.filter(|u| crate::team::can(u.role, "POST", "/work") && !c.demo && saved.is_ok());
    if editor.is_none() {
        o.push_str("<p class=\"sub\">Read only. Signed-in operators and admins can assign and comment.</p>");
    }
    if c.user.is_none_or(|u| crate::team::can(u.role, "GET", "/work.csv")) {
        o.push_str("<p class=\"actions\"><a class=\"button\" href=\"/work.csv\" download>Export CSV</a></p>");
    }
    let mut servers: Vec<&String> = items.iter().flat_map(|i| &i.servers).collect();
    servers.sort();
    servers.dedup();
    o.push_str("<div class=\"filters\" data-filters><input type=\"search\" id=\"q\" placeholder=\"Search  ( / )\" aria-label=\"Search findings\" autocomplete=\"off\">\
<select id=\"sev\" aria-label=\"Severity\"><option value=\"\">All severities</option>");
    options(&mut o, Sev::ALL.iter().map(|s| (s.label().to_string(), s.label().to_ascii_lowercase())), "-");
    o.push_str("</select><select id=\"area\" aria-label=\"Status\"><option value=\"\">All statuses</option>");
    options(&mut o, statuses(), "-");
    o.push_str("</select><select id=\"srv\" aria-label=\"Server\"><option value=\"\">All servers</option>");
    options(&mut o, servers.iter().map(|s| (s.to_string(), s.to_string())), "-");
    o.push_str("</select><select id=\"who\" aria-label=\"Assignee\"><option value=\"\">Anyone</option><option value=\"-\">Unassigned</option>");
    let owners = owners();
    let mut who: Vec<String> = members.to_vec();
    who.extend(items.iter().filter_map(|i| owner_of(&owners, &i.place)));
    who.extend(items.iter().map(|i| record(records, &i.id).assignee).filter(|a| !a.is_empty()));
    who.sort();
    who.dedup();
    options(&mut o, who.iter().map(|w| (w.clone(), w.clone())), "");
    let shown = items.len().min(MAX_SHOWN);
    let _ = write!(o, "</select></div><p class=\"sub\" id=\"shown\" aria-live=\"polite\">{shown} findings</p>");
    if items.len() > shown {
        let _ = write!(o, "<p class=\"sub\">Only the first {shown} of {} are listed, most severe first. The export has them all.</p>", items.len());
    }
    o.push_str("<div class=\"card matches\"><ul class=\"list alerts\">");
    for i in items.iter().take(MAX_SHOWN) {
        let r = record(records, &i.id);
        let status = STATUSES.iter().find(|s| s.0 == r.status).map_or("New", |s| s.1);
        let on = i.servers.join(", ");
        let suggested = if r.assignee.is_empty() { owner_of(&owners, &i.place).unwrap_or_default() } else { String::new() };
        let owner = if suggested.is_empty() { &r.assignee } else { &suggested };
        let text = format!("{} {} {} {} {}", i.what, i.place, on, owner, r.comment).to_lowercase();
        let assignee = if owner.is_empty() { "-" } else { owner };
        let _ = write!(
            o,
            "<li id=\"{}\" data-sev=\"{}\" data-area=\"{}\" data-srv=\"|{}|\" data-who=\"{}\" data-text=\"{}\">{}<span class=\"msg\">{}</span><span class=\"tag\">{status}</span>\
<span class=\"sub mono\">{}</span><span class=\"sub\">On {}: {}{}</span>",
            i.id, i.sev.label(), r.status, esc(&i.servers.join("|")), esc(assignee), esc(&text), render::badge(i.sev), esc(&i.what), esc(&i.place), i.servers.len(), esc(&on),
            if !suggested.is_empty() { format!(". Suggested assignee: {} (by path)", esc(&suggested)) } else if r.assignee.is_empty() { String::new() } else { format!(". Assigned to {}", esc(&r.assignee)) },
        );
        if !r.comment.is_empty() {
            let _ = write!(o, "<span class=\"sub\">{} ({}, {})</span>", esc(&r.comment), esc(&r.by), esc(&render::when(r.at)));
        }
        if let Some(u) = editor {
            let _ = write!(o, "<details><summary>Edit</summary><form method=\"post\" action=\"/work\" class=\"triage\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
<label>Status<select name=\"status\">", esc(&u.csrf), i.id);
            options(&mut o, statuses(), &r.status);
            o.push_str("</select></label><label>Assignee<select name=\"assignee\"><option value=\"\">Nobody</option>");
            options(&mut o, members.iter().map(|m| (m.clone(), m.clone())), owner);
            let _ = write!(o, "</select></label><label>Comment<input name=\"comment\" maxlength=\"{MAX_COMMENT}\" value=\"{}\"></label><button type=\"submit\">Save</button></form></details>", esc(&r.comment));
        }
        o.push_str("</li>");
    }
    o.push_str("</ul></div><div class=\"empty\" id=\"nomatch\" hidden><h3>Nothing matches</h3><button type=\"button\" id=\"reset\">Clear filters</button></div>");
    if items.is_empty() {
        o.push_str("<p class=\"sub\">No open findings in what was read. That does not mean the servers are clean.</p>");
    }
    render::shell(c, "/work", "Team work", "Open findings merged across servers. Status is a note for the team; it hides nothing.", &o, "")
}

pub fn csv(items: &[Item], records: &Records) -> String {
    let mut o = String::from("id,severity,title,location,servers,status,assignee,comment,updated_by,updated_at\r\n");
    for i in items {
        let r = record(records, &i.id);
        let at = if r.at > 0 { render::when(r.at) } else { String::new() };
        let row = [&i.id, i.sev.label(), &i.what, &i.place, &i.servers.join("; "), &r.status, &r.assignee, &r.comment, &r.by, &at].map(render::cell);
        o.push_str(&row.join(","));
        o.push_str("\r\n");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(name: &str, sev: Sev, what: &str, note: &str) -> Server {
        Server { name: name.into(), problem: String::new(), notes: if note.is_empty() { vec![] } else { vec![note.into()] }, findings: vec![(sev, what.into(), "/a".into())] }
    }

    #[test]
    fn owners_suggest_and_a_manual_assignment_wins() {
        let o = parse_owners("/srv=ada, /srv/web=oli").unwrap();
        assert_eq!(owner_of(&o, "/srv/web/a.js:3").as_deref(), Some("oli"));
        assert_eq!(owner_of(&o, "/srv/webx").as_deref(), Some("ada"));
        assert_eq!(owner_of(&o, "/srvx"), None);
        assert!(parse_owners("/a=<b>").is_err() && parse_owners("/a").is_err());
        let s = Snapshot::default();
        let fleet = [server("web1", Sev::parse("LOW"), "x", "")];
        let items = merged(&s, "h", &fleet);
        let c = Ctx { s: &s, now: 0, demo: false, host: "h", channels: &[], user: None };
        let none = Ok(Records::new());
        assert!(!page(&c, &items, &fleet, &none, &[]).contains("Suggested"));
        TEST_OWNERS.with(|x| *x.borrow_mut() = Some(parse_owners("/a=ada").unwrap()));
        let suggested = page(&c, &items, &fleet, &none, &[]);
        let manual = Ok(Records::from([(items[0].id.clone(), Record { assignee: "oli".into(), ..Record::default() })]));
        let assigned = page(&c, &items, &fleet, &manual, &[]);
        TEST_OWNERS.with(|x| *x.borrow_mut() = None);
        assert!(suggested.contains("Suggested assignee: ada") && suggested.contains("data-who=\"ada\""));
        assert!(assigned.contains("data-who=\"oli\"") && !assigned.contains("Suggested"));
    }

    #[test]
    fn merged_saved_escaped_and_damage_is_kept() {
        let s = Snapshot::default();
        let bad = "<script>\"x\"</script>";
        let fleet = [server("web1", Sev::parse("LOW"), bad, ""), server("web2", Sev::parse("HIGH"), bad, "unsigned: x")];
        let items = merged(&s, "h", &fleet);
        assert_eq!((items.len(), items[0].sev.label(), items[0].servers.join(",")), (1, "HIGH", "web1,web2 (unsigned)".to_string()));
        let p = std::env::temp_dir().join(format!("vorwatch-ui-work-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        set(&p, &items[0].id, Record { status: "waiting".into(), assignee: "oli".into(), comment: "=1+1".into(), by: "ada".into(), at: 5 }).unwrap();
        let saved = read(&p);
        let c = Ctx { s: &s, now: 0, demo: false, host: "h", channels: &[], user: None };
        let html = page(&c, &items, &fleet, &saved, &["oli".into()]);
        assert!(!html.contains("<script>\"") && html.contains("Assigned to oli") && !html.contains("action=\"/work\""));
        assert!(csv(&items, saved.as_ref().unwrap()).contains("\"'=1+1\""));
        std::fs::write(&p, "{broken").unwrap();
        assert!(set(&p, "w1", Record::default()).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{broken");
        let _ = std::fs::remove_file(p);
    }
}
