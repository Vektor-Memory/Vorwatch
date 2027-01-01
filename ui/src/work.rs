//! Team work: this server's open findings merged with the fleet reports, and who is doing what about each.
//! Only ui-work.json in the data folder is written. It changes no finding and hides none.

use crate::data::{clean, Sev, Snapshot};
use crate::fleet::Server;
use crate::render::{self, esc, Ctx};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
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

pub const MAX_CAMPAIGNS: usize = 50;
pub const MAX_MEMBERS: usize = 200;
pub const MAX_NAME: usize = 80;

/// a finding as it was when it was put in a campaign
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Member {
    pub what: String,
    pub place: String,
    /// "application", "library", ... for this server's own findings; empty for fleet ones
    pub source: String,
    pub servers: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Campaign {
    pub name: String,
    pub owner: String,
    /// YYYY-MM-DD
    pub due: String,
    pub by: String,
    pub at: i64,
    pub items: BTreeMap<String, Member>,
}

/// the whole file: records by item id, as before, and campaigns under one reserved key
#[derive(Serialize, Deserialize, Default)]
pub struct File {
    #[serde(default, rename = "_campaigns", skip_serializing_if = "BTreeMap::is_empty")]
    pub campaigns: BTreeMap<String, Campaign>,
    #[serde(flatten)]
    pub records: Records,
}

/// Ok(empty) when there is no file; Err when it is there but unusable
pub fn read_file(path: &Path) -> Result<File, String> {
    let bad = || "ui-work.json cannot be used".to_string();
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(File::default()),
        Ok(m) if m.is_file() && m.len() <= MAX_SIZE => std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).ok_or_else(bad),
        _ => Err(bad()),
    }
}

#[cfg(test)]
pub fn read(path: &Path) -> Result<Records, String> {
    read_file(path).map(|f| f.records)
}

/// sets one record; "new" with nothing else removes it. An unusable file is never overwritten.
pub fn set(path: &Path, id: &str, r: Record) -> Result<(), String> {
    let mut file = read_file(path)?;
    let all = &mut file.records;
    if r.status == "new" && r.assignee.is_empty() && r.comment.is_empty() {
        all.remove(id);
    } else {
        all.insert(id.into(), r);
    }
    write(path, &file)
}

fn write(path: &Path, file: &File) -> Result<(), String> {
    let body = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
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

/// YYYY-MM-DD naming a day that exists
pub fn good_date(d: &str) -> bool {
    let b = d.as_bytes();
    if b.len() != 10 || !b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() }) {
        return false;
    }
    let n = |a: usize, z: usize| d[a..z].parse::<u32>().unwrap_or(0);
    let (y, m, day) = (n(0, 4), n(5, 7), n(8, 10));
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let last = match m {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    y >= 2000 && day >= 1 && day <= last
}

/// adds a campaign of items that are open now
pub fn create(path: &Path, items: &[Item], own: &Snapshot, host: &str, ids: &[String], c: Campaign) -> Result<(), String> {
    let mut file = read_file(path)?;
    if file.campaigns.len() >= MAX_CAMPAIGNS {
        return Err("There are already 50 campaigns. Remove one first.".into());
    }
    if file.campaigns.values().any(|x| x.name == c.name) {
        return Err("A campaign with that name exists.".into());
    }
    let mut c = c;
    for id in ids {
        let Some(i) = items.iter().find(|i| &i.id == id) else { return Err("One of the findings is no longer open. Nothing was saved.".into()) };
        let source = if i.servers.iter().any(|s| s == host) {
            own.findings.iter().find(|f| f.title == i.what && f.place == i.place).map_or("", |f| f.source)
        } else {
            ""
        };
        c.items.insert(i.id.clone(), Member { what: i.what.clone(), place: i.place.clone(), source: source.into(), servers: i.servers.clone() });
    }
    if c.items.is_empty() || c.items.len() > MAX_MEMBERS {
        return Err("Select 1 to 200 findings.".into());
    }
    let id = key(&c.name, &c.at.to_string());
    file.campaigns.insert(id, c);
    write(path, &file)
}

pub fn remove(path: &Path, id: &str) -> Result<(), String> {
    let mut file = read_file(path)?;
    if file.campaigns.remove(id).is_none() {
        return Err("There is no such campaign.".into());
    }
    write(path, &file)
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum State {
    Open,
    Aside,
    /// not reported, but the report that would name it was not read cleanly
    Unknown,
    Fixed,
}

/// "pkg 1.0 has " for a library title, which changes when advisories are added
fn stem(what: &str) -> Option<&str> {
    what.find(" has ").map(|i| &what[..i + 5])
}

/// ("pkg", first word of the advisory) of "pkg 1.0 has ADV (CVEs)": an upgrade that keeps the advisory is the same finding
fn lib_parts(what: &str) -> Option<(&str, &str)> {
    let (left, rest) = what.split_once(" has ")?;
    let (name, _version) = left.rsplit_once(' ')?;
    Some((name, rest.split(' ').next().unwrap_or("")))
}

#[cfg(test)]
fn state(id: &str, m: &Member, items: &[Item], own: &Snapshot, host: &str, fleet: &[Server]) -> State {
    Index::new(items, own).state(id, m, own, host, fleet)
}

/// open and set-aside findings by id and place, built once for all members of all campaigns
struct Index<'a> {
    ids: HashSet<&'a str>,
    open: HashMap<&'a str, Vec<&'a str>>,
    aside: HashMap<&'a str, Vec<&'a str>>,
    /// the same by file, for a finding whose line has moved
    open_file: HashMap<&'a str, Vec<&'a str>>,
    aside_file: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> Index<'a> {
    fn new(items: &'a [Item], own: &'a Snapshot) -> Self {
        let mut x = Index { ids: HashSet::new(), open: HashMap::new(), aside: HashMap::new(), open_file: HashMap::new(), aside_file: HashMap::new() };
        for i in items {
            x.ids.insert(&i.id);
            x.open.entry(&i.place).or_default().push(&i.what);
            x.open_file.entry(render::file_of(&i.place)).or_default().push(&i.what);
        }
        for a in &own.aside {
            x.aside.entry(&a.finding.place).or_default().push(&a.finding.title);
            x.aside_file.entry(render::file_of(&a.finding.place)).or_default().push(&a.finding.title);
        }
        x
    }

    /// fixed only when every server it was on was read and none reports it any more
    fn state(&self, id: &str, m: &Member, own: &Snapshot, host: &str, fleet: &[Server]) -> State {
        let (stem, parts) = (stem(&m.what), lib_parts(&m.what));
        let same = |list: &HashMap<&str, Vec<&str>>, place: &str| list.get(place).is_some_and(|l| l.iter().any(|what| {
            *what == m.what || stem.is_some_and(|s| what.starts_with(s)) || parts.is_some_and(|x| lib_parts(what) == Some(x))
        }));
        if self.ids.contains(id) || same(&self.open, &m.place) {
            return State::Open;
        }
        if same(&self.aside, &m.place) {
            return State::Aside;
        }
        // code added or removed above a finding moves it: the same text elsewhere in its file is not a fix
        let file = render::file_of(&m.place);
        if same(&self.open_file, file) {
            return State::Open;
        }
        if same(&self.aside_file, file) {
            return State::Aside;
        }
        let read = |server: &String| {
            if server == host {
                let files: &[&str] = match m.source.as_str() {
                    "application" => &["app-scan.json", "app-findings.txt"],
                    "library" => &["libs-findings.txt"],
                    "software" => &["software-findings.txt"],
                    "posture" => &["extra-findings.txt"],
                    _ => &[],
                };
                own.not_checked.is_empty() && files.iter().any(|f| own.sources.contains(f))
            } else {
                let name = server.strip_suffix(" (unsigned)").unwrap_or(server);
                fleet.iter().any(|v| v.name == name && v.problem.is_empty() && v.notes.iter().all(|n| n.starts_with("unsigned")))
            }
        };
        if !m.servers.is_empty() && m.servers.iter().all(read) {
            State::Fixed
        } else {
            State::Unknown
        }
    }
}

fn campaigns(o: &mut String, c: &Ctx, file: &File, items: &[Item], fleet: &[Server], editor: Option<&render::User>, members: &[String]) {
    if file.campaigns.is_empty() && editor.is_none() {
        return;
    }
    let today = render::when(c.now);
    o.push_str("<section class=\"card\" id=\"campaigns\"><h2>Campaigns</h2><p class=\"sub\">Fixed means a readable scan no longer reports it. Set aside and not checked do not count.</p><ul class=\"list\">");
    let index = Index::new(items, c.s);
    for (id, x) in &file.campaigns {
        let states: Vec<(State, &Member)> = x.items.iter().map(|(i, m)| (index.state(i, m, c.s, c.host, fleet), m)).collect();
        let count = |s: State| states.iter().filter(|x| x.0 == s).count();
        let (fixed, total) = (count(State::Fixed), states.len());
        let late = fixed < total && today.get(..10).is_some_and(|t| x.due.as_str() < t);
        let _ = write!(o, "<li><strong>{}</strong>{}<span class=\"sub\">Owner {}, due {}. {fixed} of {total} fixed, {} open, {} set aside, {} not checked.</span><progress max=\"{total}\" value=\"{fixed}\">{fixed} of {total}</progress>\
<details><summary>Findings</summary><ul class=\"list\">",
            esc(&clean(&x.name)), if late { " <span class=\"tag\">OVERDUE</span>" } else { "" }, esc(&clean(&x.owner)), esc(&clean(&x.due)),
            count(State::Open), count(State::Aside), count(State::Unknown));
        for (s, m) in &states {
            let word = match s { State::Open => "OPEN", State::Aside => "SET ASIDE", State::Unknown => "NOT CHECKED", State::Fixed => "FIXED" };
            let _ = write!(o, "<li><span class=\"tag\">{word}</span> {}<span class=\"sub mono\">{}</span></li>", esc(&clean(&m.what)), esc(&clean(&m.place)));
        }
        o.push_str("</ul></details>");
        if let Some(u) = editor {
            let _ = write!(o, "<form method=\"post\" action=\"/work\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"campaign\" value=\"remove\"><input type=\"hidden\" name=\"cid\" value=\"{}\"><button type=\"submit\">Remove campaign</button></form>", esc(&u.csrf), esc(id));
        }
        o.push_str("</li>");
    }
    o.push_str("</ul>");
    if let Some(u) = editor {
        let _ = write!(o, "<form method=\"post\" action=\"/work\" id=\"newcampaign\" class=\"filters\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"campaign\" value=\"create\">\
<input name=\"name\" maxlength=\"{MAX_NAME}\" placeholder=\"Campaign name\" aria-label=\"Campaign name\" required><select name=\"owner\" aria-label=\"Owner\" required><option value=\"\">Owner</option>", esc(&u.csrf));
        options(o, members.iter().map(|m| (m.clone(), m.clone())), "-");
        o.push_str("</select><input type=\"date\" name=\"due\" aria-label=\"Due date\" required><button type=\"submit\">Create from selected findings</button></form>");
    }
    o.push_str("</section>");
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
        let mut name = if v.notes.iter().any(|n| n.starts_with("unsigned")) { format!("{} (unsigned)", v.name) } else { v.name.clone() };
        // findings kept from before a failed pull stay listed, but not as current ones
        if !v.problem.is_empty() {
            name.push_str(" (not current)");
        }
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
pub fn page(c: &Ctx, items: &[Item], fleet: &[Server], saved: &Result<File, String>, members: &[String]) -> String {
    let none = Records::new();
    let file = saved.as_ref().ok();
    let records = file.map_or(&none, |f| &f.records);
    let mut o = String::new();
    if let Err(e) = saved {
        let _ = write!(o, "<section class=\"notice\"><p>{}, so no status is shown and nothing can be saved.</p></section>", esc(e));
    }
    let unread: Vec<&str> = fleet.iter().filter(|v| !v.problem.is_empty()).map(|v| v.name.as_str()).collect();
    if !unread.is_empty() {
        let _ = write!(o, "<section class=\"notice\"><p>Not read or not current, see Servers: {}.</p></section>", esc(&unread.join(", ")));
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
    if let Some(file) = file {
        campaigns(&mut o, c, file, items, fleet, editor, members);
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
            let _ = write!(o, "<label class=\"sub\"><input type=\"checkbox\" name=\"id\" value=\"{}\" form=\"newcampaign\"> Add to new campaign</label>", i.id);
            let _ = write!(o, "<details><summary>Edit</summary><form method=\"post\" action=\"/work\" class=\"triage\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
<label>Status<select name=\"status\">", esc(&u.csrf), i.id);
            options(&mut o, statuses(), &r.status);
            o.push_str("</select></label><label>Assignee<select name=\"assignee\"><option value=\"\">Nobody</option>");
            // a suggestion is shown, never saved by a press of Save
            options(&mut o, members.iter().map(|m| (m.clone(), m.clone())), &r.assignee);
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
        let none = Ok(File::default());
        assert!(!page(&c, &items, &fleet, &none, &[]).contains("Suggested"));
        TEST_OWNERS.with(|x| *x.borrow_mut() = Some(parse_owners("/a=ada").unwrap()));
        let suggested = page(&c, &items, &fleet, &none, &[]);
        let manual = Ok(File { records: Records::from([(items[0].id.clone(), Record { assignee: "oli".into(), ..Record::default() })]), ..File::default() });
        let assigned = page(&c, &items, &fleet, &manual, &[]);
        TEST_OWNERS.with(|x| *x.borrow_mut() = None);
        assert!(suggested.contains("Suggested assignee: ada") && suggested.contains("data-who=\"ada\""));
        assert!(assigned.contains("data-who=\"oli\"") && !assigned.contains("Suggested"));
    }

    /// ra-02: saving a status must not assign the suggested owner
    #[test]
    fn a_suggested_owner_is_not_preselected_for_saving() {
        let s = Snapshot::default();
        let fleet = [server("web1", Sev::parse("LOW"), "x", "")];
        let items = merged(&s, "h", &fleet);
        let u = render::User { name: "oli".into(), role: crate::team::Role::Operator, csrf: "c".into() };
        let c = Ctx { s: &s, now: 0, demo: false, host: "h", channels: &[], user: Some(&u) };
        TEST_OWNERS.with(|x| *x.borrow_mut() = Some(parse_owners("/a=ada").unwrap()));
        let html = page(&c, &items, &fleet, &Ok(File::default()), &["ada".into(), "oli".into()]);
        TEST_OWNERS.with(|x| *x.borrow_mut() = None);
        assert!(html.contains("Suggested assignee: ada") && html.contains("name=\"assignee\""));
        assert!(!html.contains("<option value=\"ada\" selected>"), "the suggestion would be saved as an assignment");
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
        let saved = read_file(&p);
        let c = Ctx { s: &s, now: 0, demo: false, host: "h", channels: &[], user: None };
        let html = page(&c, &items, &fleet, &saved, &["oli".into()]);
        assert!(!html.contains("<script>\"") && html.contains("Assigned to oli") && !html.contains("action=\"/work\""));
        assert!(csv(&items, &saved.as_ref().unwrap().records).contains("\"'=1+1\""));
        std::fs::write(&p, "{broken").unwrap();
        assert!(set(&p, "w1", Record::default()).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{broken");
        let _ = std::fs::remove_file(p);
    }

    /// ra-01: an upgrade to a version that still has the advisory is not a fix
    #[test]
    fn a_still_vulnerable_upgrade_is_not_fixed() {
        let s = Snapshot::default();
        let before = [server("web1", Sev::High, "lib 1.0 has GHSA-aaaa (CVE-2099-1)", "")];
        let items = merged(&s, "h", &before);
        let m = Member { what: items[0].what.clone(), place: items[0].place.clone(), source: String::new(), servers: vec!["web1".into()] };
        let after = [server("web1", Sev::High, "lib 1.1 has GHSA-aaaa (CVE-2099-1)", "")];
        assert_eq!(state("old-id", &m, &merged(&s, "h", &after), &s, "h", &after), State::Open);
        let gone = [server("web1", Sev::High, "lib 1.2 has GHSA-bbbb", "")];
        assert_eq!(state("old-id", &m, &merged(&s, "h", &gone), &s, "h", &gone), State::Fixed);
    }

    /// a line added above a code finding moves it; that is not a fix
    #[test]
    fn a_finding_that_moved_down_its_file_is_not_fixed() {
        let s = Snapshot::default();
        let at = |place: &str| [Server { findings: vec![(Sev::High, "shell injection".into(), place.into())], ..server("web1", Sev::High, "", "") }];
        let m = Member { what: "shell injection".into(), place: "/srv/a.py:3".into(), source: String::new(), servers: vec!["web1".into()] };
        let moved = at("/srv/a.py:4");
        assert_eq!(state("old-id", &m, &merged(&s, "h", &moved), &s, "h", &moved), State::Open);
        let other = at("/srv/b.py:3");
        assert_eq!(state("old-id", &m, &merged(&s, "h", &other), &s, "h", &other), State::Fixed);
    }

    #[test]
    fn campaigns_keep_old_files_and_count_only_what_a_scan_dropped() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-campaign-{}.json", std::process::id()));
        std::fs::write(&p, "{\"w1\":{\"status\":\"waiting\",\"assignee\":\"oli\"}}").unwrap();
        assert_eq!(read(&p).unwrap()["w1"].assignee, "oli");
        let s = Snapshot::default();
        let fleet = [server("web1", Sev::High, "lib 1.0 has <A>", "")];
        let items = merged(&s, "h", &fleet);
        let c = Campaign { name: "<b>q1".into(), owner: "oli".into(), due: "2000-01-01".into(), ..Default::default() };
        assert!(create(&p, &items, &s, "h", &["nope".into()], c.clone()).is_err());
        create(&p, &items, &s, "h", &[items[0].id.clone()], c.clone()).unwrap();
        assert!(create(&p, &items, &s, "h", &[items[0].id.clone()], c).is_err());
        set(&p, "w2", Record { status: "done".into(), ..Default::default() }).unwrap();
        let f = read_file(&p).unwrap();
        assert_eq!((f.campaigns.len(), f.records.len()), (1, 2));
        let (cid, m) = f.campaigns.values().next().unwrap().items.iter().next().unwrap();
        assert_eq!(state(cid, m, &items, &s, "h", &fleet), State::Open);
        let more = [server("web1", Sev::High, "lib 1.0 has <A> and B", "")];
        assert_eq!(state(cid, m, &merged(&s, "h", &more), &s, "h", &more), State::Open);
        let clear = [server("web1", Sev::High, "other", "")];
        assert_eq!(state(cid, m, &merged(&s, "h", &clear), &s, "h", &clear), State::Fixed);
        let old = [server("web1", Sev::High, "other", "old report: 99 hours")];
        assert_eq!(state(cid, m, &merged(&s, "h", &old), &s, "h", &old), State::Unknown);
        assert_eq!(state(cid, m, &[], &s, "h", &[]), State::Unknown);
        let ctx = Ctx { s: &s, now: 2_000_000_000, demo: false, host: "h", channels: &[], user: None };
        let html = page(&ctx, &items, &fleet, &Ok(f), &[]);
        assert!(html.contains("&lt;b&gt;q1") && html.contains("OVERDUE") && html.contains("0 of 1 fixed") && !html.contains("newcampaign"));
        remove(&p, &read_file(&p).unwrap().campaigns.keys().next().unwrap().clone()).unwrap();
        assert!(read_file(&p).unwrap().campaigns.is_empty());
        assert!(good_date("2028-02-29") && !good_date("2027-02-29") && !good_date("2027-1-01"));
        let _ = std::fs::remove_file(p);
    }
}
