//! Request handling. GET, plus POST /login, /logout, /triage and /work. Everything with data in it needs the access
//! token or, once there is a team, a named user with the right role. The only things written are decisions.json and ui-work.json.
//! The Host header must be one we expect, which stops DNS rebinding.

use crate::data::{self, Snapshot};
use crate::fleet;
use crate::render::{self, User};
use crate::team::{self, Team};
use crate::totp;
use crate::triage;
use crate::work;
use ring::digest;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct App {
    pub token: String,
    pub hosts: Vec<String>,
    pub cookie: String,
    pub dir: Option<PathBuf>, // None = demo
    pub hostname: String,
    /// names of the forwarding channels in use, never their addresses
    pub channels: Vec<&'static str>,
    /// where the second factor secret would be; the factor is on while the file exists
    pub totp: Option<PathBuf>,
    pub auth: Mutex<Auth>,
    pub team: Mutex<TeamState>,
    /// folder of fleet reports
    pub fleet: Option<PathBuf>,
}

pub const TEAM_FILE: &str = "ui-team.json";

pub fn user_totp(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("ui-totp-{name}.secret"))
}

/// the team file is read again whenever its text changes, so command line changes apply at once
#[derive(Default)]
pub struct TeamState {
    pub team: Team,
    text: Option<String>,
    /// the file exists but cannot be used: nobody gets in
    broken: bool,
}

impl TeamState {
    fn refresh(&mut self, path: &Path) {
        match Team::read(path) {
            // no team: its users and sessions go too, or they could still change things
            Ok(None) => (self.team, self.text, self.broken) = (Team::default(), None, false),
            Ok(Some(text)) => {
                if self.text.as_ref() != Some(&text) {
                    self.broken = self.team.replace(&text).is_err();
                    self.text = Some(text);
                }
            }
            Err(_) => (self.text, self.broken) = (None, true),
        }
    }

    fn on(&self) -> bool {
        self.broken || self.text.is_some()
    }
}

/// signed-in browsers and second factor attempts; in memory only, so a restart signs everyone out
#[derive(Default)]
pub struct Auth {
    sessions: Vec<(String, i64)>,
    failed: Vec<i64>,
    used_step: u64,
    /// the same, for each team member
    user_steps: BTreeMap<String, u64>,
}

const SESSION_TIME: i64 = 12 * 3600;
const MAX_SESSIONS: usize = 32;
const MAX_FAILED: usize = 5;
const FAILED_WINDOW: i64 = 300;

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

pub struct Req<'a> {
    pub method: &'a str,
    pub url: &'a str,
    /// (name, value)
    pub headers: Vec<(String, String)>,
    pub body: &'a str,
}

impl Req<'_> {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.as_str()).collect()
    }
}

/// compare without giving away, by timing, how much of the token matched
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn random_id() -> Option<String> {
    let mut b = [0u8; 24];
    getrandom::getrandom(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn reply(status: u16, kind: &str, body: impl Into<String>) -> Reply {
    Reply {
        status,
        headers: vec![
            ("Content-Type", format!("{kind}; charset=utf-8")),
            ("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".into()),
            ("X-Content-Type-Options", "nosniff".into()),
            ("X-Frame-Options", "DENY".into()),
            ("Referrer-Policy", "no-referrer".into()),
            ("Cross-Origin-Resource-Policy", "same-origin".into()),
            ("Cache-Control", "no-store".into()),
            ("Cross-Origin-Opener-Policy", "same-origin".into()),
        ],
        body: body.into(),
    }
}

/// one form field, URL decoded
pub(crate) fn field(body: &str, name: &str) -> String {
    let raw = body.split('&').find_map(|p| p.split_once('=').filter(|x| x.0 == name).map(|x| x.1)).unwrap_or("").as_bytes();
    let hex = |i: usize| raw.get(i).and_then(|c| (*c as char).to_digit(16));
    let (mut out, mut i) = (Vec::with_capacity(raw.len()), 0);
    while i < raw.len() {
        match (raw[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 2;
            }
            (b'+', ..) => out.push(b' '),
            (c, ..) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// tied to the session cookie, which other sites and scripts cannot read
fn csrf(session: &str) -> String {
    digest::digest(&digest::SHA256, format!("csrf:{session}").as_bytes()).as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

fn team_page(problem: &str) -> String {
    let notice = if problem.is_empty() { String::new() } else { format!("<p class=\"notice\" role=\"alert\">{problem}</p>") };
    render::bare("Sign in", &format!("<h1>Sign in</h1>{notice}<form method=\"post\" action=\"/login\">\
<label for=\"name\">Name</label><input id=\"name\" name=\"name\" autocomplete=\"username\" autofocus required>\
<label for=\"password\">Password</label><input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\
<label for=\"code\">Authenticator code, if you have one</label><input id=\"code\" name=\"code\" inputmode=\"numeric\" pattern=\"[0-9]{{6}}\" maxlength=\"6\" autocomplete=\"one-time-code\">\
<button type=\"submit\">Open dashboard</button></form>"))
}

fn see_other(to: &str, cookie: Option<String>) -> Reply {
    let mut a = reply(303, "text/plain", "");
    a.headers.push(("Location", to.into()));
    if let Some(c) = cookie {
        a.headers.push(("Set-Cookie", c));
    }
    a
}

/// a refusal a person can read and get back from
pub(crate) fn problem(status: u16, text: &str) -> Reply {
    let body = format!("<h1>Not done</h1><p>{}</p><p><a class=\"button\" href=\"/\">Go to the overview</a></p>", render::esc(text));
    reply(status, "text/html", render::bare("Not done", &body))
}

fn download(kind: &str, name: &str, body: String) -> Reply {
    let mut a = reply(200, kind, body);
    a.headers.push(("Content-Disposition", format!("attachment; filename=\"{name}\"")));
    a
}

fn members(t: &TeamState) -> Vec<String> {
    t.team.list().filter(|m| !m.2).map(|m| m.0.to_string()).collect()
}

fn login_page(second: bool, problem: &str) -> String {
    let notice = if problem.is_empty() { String::new() } else { format!("<p class=\"notice\" role=\"alert\">{problem}</p>") };
    let code = if second {
        "<label for=\"code\">Code from your authenticator app</label><input id=\"code\" name=\"code\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" maxlength=\"6\" autocomplete=\"one-time-code\" required>"
    } else {
        ""
    };
    render::bare("Sign in", &format!("<h1>Sign in</h1>{notice}<p>Open the link that <code>vorwatch-ui</code> printed when it started, or paste the token here.</p>\
<form method=\"post\" action=\"/login\" id=\"login\"><label for=\"token\">Access token</label>\
<input id=\"token\" name=\"token\" type=\"password\" autocomplete=\"off\" autofocus required>{code}<button type=\"submit\">Open dashboard</button></form>"))
}

impl App {
    fn snapshot(&self) -> std::sync::Arc<Snapshot> {
        match &self.dir {
            Some(d) => data::load_cached(d),
            None => std::sync::Arc::new(data::demo()),
        }
    }

    fn second_factor(&self) -> Option<Option<Vec<u8>>> {
        self.totp.as_deref().and_then(totp::load)
    }

    fn auth(&self) -> std::sync::MutexGuard<'_, Auth> {
        self.auth.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn team(&self) -> std::sync::MutexGuard<'_, TeamState> {
        let mut t = self.team.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = &self.dir {
            t.refresh(&d.join(TEAM_FILE));
        }
        t
    }

    /// the signed-in team member, with the role read now, and their session value
    fn member(&self, r: &Req, t: &TeamState) -> Option<(User, String)> {
        if t.broken {
            return None;
        }
        r.all("Cookie")
            .iter()
            .flat_map(|v| v.split(';'))
            .filter_map(|c| c.trim().split_once('='))
            .filter(|(n, _)| *n == self.cookie)
            .find_map(|(_, v)| t.team.session(v, now()).map(|(name, role)| (User { name: name.into(), role, csrf: csrf(v) }, v.to_string())))
            .or_else(|| crate::proxy::member(&r.headers, &t.team))
    }

    fn team_login(&self, r: &Req, state: &mut TeamState) -> Reply {
        let refuse = |status: u16, why: &str| reply(status, "text/html", team_page(why));
        if state.broken {
            return refuse(401, "The team file on the server cannot be used, so nobody can sign in.");
        }
        let (name, code, t) = (field(r.body, "name"), field(r.body, "code"), now());
        // the person's own second factor, else the shared one if that is on
        let second = |name: &str| {
            let own = self.dir.as_ref().and_then(|d| totp::load(&user_totp(d, name)));
            match own.or_else(|| self.second_factor()) {
                None => true,
                Some(None) => false,
                Some(Some(key)) => {
                    let mut auth = self.auth();
                    let used = auth.user_steps.get(name).copied().unwrap_or(0);
                    // the step is recorded only when the code was right, so it works once
                    let step = totp::check(&key, &code, t, used);
                    step.inspect(|s| _ = auth.user_steps.insert(name.into(), *s)).is_some()
                }
            }
        };
        let result = state.team.login(&name, &field(r.body, "password"), second, t);
        for e in state.team.take_events() {
            println!("team: {e}");
        }
        match result {
            Ok(id) => see_other("/", Some(format!("{}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TIME}", self.cookie))),
            Err(team::Error::TooMany) => refuse(429, "Too many wrong tries. Wait five minutes."),
            Err(_) => refuse(401, "Those details are not right."),
        }
    }

    /// POST /logout and /triage: a named user, their role, our own page and its CSRF value
    fn action(&self, r: &Req, path: &str) -> Reply {
        // the lock is held to the end, so two writes cannot cross
        let mut state = self.team();
        let Some((user, session)) = self.member(r, &state) else {
            return problem(401, "Sign in as a team member first.");
        };
        if !team::can(user.role, "POST", path) {
            return problem(403, "Your role does not allow this.");
        }
        if !self.own_form(r) || !same(&field(r.body, "csrf"), &user.csrf) {
            return problem(403, "Send this from the dashboard's own page.");
        }
        if path == "/logout" {
            state.team.logout(&session);
            return see_other("/", Some(format!("{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0", self.cookie)));
        }
        let Some(dir) = &self.dir else { return problem(403, "Sample data cannot be changed.") };
        if path == "/work" && !field(r.body, "campaign").is_empty() {
            return self.save_campaign(r, dir, &state, &user.name);
        }
        if path == "/work" {
            return self.save_work(r, dir, &state, &user.name);
        }
        if path == "/checks" {
            let (id, turn) = (field(r.body, "id"), field(r.body, "turn"));
            return match crate::checks::switch(dir, &id, &turn) {
                Ok(()) => {
                    println!("checks: {} chose {turn} for {id}", user.name);
                    see_other("/checks", None)
                }
                Err(e) => problem(400, &e),
            };
        }
        if field(r.body, "op") == "undo" {
            let (id, s) = (field(r.body, "id"), self.snapshot());
            let Some(a) = s.aside.iter().find(|a| a.finding.id == id) else { return problem(404, "That finding is not set aside.") };
            return match triage::undo(&triage::path(dir), &a.finding, &user.name, now()) {
                Ok(()) => {
                    println!("triage: {} undid the set-aside of {id}", user.name);
                    see_other("/findings", None)
                }
                Err(e) => problem(500, &format!("Not saved: {e}")),
            };
        }
        // one finding from its panel, or several selected rows
        let ids: std::collections::BTreeSet<String> = r.body.split('&').filter(|p| p.starts_with("id=")).map(|p| field(p, "id")).collect();
        let ids: Vec<String> = ids.into_iter().collect();
        let days = field(r.body, "days").parse::<i64>().ok().filter(|d| (1..=365).contains(d));
        let reason = crate::data::clean(field(r.body, "reason").trim());
        let (Some(days), false) = (days, reason.is_empty() || reason.chars().count() > 200) else {
            return problem(400, "A reason (up to 200 characters) and 1 to 365 days are needed.");
        };
        let (mut state_name, justification) = (field(r.body, "state"), field(r.body, "justification"));
        if state_name.is_empty() {
            state_name = "accepted".into();
        }
        let unknown_why = !justification.is_empty() && !triage::JUSTIFY.contains(&justification.as_str());
        if unknown_why || !triage::OFFERED.iter().any(|s| s.0 == state_name) || (state_name == "not_affected" && justification.is_empty()) {
            return problem(400, "Choose accepted risk, false positive or not affected; not affected needs a justification.");
        }
        let open = self.snapshot();
        if ids.is_empty() || !ids.iter().all(|id| open.findings.iter().any(|f| f.id == *id)) {
            return problem(404, "Nothing was saved: select findings that are still open.");
        }
        let verdict = triage::Verdict { state: &state_name, justification: &justification, reason: &reason, days };
        match triage::set_aside(&triage::path(dir), &ids, &verdict, &user.name, now()) {
            Ok(()) => {
                println!("triage: {} marked {} {state_name} for {days} days", user.name, ids.join(" "));
                see_other("/findings#aside", None)
            }
            Err(e) => problem(500, &format!("Not saved: {e}")),
        }
    }

    fn merged(&self, s: &Snapshot) -> (Vec<fleet::Server>, Vec<work::Item>) {
        let list = self.fleet.as_deref().map(|d| fleet::load(d, now())).unwrap_or_default();
        let items = work::merged(s, &self.hostname, &list);
        (list, items)
    }

    /// create or remove a campaign; `action` has checked who is asking
    fn save_campaign(&self, r: &Req, dir: &Path, state: &TeamState, by: &str) -> Reply {
        let path = work::path(dir);
        let done = match field(r.body, "campaign").as_str() {
            "remove" => work::remove(&path, &field(r.body, "cid")),
            "create" => {
                let name = crate::data::clean(field(r.body, "name").trim());
                let (owner, due) = (field(r.body, "owner"), field(r.body, "due"));
                if name.is_empty() || name.chars().count() > work::MAX_NAME || !members(state).contains(&owner) || !work::good_date(&due) {
                    return problem(400, "A name (up to 80 characters), an active team member as owner and a due date are needed.");
                }
                let ids: Vec<String> = r.body.split('&').filter(|p| p.starts_with("id=")).map(|p| field(p, "id")).collect();
                let s = self.snapshot();
                let items = self.merged(&s).1;
                work::create(&path, &items, &s, &self.hostname, &ids, work::Campaign { name, owner, due, by: by.into(), at: now(), ..Default::default() })
            }
            _ => return problem(400, "Unknown request."),
        };
        match done {
            Ok(()) => see_other("/work#campaigns", None),
            Err(e) => problem(400, &e),
        }
    }

    /// status, assignee and comment for one merged finding; `action` has checked who is asking
    fn save_work(&self, r: &Req, dir: &Path, state: &TeamState, by: &str) -> Reply {
        let (id, status, assignee) = (field(r.body, "id"), field(r.body, "status"), field(r.body, "assignee"));
        let comment = crate::data::clean(field(r.body, "comment").trim());
        if !work::STATUSES.iter().any(|s| s.0 == status) || comment.chars().count() > work::MAX_COMMENT || (!assignee.is_empty() && !members(state).contains(&assignee)) {
            return problem(400, "Choose a status, an active team member or nobody, and a comment of up to 500 characters.");
        }
        if !self.merged(&self.snapshot()).1.iter().any(|i| i.id == id) {
            return problem(404, "That finding is not open.");
        }
        match work::set(&work::path(dir), &id, work::Record { status, assignee, comment, by: by.into(), at: now() }) {
            Ok(()) => see_other(&format!("/work#{id}"), None),
            Err(e) => problem(500, &format!("Not saved: {e}")),
        }
    }

    fn signed_in(&self, r: &Req) -> bool {
        // the token alone opens the dashboard for scripts only while there is no second factor
        let bearer = self.second_factor().is_none()
            && r.all("Authorization").iter().any(|v| v.strip_prefix("Bearer ").is_some_and(|t| same(t, &self.token)));
        let t = now();
        let auth = self.auth();
        bearer || r.all("Cookie").iter().flat_map(|v| v.split(';')).any(|c| {
            c.trim().split_once('=').is_some_and(|(n, v)| n == self.cookie && auth.sessions.iter().any(|s| s.1 > t && same(v, &s.0)))
        })
    }

    /// a sign-in form sent by some other site is refused
    fn own_form(&self, r: &Req) -> bool {
        if r.all("Sec-Fetch-Site").iter().any(|s| !matches!(*s, "same-origin" | "none")) {
            return false;
        }
        r.all("Origin").iter().all(|o| {
            // browsers send "null" for a form on a page with no-referrer
            *o == "null" || o.strip_prefix("http://").is_some_and(|h| self.hosts.iter().any(|x| x.eq_ignore_ascii_case(h)))
        })
    }

    fn login(&self, r: &Req) -> Reply {
        // "null" alone could be any page: take it only when the browser also says the form was ours
        let unknown = r.all("Origin").contains(&"null") && r.all("Sec-Fetch-Site").is_empty();
        if unknown || !self.own_form(r) {
            return reply(403, "text/plain", "Sign in from the dashboard's own page.\n");
        }
        let mut team = self.team();
        if team.on() {
            return self.team_login(r, &mut team);
        }
        drop(team);
        let field = |name: &str| field(r.body, name);
        let second = self.second_factor();
        let on = second.is_some();
        let refuse = |status: u16, why: &str| reply(status, "text/html", login_page(on, why));
        if !same(&field("token"), &self.token) {
            return refuse(401, "That token is not right. Use the link printed when vorwatch-ui last started.");
        }
        let t = now();
        let mut auth = self.auth();
        if let Some(key) = second {
            let Some(key) = key else {
                return refuse(401, "The second factor file cannot be read. Delete it on the server and set it up again.");
            };
            auth.failed.retain(|x| t - x < FAILED_WINDOW);
            if auth.failed.len() >= MAX_FAILED {
                return refuse(429, "Too many wrong codes. Wait five minutes.");
            }
            match totp::check(&key, &field("code"), t, auth.used_step) {
                Some(step) => {
                    auth.used_step = step;
                    auth.failed.clear();
                }
                None => {
                    auth.failed.push(t);
                    return refuse(401, "That code is not right. Each code works once.");
                }
            }
        }
        let Some(id) = random_id() else { return reply(500, "text/plain", "No random numbers available.\n") };
        auth.sessions.retain(|s| s.1 > t);
        if auth.sessions.len() >= MAX_SESSIONS {
            auth.sessions.remove(0);
        }
        auth.sessions.push((id.clone(), t + SESSION_TIME));
        let mut a = reply(303, "text/plain", "");
        a.headers.push(("Location", "/".into()));
        a.headers.push(("Set-Cookie", format!("{}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TIME}", self.cookie)));
        a
    }

    pub fn handle(&self, r: &Req) -> Reply {
        let host = r.all("Host");
        if host.len() != 1 || !self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host[0])) {
            return reply(421, "text/plain", "Unexpected Host header.\n");
        }
        let path = r.url.split(['?', '#']).next().unwrap_or("");
        match (r.method, path) {
            ("GET", "/app.css") => reply(200, "text/css", include_str!("../assets/app.css")),
            ("GET", "/app.js") => reply(200, "text/javascript", include_str!("../assets/app.js")),
            ("POST", "/login") => self.login(r),
            ("POST", "/logout" | "/triage" | "/work" | "/checks") => self.action(r, path),
            ("GET", "/" | "/findings" | "/cves" | "/licences" | "/components" | "/sbom.cdx.json" | "/cves.csv" | "/cve-history.csv" | "/cve-history.json" | "/compare" | "/compare.csv" | "/openvex.json" | "/cyclonedx-vex.json" | "/projects" | "/paths" | "/coverage" | "/checks" | "/history" | "/reports" | "/alerts" | "/servers" | "/work" | "/work.csv" | "/report.txt" | "/report.md" | "/report.html" | "/export.csv" | "/export.json") => {
                let team = self.team();
                // once there is a team the shared token opens nothing
                let user = if team.on() {
                    let Some((user, _)) = self.member(r, &team) else {
                        return reply(401, "text/html", team_page(""));
                    };
                    if !team::can(user.role, "GET", path) {
                        return problem(403, "Your role does not allow this.");
                    }
                    Some(user)
                } else if self.signed_in(r) {
                    None
                } else {
                    return reply(401, "text/html", login_page(self.second_factor().is_some(), ""));
                };
                let members = members(&team);
                drop(team);
                let s = self.snapshot();
                let demo = self.dir.is_none();
                // sample data has fixed dates, so its ages are counted from its own scan
                let c = render::Ctx { s: &s, now: if demo { s.scanned_at } else { now() }, demo, host: &self.hostname, channels: &self.channels, user: user.as_ref() };
                let html = match path {
                    "/" => render::overview(&c),
                    "/findings" => render::findings(&c, r.url),
                    "/coverage" => render::coverage(&c),
                    "/licences" => crate::sbom::page(&c, self.dir.as_deref()),
                    "/components" => crate::sbom::components(&c, self.dir.as_deref(), r.url),
                    "/sbom.cdx.json" => {
                        return match crate::sbom::cyclonedx(self.dir.as_deref()) {
                            Some(t) => download("application/json", "sbom.cdx.json", t),
                            None => problem(404, crate::sbom::NO_SBOM),
                        };
                    }
                    "/checks" => crate::checks::page(&c, self.dir.as_deref()),
                    "/projects" => crate::projects::page(&c),
                    "/paths" => crate::projects::path_page(&c),
                    "/cves" => crate::cve::page(&c),
                    "/cves.csv" => return download("text/csv", "vorwatch-cves.csv", crate::cve::csv(&s, c.now)),
                    "/history" => render::history(&c),
                    "/compare" => crate::trend::page(&c, r.url),
                    "/compare.csv" => return download("text/csv", "vorwatch-compare.csv", crate::trend::csv(&s, r.url)),
                    "/reports" => render::reports(&c, crate::sbom::cyclonedx(self.dir.as_deref()).is_some()),
                    "/alerts" => render::alerts(&c),
                    "/servers" => render::servers(&c, self.fleet.as_deref().map(|d| fleet::load(d, now())).as_deref()),
                    "/work" | "/work.csv" => {
                        let (list, items) = self.merged(&s);
                        let saved = self.dir.as_ref().map_or_else(|| Ok(Default::default()), |d| work::read_file(&work::path(d)));
                        if path == "/work" {
                            work::page(&c, &items, &list, &saved, &members)
                        } else {
                            return match saved {
                                Ok(r) => download("text/csv", "vorwatch-team-work.csv", work::csv(&items, &r.records)),
                                Err(e) => problem(500, &e),
                            };
                        }
                    }
                    "/cve-history.csv" => return download("text/csv", "vorwatch-cve-history.csv", crate::cve::history_export(&s, false)),
                    "/cve-history.json" => return download("application/json", "vorwatch-cve-history.json", crate::cve::history_export(&s, true)),
                    "/openvex.json" | "/cyclonedx-vex.json" => {
                        let Some(dir) = &self.dir else { return problem(404, "Sample data has no VEX export.") };
                        let (kind, name) = if path == "/openvex.json" { ("openvex", "vorwatch-openvex.json") } else { ("cyclonedx", "vorwatch-vex.cdx.json") };
                        return match crate::cve::vex(dir, kind) {
                            Ok(body) => download("application/json", name, body),
                            Err(e) => problem(404, &e),
                        };
                    }
                    "/export.csv" => return download("text/csv", "vorwatch-findings.csv", render::export_csv(&s)),
                    "/export.json" => return download("application/json", "vorwatch-findings.json", render::export_json(&s, &self.hostname, now(), demo)),
                    _ => {
                        let m = crate::report::model(&s, &self.hostname, now(), demo);
                        return match path {
                            "/report.html" => download("text/html", "vorwatch-evidence.html", crate::report::html(&m)),
                            "/report.md" => download("text/markdown", "vorwatch-evidence.md", crate::report::markdown(&m)),
                            _ => download("text/plain", "vorwatch-evidence.txt", crate::report::text(&m)),
                        };
                    }
                };
                reply(200, "text/html", html)
            }
            ("GET" | "POST", _) => reply(404, "text/html", render::bare("Not found", "<h1>Page not found</h1><p>There is nothing at this address.</p><p><a class=\"button\" href=\"/\">Go to the overview</a></p>")),
            _ => reply(405, "text/plain", "Only reading is possible here.\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        App { token: "t".repeat(32), hosts: vec!["127.0.0.1:7878".into()], cookie: "vw_7878".into(), dir: None, hostname: "h".into(), channels: vec![], totp: None, auth: Mutex::default(), team: Mutex::default(), fleet: None }
    }

    fn call(method: &str, url: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let headers = headers.iter().map(|h| (h.0.to_string(), h.1.to_string())).collect();
        app().handle(&Req { method, url, headers, body })
    }

    const HOST: (&str, &str) = ("Host", "127.0.0.1:7878");

    fn cookie_of(a: &Reply) -> String {
        a.headers.iter().find(|h| h.0 == "Set-Cookie").unwrap().1.split(';').next().unwrap().to_string()
    }

    #[test]
    fn other_sites_cannot_send_the_sign_in_form() {
        let body = format!("token={}", "t".repeat(32));
        for h in [("Origin", "http://evil.test"), ("Sec-Fetch-Site", "cross-site"), ("Sec-Fetch-Site", "same-site")] {
            assert_eq!(call("POST", "/login", &[HOST, h], &body).status, 403, "{h:?}");
        }
        for h in [("Origin", "http://127.0.0.1:7878"), ("Sec-Fetch-Site", "same-origin")] {
            assert_eq!(call("POST", "/login", &[HOST, h], &body).status, 303, "{h:?}");
        }
        assert_eq!(call("POST", "/login", &[HOST, ("Origin", "null")], &body).status, 403);
        assert_eq!(call("POST", "/login", &[HOST, ("Origin", "null"), ("Sec-Fetch-Site", "same-origin")], &body).status, 303);
    }

    #[test]
    fn second_factor() {
        let p = std::env::temp_dir().join(format!("vorwatch-ui-2fa-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let key = totp::decode(&totp::enable(&p).unwrap()).unwrap();
        let mut app = app();
        app.totp = Some(p.clone());
        let send = |body: String| app.handle(&Req { method: "POST", url: "/login", headers: vec![("Host".into(), HOST.1.into())], body: &body });
        let token = format!("token={}", "t".repeat(32));
        assert_eq!(send(token.clone()).status, 401);
        let bearer = vec![("Host".into(), HOST.1.into()), ("Authorization".into(), format!("Bearer {}", "t".repeat(32)))];
        assert_eq!(app.handle(&Req { method: "GET", url: "/", headers: bearer, body: "" }).status, 401);
        let good = format!("{token}&code={:06}", totp::code(&key, (now() / totp::STEP) as u64));
        assert_eq!(send(good.clone()).status, 303);
        assert_eq!(send(good.clone()).status, 401, "a code works once");
        for _ in 0..4 {
            send(format!("{token}&code=abc"));
        }
        assert_eq!(send(good.clone()).status, 429);
        // a wrong token never uses up attempts
        assert_eq!(send("token=nope&code=000000".into()).status, 401);
        // recovery: delete the file
        std::fs::remove_file(&p).unwrap();
        assert_eq!(send(token).status, 303);
    }

    #[test]
    fn host_header_is_strict() {
        let auth = format!("Bearer {}", "t".repeat(32));
        for hosts in [vec![], vec!["evil.test"], vec!["127.0.0.1"], vec!["127.0.0.1:7878.evil.test"], vec!["127.0.0.1:7878", "127.0.0.1:7878"]] {
            let mut h: Vec<(&str, &str)> = hosts.iter().map(|x| ("Host", *x)).collect();
            h.push(("Authorization", &auth));
            assert_eq!(call("GET", "/", &h, "").status, 421, "{hosts:?}");
        }
    }

    #[test]
    fn data_needs_the_token() {
        let app = app();
        let body = format!("token={}", "t".repeat(32));
        let sign = app.handle(&Req { method: "POST", url: "/login", headers: vec![("Host".into(), HOST.1.into())], body: &body });
        let session = cookie_of(&sign);
        assert!(!session.contains(&"t".repeat(32)), "the cookie is not the token");
        for url in ["/", "/findings", "/cves", "/coverage", "/history", "/reports", "/alerts", "/report.txt", "/report.md", "/report.html"] {
            let a = call("GET", url, &[HOST], "");
            assert_eq!(a.status, 401);
            assert!(!a.body.contains("database dump"));
            let wrong = format!("vw_7878={}", "x".repeat(32));
            assert_eq!(call("GET", url, &[HOST, ("Cookie", &wrong)], "").status, 401);
            let headers = vec![("Host".into(), HOST.1.into()), ("Cookie".into(), format!("other=1; {session}"))];
            assert_eq!(app.handle(&Req { method: "GET", url, headers, body: "" }).status, 200);
        }
        // a token in the address is not accepted
        assert_eq!(call("GET", &format!("/?token={}", "t".repeat(32)), &[HOST], "").status, 401);
    }

    #[test]
    fn login_sets_a_strict_cookie_and_nothing_else_writes() {
        let a = call("POST", "/login", &[HOST], &format!("token={}", "t".repeat(32)));
        assert_eq!(a.status, 303);
        assert!(a.headers.iter().any(|h| h.0 == "Set-Cookie" && h.1.contains("HttpOnly; SameSite=Strict")));
        assert_eq!(call("POST", "/login", &[HOST], "token=nope").status, 401);
        for m in ["PUT", "DELETE", "PATCH"] {
            assert_eq!(call(m, "/", &[HOST], "").status, 405);
        }
        assert_eq!(call("POST", "/", &[HOST], "").status, 404);
        assert_eq!(call("GET", "/../Cargo.toml", &[HOST], "").status, 404);
    }
}

#[cfg(test)]
mod team_tests {
    use super::*;
    use crate::team::Role;

    const PW: &str = "correct horse+battery & more";
    const HOST: &str = "127.0.0.1:7878";

    fn encode(s: &str) -> String {
        s.bytes().map(|b| format!("%{b:02X}")).collect()
    }

    fn send(app: &App, method: &str, url: &str, cookie: &str, body: &str) -> Reply {
        let headers = vec![("Host".into(), HOST.into()), ("Cookie".into(), cookie.into()), ("Authorization".into(), format!("Bearer {}", "t".repeat(32)))];
        app.handle(&Req { method, url, headers, body })
    }

    /// deleting the team file ends team sign-in: a browser that was signed in before can change nothing
    #[test]
    fn a_deleted_team_file_ends_its_sessions() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-team-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app-findings.txt"), "HIGH APP-WATCH: files - /var/www/a.sql: database dump in a web folder\n").unwrap();
        let mut team = Team::with_iterations(1000);
        team.add("ada", Role::Admin, PW, 0).unwrap();
        team.save(&dir.join(TEAM_FILE)).unwrap();
        let app = App { token: "t".repeat(32), hosts: vec![HOST.into()], cookie: "vw_7878".into(), dir: Some(dir.clone()), hostname: "h".into(), channels: vec![], totp: None, auth: Mutex::default(), team: Mutex::default(), fleet: None };
        let a = send(&app, "POST", "/login", "", &format!("name=ada&password={}", encode(PW)));
        let cookie = a.headers.iter().find(|h| h.0 == "Set-Cookie").unwrap().1.split(';').next().unwrap().to_string();
        let id = app.snapshot().findings[0].id.clone();
        let form = format!("csrf={}&id={id}&reason=x&days=5", csrf(cookie.split_once('=').unwrap().1));
        std::fs::remove_file(dir.join(TEAM_FILE)).unwrap();
        assert_eq!(send(&app, "POST", "/triage", &cookie, &form).status, 401);
        assert!(!dir.join("decisions.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn roles_are_enforced_and_only_permitted_ones_triage() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-team-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app-findings.txt"), "HIGH APP-WATCH: files - /var/www/a.sql: database dump in a web folder\n").unwrap();
        let mut team = Team::with_iterations(1000);
        for (n, r) in [("ada", Role::Admin), ("oli", Role::Operator), ("vic", Role::Viewer)] {
            team.add(n, r, PW, 0).unwrap();
        }
        team.save(&dir.join(TEAM_FILE)).unwrap();
        let app = App { token: "t".repeat(32), hosts: vec![HOST.into()], cookie: "vw_7878".into(), dir: Some(dir.clone()), hostname: "h".into(), channels: vec![], totp: None, auth: Mutex::default(), team: Mutex::default(), fleet: None };

        // the shared token opens nothing once there is a team
        assert_eq!(send(&app, "GET", "/", "", "").status, 401);
        assert_eq!(send(&app, "POST", "/login", "", &format!("token={}", "t".repeat(32))).status, 401);
        let enter = |name: &str| {
            let a = send(&app, "POST", "/login", "", &format!("name={name}&password={}", encode(PW)));
            assert_eq!(a.status, 303, "{name}");
            a.headers.iter().find(|h| h.0 == "Set-Cookie").unwrap().1.split(';').next().unwrap().to_string()
        };
        let (vic, oli) = (enter("vic"), enter("oli"));
        for url in ["/reports", "/report.txt", "/report.md", "/report.html", "/export.csv", "/export.json", "/cves.csv", "/cve-history.csv", "/cve-history.json", "/compare.csv"] {
            assert_eq!(send(&app, "GET", url, &vic, "").status, 403, "{url}");
            assert_eq!(send(&app, "GET", url, &oli, "").status, 200, "{url}");
        }
        for url in ["/", "/findings", "/cves", "/servers", "/history", "/compare"] {
            assert_eq!(send(&app, "GET", url, &vic, "").status, 200, "{url}");
        }
        assert!(!send(&app, "GET", "/findings", &vic, "").body.contains("action=\"/triage\""));
        assert!(!send(&app, "GET", "/", &vic, "").body.contains("href=\"/report"), "no link a viewer cannot open");
        assert!(send(&app, "GET", "/findings", &oli, "").body.contains("action=\"/triage\""));

        let id = app.snapshot().findings[0].id.clone();
        let form = |cookie: &str, days: &str| format!("csrf={}&id={id}&reason=not+served&days={days}", csrf(cookie.split_once('=').unwrap().1));
        assert_eq!(send(&app, "POST", "/triage", "", &form(&oli, "5")).status, 401);
        assert_eq!(send(&app, "POST", "/triage", &vic, &form(&vic, "5")).status, 403);
        assert_eq!(send(&app, "POST", "/triage", &oli, &form(&vic, "5")).status, 403, "another session's CSRF value");
        assert_eq!(send(&app, "POST", "/triage", &oli, &form(&oli, "900")).status, 400);
        assert!(!dir.join("decisions.json").exists());
        assert_eq!(send(&app, "POST", "/triage", &oli, &form(&oli, "5")).status, 303);
        let s = app.snapshot();
        assert_eq!((s.findings.len(), s.aside.len(), s.aside[0].reason.as_str()), (0, 1, "not served"));

        let undo = |cookie: &str| format!("csrf={}&op=undo&id={id}", csrf(cookie.split_once('=').unwrap().1));
        assert!(send(&app, "GET", "/findings", &oli, "").body.contains("value=\"undo\""));
        assert!(!send(&app, "GET", "/findings", &vic, "").body.contains("value=\"undo\""));
        assert_eq!(send(&app, "POST", "/triage", &vic, &undo(&vic)).status, 403);
        assert_eq!(send(&app, "POST", "/triage", &oli, &undo(&vic)).status, 403);
        assert_eq!(send(&app, "POST", "/triage", &oli, &undo(&oli)).status, 303);
        assert_eq!((app.snapshot().findings.len(), app.snapshot().aside.len()), (1, 0));
        assert_eq!(send(&app, "POST", "/triage", &oli, &undo(&oli)).status, 404);

        // several at once: one unknown id and nothing is written
        std::fs::write(dir.join("app-findings.txt"), "HIGH APP-WATCH: files - /var/www/a.sql: database dump in a web folder\nHIGH APP-WATCH: files - /var/www/c.sql: database dump in a web folder\n").unwrap();
        let before = std::fs::read_to_string(dir.join("decisions.json")).unwrap();
        let all: String = app.snapshot().findings.iter().map(|f| format!("&id={}", f.id)).collect();
        assert_eq!(all.matches("&id=").count(), 2);
        let bulk = |ids: &str, extra: &str| format!("{}{ids}&reason=test+data&days=3{extra}", format!("csrf={}", csrf(oli.split_once('=').unwrap().1)));
        assert!(send(&app, "GET", "/findings", &oli, "").body.contains("form=\"bulk\""));
        assert_eq!(send(&app, "POST", "/triage", &oli, &bulk(&format!("{all}&id=v00000000000"), "")).status, 404);
        assert_eq!(send(&app, "POST", "/triage", &oli, &bulk("", "")).status, 404);
        assert_eq!(send(&app, "POST", "/triage", &oli, &bulk(&all, "&state=not_affected")).status, 400);
        assert_eq!(send(&app, "POST", "/triage", &oli, &bulk(&all, "&state=resolved")).status, 400);
        assert_eq!(std::fs::read_to_string(dir.join("decisions.json")).unwrap(), before);
        assert_eq!(send(&app, "POST", "/triage", &oli, &bulk(&all, "&state=false_positive")).status, 303);
        assert_eq!((app.snapshot().findings.len(), app.snapshot().aside.len()), (0, 2));

        let fleet_item = app.merged(&app.snapshot()).1;
        assert!(fleet_item.is_empty(), "the only finding was set aside");
        std::fs::write(dir.join("app-findings.txt"), "HIGH APP-WATCH: files - /var/www/b.sql: database dump in a web folder\n").unwrap();
        let w = app.merged(&app.snapshot()).1[0].id.clone();
        let form = |cookie: &str, who: &str| format!("csrf={}&id={w}&status=waiting&assignee={who}&comment=%3Cb%3E", csrf(cookie.split_once('=').unwrap().1));
        assert_eq!(send(&app, "POST", "/work", "", &form(&oli, "oli")).status, 401);
        assert_eq!(send(&app, "POST", "/work", &vic, &form(&vic, "oli")).status, 403);
        assert_eq!(send(&app, "POST", "/work", &oli, &form(&vic, "oli")).status, 403);
        assert_eq!(send(&app, "POST", "/work", &oli, &form(&oli, "nobody-here")).status, 400);
        assert!(!dir.join("ui-work.json").exists());
        assert_eq!(send(&app, "POST", "/work", &oli, &form(&oli, "ada")).status, 303);
        let page = send(&app, "GET", "/work", &vic, "").body;
        assert!(page.contains("Assigned to ada") && page.contains("&lt;b&gt;") && !page.contains("action=\"/work\""));
        assert_eq!(send(&app, "GET", "/work.csv", &vic, "").status, 403);
        assert!(send(&app, "GET", "/work.csv", &oli, "").body.contains("\"waiting\",\"ada\""));
        let make = |who: &str, cookie: &str| format!("csrf={}&campaign=create&name=%3Ci%3Eq&owner={who}&due=2030-01-31&id={w}", csrf(cookie.split_once('=').unwrap().1));
        assert_eq!(send(&app, "POST", "/work", &vic, &make("ada", &vic)).status, 403);
        assert_eq!(send(&app, "POST", "/work", &oli, &make("ada", &vic)).status, 403);
        assert_eq!(send(&app, "POST", "/work", &oli, &make("nobody-here", &oli)).status, 400);
        assert_eq!(send(&app, "POST", "/work", &oli, &make("ada", &oli)).status, 303);
        let page = send(&app, "GET", "/work", &vic, "").body;
        assert!(page.contains("&lt;i&gt;q") && page.contains("0 of 1 fixed"));
        assert_eq!(send(&app, "GET", "/components", &vic, "").status, 200);

        // a role taken away applies at once, and a damaged file lets nobody in
        team.set_role("oli", Role::Viewer, 1).unwrap();
        team.save(&dir.join(TEAM_FILE)).unwrap();
        assert_eq!(send(&app, "GET", "/reports", &oli, "").status, 403);
        assert_eq!(send(&app, "POST", "/logout", &oli, &form(&oli, "1")).status, 303);
        assert_eq!(send(&app, "GET", "/", &oli, "").status, 401);
        std::fs::write(dir.join(TEAM_FILE), "{broken").unwrap();
        assert_eq!(send(&app, "GET", "/", &vic, "").status, 401);
        assert_eq!(send(&app, "POST", "/login", "", &format!("token={}", "t".repeat(32))).status, 401);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod script_tests {
    /// app.js has no test runner; these keep two guards that a browser showed were needed
    #[test]
    fn filters_and_rows_are_guarded() {
        let js = include_str!("../assets/app.js");
        assert!(js.contains("if (!area || !kev) return;"), "Team work filters must not reach the findings address code");
        assert!(js.contains(r#"all("tbody tr").filter(function (r) { return r.querySelector("a[href^='#']"); })"#), "plain tables have no panel to open");
    }
}
