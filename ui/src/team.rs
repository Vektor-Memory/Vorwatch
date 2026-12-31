//! Named users with one of three roles. Passwords are stored as salted PBKDF2-HMAC-SHA256, sessions only as
//! hashes and only in memory. Everything that is not listed in `can` is refused. Times are passed in by the
//! caller (seconds since 1970), so the rules can be tested without waiting.

use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, pbkdf2};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::Path;

pub const ITERATIONS: u32 = 600_000;
pub const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 1024;
const SESSION_TIME: i64 = 12 * 3600;
const SESSIONS_PER_USER: usize = 4;
const WINDOW: i64 = 300;
const MAX_FAILED_USER: usize = 5;
const MAX_FAILED_ALL: usize = 30;
const MAX_EVENTS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

/// whether this role may make this request; `path` has no query string. Unknown requests are refused.
pub fn can(role: Role, method: &str, path: &str) -> bool {
    let needed = match (method, path) {
        ("GET", "/" | "/findings" | "/cves" | "/licences" | "/components" | "/projects" | "/paths" | "/coverage" | "/history" | "/compare" | "/alerts" | "/servers" | "/checks") => Role::Viewer,
        ("GET", "/reports" | "/report.txt" | "/report.md" | "/report.html" | "/export.csv" | "/export.json" | "/cves.csv" | "/cve-history.csv" | "/cve-history.json" | "/compare.csv" | "/sbom.cdx.json" | "/openvex.json" | "/cyclonedx-vex.json") => Role::Operator,
        // sets a finding aside in decisions.json; users are managed on the command line only
        ("POST", "/triage") => Role::Operator,
        // switching a check off makes the server see less, so it takes the highest role
        ("POST", "/checks") => Role::Admin,
        ("POST", "/logout") => Role::Viewer,
        ("GET", "/work") => Role::Viewer,
        ("GET", "/work.csv") | ("POST", "/work") => Role::Operator,
        _ => return false,
    };
    rank(role) >= rank(needed)
}

fn rank(r: Role) -> u8 {
    match r {
        Role::Viewer => 1,
        Role::Operator => 2,
        Role::Admin => 3,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadName,
    WeakPassword,
    Exists,
    Unknown,
    LastAdmin,
    /// wrong name, password, second factor or a disabled account: the caller is not told which
    Refused,
    TooMany,
    Store(String),
}

#[derive(Serialize, Deserialize)]
struct User {
    name: String,
    role: Role,
    salt: String,
    hash: String,
    iterations: u32,
    #[serde(default)]
    disabled: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct File {
    format: u32,
    users: Vec<User>,
}

pub struct Team {
    users: Vec<User>,
    sessions: Vec<([u8; 32], String, i64)>,
    failed: Vec<(i64, String)>,
    events: Vec<String>,
    iterations: u32,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).map_err(|_| Error::Store("no random numbers available".into()))?;
    Ok(b)
}

pub fn good_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-_".contains(&c))
}

fn token_hash(token: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, token.as_bytes()).as_ref());
    out
}

fn derive(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = NonZeroU32::new(iterations).unwrap_or(NonZeroU32::MIN);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, n, salt, password.as_bytes(), &mut out);
    out
}

impl Team {
    pub fn new() -> Team {
        Team::with_iterations(ITERATIONS)
    }

    /// fewer iterations are only for tests
    pub fn with_iterations(iterations: u32) -> Team {
        Team { users: Vec::new(), sessions: Vec::new(), failed: Vec::new(), events: Vec::new(), iterations }
    }

    /// no file means no team; a file that cannot be understood is an error, never an empty team
    pub fn load(path: &Path) -> Result<Team, Error> {
        let mut team = Team::new();
        if let Some(text) = Team::read(path)? {
            team.replace(&text)?;
        }
        Ok(team)
    }

    /// None: there is no team file. A link or anything but a plain file is an error.
    pub fn read(path: &Path) -> Result<Option<String>, Error> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Ok(m) if m.is_file() => std::fs::read_to_string(path).map(Some).map_err(|e| Error::Store(e.to_string())),
            _ => Err(Error::Store("the team file cannot be used".into())),
        }
    }

    /// takes the users from the file's text; sessions of users who are gone, disabled or have a new password end
    pub fn replace(&mut self, text: &str) -> Result<(), Error> {
        let file: File = serde_json::from_str(text).map_err(|_| Error::Store("the team file is damaged".into()))?;
        let sound = file.format == 1
            && file.users.iter().all(|u| {
                good_name(&u.name) && u.iterations > 0 && u.iterations <= 10_000_000 && unhex(&u.salt).is_some() && unhex(&u.hash).is_some()
            });
        if !sound {
            return Err(Error::Store("the team file is damaged".into()));
        }
        let old = std::mem::replace(&mut self.users, file.users);
        let users = &self.users;
        self.sessions.retain(|s| {
            let before = old.iter().find(|u| u.name == s.1);
            users.iter().any(|u| u.name == s.1 && !u.disabled && before.is_some_and(|b| b.hash == u.hash))
        });
        Ok(())
    }

    pub fn list(&self) -> impl Iterator<Item = (&str, Role, bool)> {
        self.users.iter().map(|u| (u.name.as_str(), u.role, u.disabled))
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let store = |e: std::io::Error| Error::Store(e.to_string());
        let users = self
            .users
            .iter()
            .map(|u| User { name: u.name.clone(), role: u.role, salt: u.salt.clone(), hash: u.hash.clone(), iterations: u.iterations, disabled: u.disabled })
            .collect();
        let text = serde_json::to_string(&File { format: 1, users }).map_err(|e| Error::Store(e.to_string()))?;
        let tmp = path.with_extension("tmp");
        let mut options = std::fs::OpenOptions::new();
        // never write through something already sitting at that name
        let _ = std::fs::remove_file(&tmp);
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(store)?;
        f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(store)?;
        std::fs::rename(&tmp, path).map_err(store)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// what happened, for the caller's log: never passwords or session values
    pub fn take_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.events)
    }

    fn note(&mut self, t: i64, what: String) {
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(format!("{t} {what}"));
    }

    fn password_record(&self, password: &str) -> Result<(String, String), Error> {
        if password.chars().count() < MIN_PASSWORD || password.len() > MAX_PASSWORD {
            return Err(Error::WeakPassword);
        }
        let salt = random::<16>()?;
        Ok((hex(&salt), hex(&derive(password, &salt, self.iterations))))
    }

    fn index(&self, name: &str) -> Result<usize, Error> {
        self.users.iter().position(|u| u.name == name).ok_or(Error::Unknown)
    }

    fn only_admin(&self, i: usize) -> bool {
        let active = |u: &User| u.role == Role::Admin && !u.disabled;
        active(&self.users[i]) && self.users.iter().filter(|u| active(u)).count() == 1
    }

    /// the first user must be an admin
    pub fn add(&mut self, name: &str, role: Role, password: &str, t: i64) -> Result<(), Error> {
        if !good_name(name) {
            return Err(Error::BadName);
        }
        if self.index(name).is_ok() {
            return Err(Error::Exists);
        }
        if self.users.is_empty() && role != Role::Admin {
            return Err(Error::LastAdmin);
        }
        let (salt, hash) = self.password_record(password)?;
        self.users.push(User { name: name.into(), role, salt, hash, iterations: self.iterations, disabled: false });
        self.note(t, format!("user added {name} {role:?}"));
        Ok(())
    }

    fn sign_out_user(&mut self, name: &str) {
        self.sessions.retain(|s| s.1 != name);
    }

    pub fn set_password(&mut self, name: &str, password: &str, t: i64) -> Result<(), Error> {
        let i = self.index(name)?;
        let (salt, hash) = self.password_record(password)?;
        let iterations = self.iterations;
        let u = &mut self.users[i];
        (u.salt, u.hash, u.iterations) = (salt, hash, iterations);
        self.sign_out_user(name);
        self.note(t, format!("password changed {name}"));
        Ok(())
    }

    pub fn set_role(&mut self, name: &str, role: Role, t: i64) -> Result<(), Error> {
        let i = self.index(name)?;
        if role != Role::Admin && self.only_admin(i) {
            return Err(Error::LastAdmin);
        }
        self.users[i].role = role;
        self.note(t, format!("role changed {name} {role:?}"));
        Ok(())
    }

    pub fn set_disabled(&mut self, name: &str, disabled: bool, t: i64) -> Result<(), Error> {
        let i = self.index(name)?;
        if disabled && self.only_admin(i) {
            return Err(Error::LastAdmin);
        }
        self.users[i].disabled = disabled;
        self.sign_out_user(name);
        self.note(t, format!("user {name} disabled={disabled}"));
        Ok(())
    }

    pub fn remove(&mut self, name: &str, t: i64) -> Result<(), Error> {
        let i = self.index(name)?;
        if self.only_admin(i) {
            return Err(Error::LastAdmin);
        }
        self.users.remove(i);
        self.sign_out_user(name);
        self.note(t, format!("user removed {name}"));
        Ok(())
    }

    /// returns the session value for the cookie. `second` checks the user's second factor and is only asked after
    /// the password was right.
    pub fn login(&mut self, name: &str, password: &str, second: impl FnOnce(&str) -> bool, t: i64) -> Result<String, Error> {
        self.failed.retain(|f| t - f.0 < WINDOW);
        // names that cannot exist share one entry, so that the list stays small and the log clean
        let name = if good_name(name) { name } else { "?" };
        if self.failed.len() >= MAX_FAILED_ALL || self.failed.iter().filter(|f| f.1 == name).count() >= MAX_FAILED_USER {
            return Err(Error::TooMany);
        }
        let user = self.users.iter().find(|u| u.name == name);
        let password = if password.len() > MAX_PASSWORD { "" } else { password };
        let ok = match user {
            Some(u) => {
                let (salt, hash) = (unhex(&u.salt).unwrap_or_default(), unhex(&u.hash).unwrap_or_default());
                let n = NonZeroU32::new(u.iterations).unwrap_or(NonZeroU32::MIN);
                pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, n, &salt, password.as_bytes(), &hash).is_ok() && !u.disabled
            }
            None => {
                // the same work for an unknown name, so that timing does not tell which names exist
                let _ = derive(password, b"no such user....", self.iterations);
                false
            }
        };
        if !(ok && second(name)) {
            self.failed.push((t, name.to_string()));
            self.note(t, format!("sign-in refused {name}"));
            return Err(Error::Refused);
        }
        let token = hex(&random::<24>()?);
        self.sessions.retain(|s| s.2 > t);
        while self.sessions.iter().filter(|s| s.1 == name).count() >= SESSIONS_PER_USER {
            let oldest = self.sessions.iter().position(|s| s.1 == name).unwrap_or(0);
            self.sessions.remove(oldest);
        }
        self.sessions.push((token_hash(&token), name.to_string(), t + SESSION_TIME));
        self.note(t, format!("signed in {name}"));
        Ok(token)
    }

    /// who this session belongs to now; the role is read each time, so a change applies at once
    pub fn session(&self, token: &str, t: i64) -> Option<(&str, Role)> {
        let h = token_hash(token);
        let s = self.sessions.iter().find(|s| s.0 == h && s.2 > t)?;
        self.users.iter().find(|u| u.name == s.1 && !u.disabled).map(|u| (u.name.as_str(), u.role))
    }

    #[cfg(test)]
    pub fn allowed(&self, token: &str, method: &str, path: &str, t: i64) -> bool {
        self.session(token, t).is_some_and(|(_, role)| can(role, method, path))
    }

    pub fn logout(&mut self, token: &str) {
        let h = token_hash(token);
        self.sessions.retain(|s| s.0 != h);
    }
}

impl Default for Team {
    fn default() -> Team {
        Team::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";

    fn team() -> Team {
        let mut t = Team::with_iterations(1000);
        t.add("ada", Role::Admin, PW, 0).unwrap();
        t.add("vic", Role::Viewer, PW, 0).unwrap();
        t.add("oli", Role::Operator, PW, 0).unwrap();
        t
    }

    fn enter(t: &mut Team, name: &str, now: i64) -> String {
        t.login(name, PW, |_| true, now).unwrap()
    }

    #[test]
    fn roles_are_ordered_and_unknown_requests_are_refused() {
        for (role, reports, team_page) in [(Role::Viewer, false, false), (Role::Operator, true, false), (Role::Admin, true, true)] {
            assert!(can(role, "GET", "/findings"));
            assert_eq!(can(role, "GET", "/report.txt"), reports);
            assert_eq!(can(role, "POST", "/triage"), reports);
            assert_eq!(can(role, "GET", "/export.csv"), reports);
            assert!(!can(role, "POST", "/team"), "users are not managed over the web: {team_page}");
            assert!(!can(role, "POST", "/findings") && !can(role, "GET", "/team/x") && !can(role, "DELETE", "/team"));
        }
    }

    #[test]
    fn sessions_expire_end_and_follow_role_changes() {
        let mut t = team();
        let s = enter(&mut t, "vic", 100);
        assert_eq!(t.session(&s, 101), Some(("vic", Role::Viewer)));
        assert!(!t.allowed(&s, "GET", "/reports", 101));
        t.set_role("vic", Role::Operator, 102).unwrap();
        assert!(t.allowed(&s, "GET", "/reports", 103));
        assert!(t.session(&s, 100 + SESSION_TIME).is_none());
        assert!(t.session("made-up", 101).is_none());
        t.logout(&s);
        assert!(t.session(&s, 104).is_none());
        let s = enter(&mut t, "vic", 105);
        t.set_disabled("vic", true, 106).unwrap();
        assert!(t.session(&s, 107).is_none());
        assert_eq!(t.login("vic", PW, |_| true, 108), Err(Error::Refused));
        let s = enter(&mut t, "oli", 105);
        t.set_password("oli", "another long password", 106).unwrap();
        assert!(t.session(&s, 107).is_none());
    }

    #[test]
    fn wrong_answers_are_refused_and_slowed() {
        let mut t = team();
        assert_eq!(t.login("ada", "wrong password here", |_| panic!("asked too early"), 0), Err(Error::Refused));
        assert_eq!(t.login("ada", PW, |_| false, 1), Err(Error::Refused));
        assert_eq!(t.login("nobody", PW, |_| true, 1), Err(Error::Refused));
        for n in 0..3 {
            let _ = t.login("ada", "wrong password here", |_| true, 2 + n);
        }
        assert_eq!(t.login("ada", PW, |_| true, 10), Err(Error::TooMany));
        assert!(t.login("vic", PW, |_| true, 10).is_ok(), "one locked name does not lock the others");
        assert!(t.login("ada", PW, |_| true, 400).is_ok());
        for n in 0..MAX_FAILED_ALL {
            let _ = t.login(&format!("x{n}"), PW, |_| true, 1000);
        }
        assert_eq!(t.login("vic", PW, |_| true, 1001), Err(Error::TooMany), "guessing across names is slowed too");
    }

    #[test]
    fn the_last_admin_stays_and_input_is_checked() {
        let mut t = Team::with_iterations(1000);
        assert_eq!(t.add("vic", Role::Viewer, PW, 0), Err(Error::LastAdmin));
        t.add("ada", Role::Admin, PW, 0).unwrap();
        assert_eq!(t.remove("ada", 0), Err(Error::LastAdmin));
        assert_eq!(t.set_role("ada", Role::Viewer, 0), Err(Error::LastAdmin));
        assert_eq!(t.set_disabled("ada", true, 0), Err(Error::LastAdmin));
        assert_eq!(t.add("ada", Role::Admin, PW, 0), Err(Error::Exists));
        assert_eq!(t.add("a b\n", Role::Viewer, PW, 0), Err(Error::BadName));
        assert_eq!(t.add("bo", Role::Viewer, "short", 0), Err(Error::WeakPassword));
        assert_eq!(t.remove("nobody", 0), Err(Error::Unknown));
    }

    #[test]
    fn the_file_holds_no_password_or_session_and_damage_is_an_error() {
        let path = std::env::temp_dir().join(format!("vorwatch-team-{}.json", std::process::id()));
        let mut t = team();
        let s = enter(&mut t, "ada", 0);
        t.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(PW) && !text.contains(&s));
        let mut again = Team::load(&path).unwrap();
        assert!(again.login("ada", PW, |_| true, 0).is_ok());
        assert!(again.session(&s, 1).is_none(), "a restart signs everyone out");
        assert!(t.take_events().iter().all(|e| !e.contains(PW) && !e.contains(&s)));
        std::fs::write(&path, "{broken").unwrap();
        assert!(matches!(Team::load(&path), Err(Error::Store(_))));
        std::fs::remove_file(&path).unwrap();
        assert!(Team::load(&path).unwrap().is_empty());
    }
}
