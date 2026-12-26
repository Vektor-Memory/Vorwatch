//! Optional single sign-on through a reverse proxy that has already signed the person in. Off unless both
//! VORWATCH_UI_PROXY_HEADER (the header carrying the user name) and VORWATCH_UI_PROXY_SECRET (24 or more letters
//! and digits) are set. The proxy sends the secret in X-Vorwatch-Proxy-Secret, so that other programs on this
//! machine cannot name themselves. The dashboard listens on loopback only. The name must be an active team
//! member, and the role comes from the team file: nobody is created here.

use crate::render::User;
use crate::team::Team;
use ring::{digest, hmac};

const SECRET_HEADER: &str = "X-Vorwatch-Proxy-Secret";

#[derive(Clone)]
pub struct Proxy {
    header: String,
    secret: String,
}

impl Proxy {
    pub fn new(header: &str, secret: &str) -> Option<Proxy> {
        let token = |c: char| c.is_ascii_alphanumeric() || c == '-';
        let reserved = ["host", "cookie", "authorization", "origin", SECRET_HEADER];
        let sound = !header.is_empty()
            && header.chars().all(token)
            && !reserved.iter().any(|r| r.eq_ignore_ascii_case(header))
            && secret.len() >= 24
            && secret.chars().all(|c| c.is_ascii_alphanumeric());
        sound.then(|| Proxy { header: header.into(), secret: secret.into() })
    }

    /// the user and a value standing in for the session, if this request came through the proxy
    fn member(&self, headers: &[(String, String)], team: &Team) -> Option<(User, String)> {
        // exactly one of each: a client's own copy next to the proxy's is refused
        let one = |name: &str| {
            let mut all = headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name));
            all.next().filter(|_| all.next().is_none()).map(|h| h.1.as_str())
        };
        // equal digests, so that timing tells nothing about the secret
        let sent = digest::digest(&digest::SHA256, one(SECRET_HEADER)?.as_bytes());
        let want = digest::digest(&digest::SHA256, self.secret.as_bytes());
        if sent.as_ref().iter().zip(want.as_ref()).fold(0u8, |d, (x, y)| d | (x ^ y)) != 0 {
            return None;
        }
        let name = one(&self.header)?;
        let (name, role, _) = team.list().find(|m| m.0 == name && !m.2)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.secret.as_bytes());
        // new at each start of the program, so a copied value does not work for ever
        static START: std::sync::OnceLock<Option<[u8; 16]>> = std::sync::OnceLock::new();
        let start = (*START.get_or_init(|| {
            let mut b = [0u8; 16];
            getrandom::getrandom(&mut b).ok().map(|_| b)
        }))?;
        let csrf = hmac::sign(&key, &[b"csrf:", &start[..], name.as_bytes()].concat()).as_ref().iter().map(|x| format!("{x:02x}")).collect();
        Some((User { name: name.into(), role, csrf }, String::new()))
    }
}

fn from_env() -> Option<Proxy> {
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (header, secret) = (get("VORWATCH_UI_PROXY_HEADER"), get("VORWATCH_UI_PROXY_SECRET"));
    if header.is_none() && secret.is_none() {
        return None;
    }
    let proxy = header.zip(secret).and_then(|(h, s)| Proxy::new(&h, &s));
    if proxy.is_none() {
        eprintln!("proxy sign-in stays off: it needs a header name and a secret of 24 or more letters and digits");
    }
    proxy
}

#[cfg(test)]
thread_local!(static TEST: std::cell::RefCell<Option<Proxy>> = const { std::cell::RefCell::new(None) });

pub fn member(headers: &[(String, String)], team: &Team) -> Option<(User, String)> {
    #[cfg(test)]
    return TEST.with(|p| p.borrow().as_ref().and_then(|p| p.member(headers, team)));
    #[cfg(not(test))]
    {
        static PROXY: std::sync::OnceLock<Option<Proxy>> = std::sync::OnceLock::new();
        PROXY.get_or_init(from_env).as_ref()?.member(headers, team)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{App, Req, TEAM_FILE};
    use crate::team::Role;

    const SECRET: &str = "abcdefghijklmnopqrstuvwxyz";

    #[test]
    fn off_unless_well_configured() {
        assert!(Proxy::new("X-Remote-User", SECRET).is_some());
        for (h, s) in [("", SECRET), ("Cookie", SECRET), ("Host", SECRET), ("x-vorwatch-proxy-secret", SECRET), ("a b", SECRET), ("X-Remote-User", "short")] {
            assert!(Proxy::new(h, s).is_none(), "{h} {s}");
        }
        assert!(from_env().is_none() || std::env::var_os("VORWATCH_UI_PROXY_HEADER").is_some());
    }

    #[test]
    fn only_the_proxy_can_name_an_active_member() {
        let dir = std::env::temp_dir().join(format!("vorwatch-ui-proxy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut team = Team::with_iterations(1000);
        team.add("ada", Role::Admin, "correct horse battery", 0).unwrap();
        team.add("vic", Role::Viewer, "correct horse battery", 0).unwrap();
        team.add("gone", Role::Viewer, "correct horse battery", 0).unwrap();
        team.set_disabled("gone", true, 0).unwrap();
        team.save(&dir.join(TEAM_FILE)).unwrap();
        let app = App { token: "t".repeat(32), hosts: vec!["h:1".into()], cookie: "vw_1".into(), dir: Some(dir.clone()), hostname: "h".into(), channels: vec![], totp: None, auth: Default::default(), team: Default::default(), fleet: None };
        let send = |method: &str, url: &str, extra: &[(&str, &str)], body: &str| {
            let headers = [("Host", "h:1")].iter().chain(extra).map(|h| (h.0.to_string(), h.1.to_string())).collect();
            app.handle(&Req { method, url, headers, body })
        };
        let vic = [("X-Remote-User", "vic"), (SECRET_HEADER, SECRET)];
        assert_eq!(send("GET", "/", &vic, "").status, 401, "off by default");

        TEST.with(|p| *p.borrow_mut() = Proxy::new("X-Remote-User", SECRET));
        assert_eq!(send("GET", "/", &vic, "").status, 200);
        assert_eq!(send("GET", "/reports", &vic, "").status, 403, "the team file's role applies");
        for bad in [
            vec![("X-Remote-User", "vic")],
            vec![("X-Remote-User", "vic"), (SECRET_HEADER, "wrong")],
            vec![("X-Remote-User", "nobody"), (SECRET_HEADER, SECRET)],
            vec![("X-Remote-User", "gone"), (SECRET_HEADER, SECRET)],
            vec![("X-Remote-User", "ada"), ("x-remote-user", "vic"), (SECRET_HEADER, SECRET)],
        ] {
            assert_eq!(send("GET", "/", &bad, "").status, 401, "{bad:?}");
        }
        // the CSRF value is not one that the name and secret alone give
        let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
        let old: String = hmac::sign(&key, b"csrf:ada").as_ref().iter().map(|x| format!("{x:02x}")).collect();
        let ada_headers = [("X-Remote-User".to_string(), "ada".to_string()), (SECRET_HEADER.to_string(), SECRET.to_string())];
        let (a, b) = (member(&ada_headers, &team).unwrap().0.csrf, member(&ada_headers, &team).unwrap().0.csrf);
        assert!(a == b && a != old);
        // writes still need the page's CSRF value
        let ada = [("X-Remote-User", "ada"), (SECRET_HEADER, SECRET)];
        assert_eq!(send("POST", "/logout", &ada, "csrf=no").status, 403);
        TEST.with(|p| *p.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
