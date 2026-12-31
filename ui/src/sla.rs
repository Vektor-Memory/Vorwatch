//! Time targets per severity, from VORWATCH_UI_SLA. Off unless configured.

use crate::data::Sev;
use std::cell::RefCell;
use std::sync::OnceLock;

/// days allowed, in the order of Sev::ALL
pub type Targets = [Option<i64>; 5];

pub const OPTIONS: [(&str, &str); 5] = [("breached", "Breached"), ("risk", "At risk"), ("within", "Within"), ("nodate", "No date"), ("none", "No target")];

static SET: OnceLock<Targets> = OnceLock::new();
thread_local!(static TEST: RefCell<Option<Targets>> = const { RefCell::new(None) });

/// "CRITICAL=7,HIGH=30": whole days from 1 to 3650
pub fn parse(text: &str) -> Result<Targets, String> {
    let mut t = Targets::default();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("VORWATCH_UI_SLA: \"{part}\" is not SEVERITY=DAYS");
        let (name, days) = part.split_once('=').ok_or_else(bad)?;
        let i = Sev::ALL.iter().position(|s| s.label().eq_ignore_ascii_case(name.trim())).ok_or_else(bad)?;
        t[i] = Some(days.trim().parse().ok().filter(|d| (1..=3650).contains(d)).ok_or_else(bad)?);
    }
    Ok(t)
}

pub fn set(t: Targets) {
    let _ = SET.set(t);
}

/// for tests: this thread only
#[cfg(test)]
pub fn set_here(t: Option<Targets>) {
    TEST.with(|x| *x.borrow_mut() = t);
}

/// None when no target is configured
pub fn targets() -> Option<Targets> {
    TEST.with(|x| *x.borrow()).or_else(|| SET.get().copied()).filter(|t| t.iter().any(Option::is_some))
}

/// the key of one of OPTIONS; `age` is days since first seen. The last fifth of the time is "at risk".
pub fn state(t: &Targets, sev: Sev, age: Option<i64>) -> &'static str {
    let target = Sev::ALL.iter().position(|s| *s == sev).and_then(|i| t[i]);
    match (target, age) {
        (None, _) => "none",
        (_, None) => "nodate",
        (Some(d), Some(a)) if a > d => "breached",
        (Some(d), Some(a)) if d - a <= (d / 5).max(1) => "risk",
        _ => "within",
    }
}

pub fn word(state: &str) -> &'static str {
    OPTIONS.iter().find(|o| o.0 == state).map_or("No target", |o| o.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_and_judged() {
        let t = parse("critical=7, HIGH=30").unwrap();
        let (c, h) = (Sev::ALL[0], Sev::ALL[1]);
        assert_eq!([state(&t, c, Some(0)), state(&t, c, Some(6)), state(&t, c, Some(7)), state(&t, c, Some(8))], ["within", "risk", "risk", "breached"]);
        assert_eq!((state(&t, h, None), state(&t, Sev::ALL[2], Some(999))), ("nodate", "none"));
        assert!(parse("HIGH=0").is_err() && parse("SOON=3").is_err() && parse("HIGH").is_err());
        set_here(Some(Targets::default()));
        assert!(targets().is_none());
        set_here(None);
    }

    #[test]
    fn pages_filter_and_report() {
        use crate::render::{findings, Ctx};
        let s = crate::data::demo();
        let c = Ctx { s: &s, now: s.scanned_at + 400 * 86400, demo: false, host: "h", channels: &[], user: None };
        let off = findings(&c, "/findings");
        assert!(!off.contains("data-sla") && !off.contains("id=\"sla\""));
        assert!(!crate::report::text(&crate::report::model(&s, "h", c.now, false)).contains("SLA"));
        set_here(Some(parse("CRITICAL=7,HIGH=30,MEDIUM=90,LOW=180").unwrap()));
        let on = findings(&c, "/findings");
        let report = crate::report::text(&crate::report::model(&s, "h", c.now, false));
        // over 200 rows the server filters
        let mut long = crate::data::demo();
        let one = long.findings.iter().find(|f| f.first.is_empty()).expect("an undated finding").clone();
        long.findings = vec![one; 201];
        let c = Ctx { s: &long, ..c };
        let none = findings(&c, "/findings?sla=within");
        let undated = findings(&c, "/findings?sla=nodate");
        set_here(None);
        assert!(on.contains("id=\"sla\"") && on.contains("data-sla=\"breached\"") && on.contains("SLA: Breached"));
        assert!(report.to_lowercase().contains("sla targets") && report.contains("Breached"));
        assert!(none.contains("0 of 201 findings") && undated.contains("201 of 201 findings"));
    }
}
