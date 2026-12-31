//! Open age, time to fix, backlog over time, and a comparison of two dates from the CVE history.
//! Only dated records are counted; an undated one is reported as left out, never as zero days.

use crate::cve::Entry;
use crate::data::{Sev, Snapshot};
use crate::render::{self, badge, cell, chart, day_number, esc, when, Ctx};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// most rows drawn per list; the CSV has all of them
const SHOWN: usize = 500;

fn day(date: &str) -> Option<i64> {
    date.get(..10).and_then(day_number)
}

fn entries(s: &Snapshot) -> &[Entry] {
    s.cve.history.as_ref().map_or(&[], |h| &h.entries)
}

/// "12 days (n=3)", or "no data"
fn median(v: &mut [i64]) -> String {
    if v.is_empty() {
        return "no data".into();
    }
    v.sort_unstable();
    let twice = v[(v.len() - 1) / 2] + v[v.len() / 2];
    let half = if twice % 2 == 0 { "" } else { ".5" };
    format!("{}{half} days (n={})", twice / 2, v.len())
}

pub struct Ages {
    /// (name, median open age, median time to fix), CVEs by severity
    pub cve: Vec<(Sev, String, String)>,
    /// (severity, median open age) of open application findings
    pub app: Vec<(Sev, String)>,
    pub app_fix: String,
    /// what was counted and over which dates
    pub window: Vec<String>,
}

pub fn ages(s: &Snapshot, now: i64) -> Ages {
    let today = now.div_euclid(86400);
    let (mut open, mut fixed, mut app): ([Vec<i64>; 5], [Vec<i64>; 5], [Vec<i64>; 5]) = Default::default();
    let (mut left_out, mut app_left_out) = (0, 0);
    for e in entries(s) {
        let gone = e.status == "gone";
        let end = if gone { day(&e.gone) } else { Some(today) };
        match (day(&e.first_seen), end) {
            (Some(a), Some(b)) if b >= a => (if gone { &mut fixed } else { &mut open })[Sev::parse(&e.severity) as usize].push(b - a),
            _ => left_out += 1,
        }
    }
    for f in &s.findings {
        match day(&f.first) {
            Some(a) => app[f.sev as usize].push((today - a).max(0)),
            None => app_left_out += 1,
        }
    }
    let mut app_fixed = Vec::new();
    for f in &s.fixed {
        match (day(&f.first), day(&f.fixed)) {
            (Some(a), Some(b)) if b >= a => app_fixed.push(b - a),
            _ => app_left_out += 1,
        }
    }
    let mut window = vec![match &s.cve.history {
        Some(h) => format!("CVE figures: history since {}, {left_out} undated entries left out. A CVE counts as fixed when a completed check no longer reports it; old fixed entries are eventually dropped.", h.started),
        None => "CVE figures: no CVE history has been recorded.".into(),
    }];
    window.push(format!("Application fixes are kept for 30 days only, without a severity; {app_left_out} undated application records left out."));
    Ages {
        cve: Sev::ALL.into_iter().map(|v| (v, median(&mut open[v as usize]), median(&mut fixed[v as usize]))).collect(),
        app: Sev::ALL.into_iter().map(|v| (v, median(&mut app[v as usize]))).collect(),
        app_fix: median(&mut app_fixed),
        window,
    }
}

/// every date on which the history changed or was last checked, oldest first
fn dates(s: &Snapshot) -> Vec<String> {
    let started = s.cve.history.iter().map(|h| h.started.as_str());
    let all: BTreeSet<&str> = started.chain(entries(s).iter().flat_map(|e| [e.first_seen.as_str(), e.last_seen.as_str(), e.gone.as_str()])).filter(|d| d.len() == 10 && day(d).is_some()).collect();
    all.into_iter().map(str::to_string).collect()
}

fn open_on(e: &Entry, d: i64) -> bool {
    day(&e.first_seen).is_some_and(|a| a <= d) && (e.status != "gone" || day(&e.gone).is_some_and(|g| g > d))
}

/// open CVEs on each of the last 30 history dates: critical, high, other
fn backlog(s: &Snapshot) -> Vec<(String, [u32; 3])> {
    let all = dates(s);
    all[all.len().saturating_sub(30)..].iter().map(|date| {
        let mut n = [0; 3];
        let d = day(date).unwrap_or(0);
        for e in entries(s).iter().filter(|e| open_on(e, d)) {
            n[(Sev::parse(&e.severity) as usize).min(2)] += 1;
        }
        (date.clone(), n)
    }).collect()
}

/// the section of the History page
pub fn section(c: &Ctx) -> String {
    let a = ages(c.s, c.now);
    let mut o = String::from("<section class=\"card table\"><h2>Age and time to fix (median)</h2><table><thead><tr><th>Severity</th><th>CVE open age</th><th>CVE time to fix</th><th>Application open age</th></tr></thead><tbody>");
    for ((v, open, fix), (_, app)) in a.cve.iter().zip(&a.app) {
        let _ = write!(o, "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", badge(*v), esc(open), esc(fix), esc(app));
    }
    let _ = write!(o, "</tbody></table><p>Application time to fix, all severities: {}</p>", esc(&a.app_fix));
    for line in &a.window {
        let _ = write!(o, "<p class=\"sub\">{}</p>", esc(line));
    }
    o.push_str("<p><a href=\"/compare\">Compare two dates</a></p></section>");
    let cols = backlog(c.s);
    if !cols.is_empty() {
        o.push_str(&chart("by-backlog", "Open CVEs on each date the history changed", &["critical", "high", "other"], &cols));
    }
    o
}

type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

/// new, fixed and unchanged between two dates
fn diff<'a>(s: &'a Snapshot, from: &str, to: &str) -> [Vec<&'a Entry>; 3] {
    let at = |date: &str| -> BTreeMap<Key<'a>, &'a Entry> {
        let d = day(date).unwrap_or(0);
        entries(s).iter().filter(|e| open_on(e, d)).map(|e| ((e.id.as_str(), e.package.as_str(), e.version.as_str(), e.place.as_str()), e)).collect()
    };
    let (a, b) = (at(from), at(to));
    let mut out = [
        b.iter().filter(|x| !a.contains_key(x.0)).map(|x| *x.1).collect::<Vec<_>>(),
        a.iter().filter(|x| !b.contains_key(x.0)).map(|x| *x.1).collect(),
        b.iter().filter(|x| a.contains_key(x.0)).map(|x| *x.1).collect(),
    ];
    for list in &mut out {
        list.sort_by_key(|e| Sev::parse(&e.severity));
    }
    out
}

/// the two chosen dates, earlier first; anything not in the history falls back to first and last
fn chosen(s: &Snapshot, url: &str) -> Option<(Vec<String>, String, String)> {
    let all = dates(s);
    let query = url.split_once('?').map_or("", |q| q.1).split('#').next().unwrap_or("");
    let pick = |name: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|p| p.0 == name).and_then(|p| all.iter().find(|d| *d == p.1));
    let mut from = pick("from").or(all.first())?.clone();
    let mut to = pick("to").or(all.last())?.clone();
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    Some((all, from, to))
}

const NAMES: [&str; 3] = ["New", "Fixed", "Unchanged"];

pub fn page(c: &Ctx, url: &str) -> String {
    let mut o = String::new();
    render::notices(c.s, &mut o, false);
    match chosen(c.s, url) {
        None => o.push_str("<div class=\"empty\"><h3>No CVE history yet</h3><p>There is nothing to compare. This is not the same as no change.</p></div>"),
        Some((all, from, to)) => {
            o.push_str("<form class=\"filters\" method=\"get\" action=\"/compare\">");
            for (name, label, now) in [("from", "From", &from), ("to", "To", &to)] {
                let _ = write!(o, "<label>{label} <select name=\"{name}\">");
                for d in &all {
                    let on = if d == now { " selected" } else { "" };
                    let _ = write!(o, "<option{on}>{}</option>", esc(d));
                }
                o.push_str("</select></label>");
            }
            o.push_str("<button type=\"submit\">Compare</button>");
            if c.may("GET", "/compare.csv") {
                let _ = write!(o, "<a class=\"button\" href=\"/compare.csv?from={}&amp;to={}\" download>Export CSV</a>", esc(&from), esc(&to));
            }
            o.push_str("</form><p class=\"sub\">CVEs only: application scan history keeps counts, not which findings. \"Fixed\" means no longer reported. A version change shows as one fixed and one new.</p>");
            for (name, list) in NAMES.iter().zip(diff(c.s, &from, &to)) {
                let _ = write!(o, "<section class=\"card table\"><h2>{name}: {}</h2>", list.len());
                if !list.is_empty() {
                    o.push_str("<table><thead><tr><th>CVE</th><th>Package</th><th>Severity</th><th>Found in</th></tr></thead><tbody>");
                    for e in list.iter().take(SHOWN) {
                        let _ = write!(o, "<tr><td class=\"mono\">{}</td><td>{} {}</td><td>{}</td><td class=\"mono\">{}</td></tr>", esc(&e.id), esc(&e.package), esc(&e.version), badge(Sev::parse(&e.severity)), esc(&e.place));
                    }
                    o.push_str("</tbody></table>");
                }
                if list.len() > SHOWN {
                    let _ = write!(o, "<p class=\"sub\">Only the first {SHOWN} are drawn. The CSV has all of them.</p>");
                }
                o.push_str("</section>");
            }
        }
    }
    let sub = format!("CVEs between two dates of the recorded history, as of {}.", when(c.now));
    render::shell(c, "/history", "Compare", &sub, &o, "")
}

pub fn csv(s: &Snapshot, url: &str) -> String {
    let mut o = String::from("change,cve,package,version,severity,found_in,first_seen,gone\r\n");
    let Some((_, from, to)) = chosen(s, url) else { return o };
    for (name, list) in NAMES.iter().zip(diff(s, &from, &to)) {
        for e in list {
            let line = [name, e.id.as_str(), &e.package, &e.version, &e.severity, &e.place, &e.first_seen, &e.gone].map(cell);
            o.push_str(&line.join(","));
            o.push_str("\r\n");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::demo;

    fn ctx(s: &Snapshot) -> Ctx<'_> {
        Ctx { s, now: s.scanned_at, demo: true, host: "h", channels: &[], user: None }
    }

    #[test]
    fn medians_say_their_sample_and_no_data() {
        assert_eq!(median(&mut []), "no data");
        assert_eq!(median(&mut [4, 1, 9]), "4 days (n=3)");
        assert_eq!(median(&mut [2, 1]), "1.5 days (n=2)");
        let s = demo();
        let a = ages(&s, s.scanned_at);
        assert_eq!(a.cve[1].2, "3 days (n=1)");
        assert!(a.window[0].contains("2026-12-18") && a.window[1].contains("30 days"));
        assert!(section(&ctx(&s)).contains("by-backlog"));
    }

    #[test]
    fn compare_lists_new_fixed_unchanged() {
        let s = demo();
        let d = diff(&s, "2026-12-18", "2026-12-23");
        assert_eq!(d.map(|l| l.iter().map(|e| e.id.clone()).collect::<Vec<_>>()), [vec!["CVE-2099-0001".to_string()], vec!["CVE-2099-0009".to_string()], vec![]]);
        let csv = csv(&s, "/compare.csv?to=2026-12-18&from=2026-12-23");
        assert!(csv.contains("\"New\",\"CVE-2099-0001\"") && csv.contains("\"Fixed\",\"CVE-2099-0009\""), "{csv}");
    }

    #[test]
    fn compare_escapes_and_ignores_unknown_dates() {
        let mut s = demo();
        for e in &mut s.cve.history.as_mut().unwrap().entries {
            (e.package, e.place) = ("<script>".into(), "=1+1".into());
        }
        let html = page(&ctx(&s), "/compare?from=%3Cscript%3E&to=\"><b>");
        assert!(!html.contains("<script> ") && !html.contains("\"><b>") && html.contains("&lt;script&gt;"));
        assert!(!csv(&s, "/compare.csv").contains("\"=1+1"));
        s.cve.history = None;
        assert!(page(&ctx(&s), "/compare").contains("No CVE history yet"));
    }
}
