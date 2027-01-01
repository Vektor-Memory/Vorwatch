//! HTML pages and the exports; the report is in report.rs. All text from findings goes through esc().

use crate::data::{Finding, Sev, Snapshot};
use crate::fleet::Server;
use crate::team::{can, Role};
use std::collections::BTreeMap;
use std::fmt::Write;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// seconds since 1970 to "2026-12-23 10:00 UTC"
pub fn when(t: i64) -> String {
    if t <= 0 {
        return "unknown".into();
    }
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

/// (short label, sentence) for how reachable a finding is
pub fn exposure(e: &str) -> (&'static str, &'static str) {
    match e {
        "served" => ("EXPOSED", "Proven: your web server hands it out"),
        "public" => ("EXPOSED", "Running and reachable"),
        "local" => ("NOT PUBLIC", "Running, but no public route was found"),
        "blocked" => ("NOT PUBLIC", "Your web server blocks it"),
        "dormant" => ("DORMANT", "Nothing runs or serves it"),
        _ => ("NOT ASSESSED", "Vorwatch did not work out whether this can be reached"),
    }
}

fn tag_class(e: &str) -> &'static str {
    match e {
        "served" | "public" => "exposed",
        "local" | "blocked" | "dormant" => "quiet",
        _ => "unknown",
    }
}

fn tried(f: &Finding) -> &str {
    if !f.tried.is_empty() {
        &f.tried
    } else if f.source == "application" {
        "No log search result for this finding (that does not prove nobody tried)."
    } else {
        "Not assessed for this kind of finding."
    }
}

pub struct Ctx<'a> {
    pub s: &'a Snapshot,
    /// seconds since 1970, used for ages
    pub now: i64,
    pub demo: bool,
    pub host: &'a str,
    pub channels: &'a [&'static str],
    /// the signed-in team member; None with the single token sign-in
    pub user: Option<&'a User>,
}

pub struct User {
    pub name: String,
    pub role: Role,
    pub csrf: String,
}

impl Ctx<'_> {
    pub(crate) fn may(&self, method: &str, path: &str) -> bool {
        self.user.is_none_or(|u| can(u.role, method, path))
    }

    /// changing anything needs a named user; the shared token only reads
    fn triager(&self) -> Option<&User> {
        self.user.filter(|u| can(u.role, "POST", "/triage"))
    }
}

pub(crate) fn badge(s: Sev) -> String {
    format!("<span class=\"sev sev-{}\"><span aria-hidden=\"true\">{}</span> {}</span>", s.label().to_ascii_lowercase(), s.shape(), s.label())
}

const NAV: [(&str, &str); 14] =
    [("/", "Overview"), ("/findings", "Findings"), ("/cves", "CVEs"), ("/licences", "Licences"), ("/components", "Components"), ("/projects", "Projects"), ("/paths", "Attack paths"), ("/coverage", "Coverage"), ("/checks", "Checks"), ("/history", "History"), ("/reports", "Reports"), ("/alerts", "Alerts"), ("/servers", "Servers"), ("/work", "Team work")];

fn document(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{} - Vorwatch</title><link rel=\"stylesheet\" href=\"/app.css\"><script src=\"/app.js\"></script></head><body>\
<div class=\"progress\" aria-hidden=\"true\"></div>{body}</body></html>",
        esc(title)
    )
}

/// the Vektor Memory mark and name, in the theme's own ink
const BRAND: &str = concat!("<div class=\"logo\"><button type=\"button\" id=\"theme\" class=\"theme\" aria-label=\"Switch light or dark\" title=\"Switch light or dark\">", include_str!("../assets/mark.svg"), "</button><strong class=\"brand\">V\u{00D6}RWATCH</strong></div><span class=\"by\">a Vektor Memory solution</span>");

/// pages without data: sign in, not found
pub fn bare(title: &str, body: &str) -> String {
    document(title, &format!("<main class=\"bare\"><div class=\"top\"><div class=\"who\">{BRAND}</div></div><div class=\"card\">{body}</div></main>"))
}

/// the shell with the sidebar; `extra` goes outside it (the side panels)
pub(crate) fn shell(c: &Ctx, active: &str, title: &str, sub: &str, body: &str, extra: &str) -> String {
    let mut nav = String::new();
    for (href, name) in NAV.into_iter().filter(|n| c.may("GET", n.0)) {
        let current = if href == active { " aria-current=\"page\"" } else { "" };
        let count = match href {
            "/findings" => format!("<span class=\"count\">{}</span>", c.s.findings.len()),
            _ => String::new(),
        };
        let _ = write!(nav, "<a href=\"{href}\"{current}>{name}{count}</a>");
    }
    let sample = if c.demo { "<span class=\"sample\">Sample data</span>" } else { "" };
    let who = c.user.map_or(String::new(), |u| format!(
        "<form method=\"post\" action=\"/logout\" class=\"signout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button type=\"submit\">Sign out {}</button></form>",
        esc(&u.csrf), esc(&u.name)));
    document(
        title,
        &format!(
            "<div class=\"shell\"><aside class=\"side\"><div class=\"who\">{BRAND}<span class=\"host\">{}</span>{sample}</div>\
<nav aria-label=\"Main\">{nav}</nav><div class=\"foot\"><a class=\"docs\" href=\"https://vektormemory.com/docs/vorwatch\" target=\"_blank\" rel=\"noopener noreferrer\">Documentation \u{2197}</a>{who}<p>Alert only. Nothing on this server is changed.</p></div></aside>\
<main><header class=\"head\"><h1>{}</h1><p class=\"sub\">{}</p></header>{body}</main></div>{extra}",
            esc(c.host),
            esc(title),
            esc(sub),
        ),
    )
}

fn without_under(why: &str) -> String {
    for kind in ["folders", "files"] {
        if let Some(rest) = why.strip_prefix(&format!("some {kind} under ")) {
            if let Some((_, tail)) = rest.split_once(" could not be read") {
                return format!("some {kind} could not be read{tail}");
            }
        }
    }
    why.to_string()
}

fn lost_found(why: &str) -> bool {
    why.starts_with("some folders ") && why.contains("could not be read (first: /") && why.ends_with("/lost+found)")
}

/// a cause without the place it names: (the cause, the place)
fn kind_of(why: &str) -> Option<(&str, &str)> {
    for kind in ["some folders could not be read", "some files could not be read"] {
        if let Some(place) = why.strip_prefix(kind).and_then(|r| r.strip_prefix(" (first: ")).and_then(|r| r.strip_suffix(')')).filter(|p| p.starts_with('/')) {
            return Some((kind, place));
        }
    }
    if !why.starts_with('/') {
        return None;
    }
    let at = [" is an ", " is a ", " is larger ", " was only ", " could not be "].iter().filter_map(|w| why.rfind(w)).max()?;
    Some((&why[at + 1..], &why[..at]))
}

/// the causes that differ only in the file or folder put together; every place is still named
fn group_places(rows: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>, String, Vec<String>)> = Vec::new();
    for (why, areas) in rows {
        let Some((kind, place)) = kind_of(&why).map(|(k, p)| (k.to_string(), p.to_string())) else {
            out.push((why, areas, String::new(), Vec::new()));
            continue;
        };
        if let Some(row) = out.iter_mut().find(|r| r.2 == kind) {
            row.3.push(place);
            for a in areas {
                if !row.1.contains(&a) {
                    row.1.push(a);
                }
            }
        } else {
            out.push((why, areas, kind, vec![place]));
        }
    }
    out.into_iter()
        .map(|(why, areas, mut kind, places)| {
            if places.len() < 2 {
                return (why, areas);
            }
            if kind.starts_with("some ") {
                return (format!("{kind} (first: {})", places.join(", ")), areas);
            }
            for (one, more) in [("is an ", "are "), ("is a ", "are "), ("is ", "are "), ("was ", "were ")] {
                if let Some(rest) = kind.strip_prefix(one) {
                    kind = format!("{more}{rest}");
                    break;
                }
            }
            kind.push(' ');
            for (one, more) in [(" archive ", " archives "), ("as an archives", "as archives"), ("pipe or a device, not a file", "pipes or devices, not files"), ("so it was ", "so they were "), ("only its start", "only their start")] {
                kind = kind.replace(one, more);
            }
            (format!("{} files {}: {}", places.len(), kind.trim_end(), places.join(", ")), areas)
        })
        .collect()
}

/// one line for each cause, naming every check it held back; a check that only repeats another check's gap adds
/// no line, and no cause or place is left out. The report groups the same way
pub(crate) fn group_gaps(gaps: &[String]) -> Vec<String> {
    fn add(rows: &mut Vec<(String, Vec<String>)>, area: &str, why: String) {
        let at = rows.iter().position(|r| r.0 == why).unwrap_or_else(|| {
            rows.push((why, Vec::new()));
            rows.len() - 1
        });
        if !area.is_empty() && !rows[at].1.iter().any(|a| a == area) {
            rows[at].1.push(area.to_string());
        }
    }
    let name = |a: &str| (2..=25).contains(&a.len()) && a.chars().all(|c| c.is_ascii_lowercase() || c == ' ');
    let (mut rows, mut echoes, mut unset) = (Vec::new(), Vec::new(), Vec::new());
    for line in gaps {
        let line = line.strip_prefix("applications: ").unwrap_or(line);
        let (area, why) = line.split_once(": ").filter(|(a, _)| name(a)).unwrap_or(("", line));
        if let Some(said) = why.strip_prefix("an input scan was incomplete: ") {
            echoes.push(said);
            continue;
        }
        if lost_found(why) {
            continue; // fsck's own folder: nothing of yours is put there
        }
        if area == "cloud" {
            let key = why.strip_suffix(" is not set or is not a key or token").or_else(|| why.strip_prefix("set ").and_then(|r| r.split_once(" to ")).map(|r| r.0));
            if let Some(k) = key.filter(|k| k.starts_with("VORWATCH_")) {
                unset.push(k.to_string());
                continue;
            }
        }
        add(&mut rows, area, without_under(why));
    }
    for said in echoes {
        let (area, why) = said.split_once(' ').map_or(("", said), |(a, w)| (a.trim_end_matches(':'), w));
        if lost_found(why) {
            continue;
        }
        let why = without_under(why);
        // a long line is cut short where it is repeated
        if !rows.iter().any(|r| r.0.starts_with(&why)) {
            add(&mut rows, area, why);
        }
    }
    let mut out: Vec<String> = group_places(rows).into_iter().map(|(why, areas)| if areas.is_empty() { why } else { format!("{}: {why}", areas.join(", ")) }).collect();
    if !unset.is_empty() {
        out.push(format!("cloud: accounts not set up, so not checked (not set, or not a key or token: {})", unset.join(", ")));
    }
    out
}

pub(crate) fn notices(s: &Snapshot, o: &mut String, open: bool) {
    if s.sources.is_empty() && !s.not_checked.is_empty() {
        o.push_str("<section class=\"notice\"><h2>No data loaded</h2><p>There are Vorwatch results in the data folder, but none could be loaded. This does not mean the server is clean.</p></section>");
    } else if s.sources.is_empty() {
        o.push_str("<section class=\"notice\"><h2>No data yet</h2><p>No Vorwatch results were found in the data folder. This does not mean the server is clean. Run <code>vorwatch check</code>, or point the dashboard at the right folder with <code>--data</code>.</p></section>");
    }
    if s.extra_tier > 0 {
        let _ = write!(o, "<section class=\"notice\"><p>{} more result(s) in the extra tier (lower precision, not shown here). See them with <code>vorwatch report --extra-tier</code>.</p></section>", s.extra_tier);
    }
    if !s.not_checked.is_empty() {
        let gaps = group_gaps(&s.not_checked);
        let n = gaps.len();
        let _ = write!(o, "<details class=\"notice\"{}><summary>Not fully checked: {n} {}</summary><ul>", if open && n <= 4 { " open" } else { "" }, if n == 1 { "item" } else { "items" });
        for e in &gaps {
            let _ = write!(o, "<li>{}</li>", esc(e));
        }
        o.push_str("</ul></details>");
    }
}

fn empty(title: &str, text: &str) -> String {
    format!("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>{title}</h3><p>{text}</p></div>")
}

/// area keys used for filtering and coverage
const AREAS: [(&str, &str); 13] = [
    ("code", "Code"),
    ("secrets", "Secrets"),
    ("web", "Web files"),
    ("admin", "Admin routes"),
    ("library", "Libraries"),
    ("software", "Software"),
    ("config", "Server config"),
    ("repo", "CI and Git"),
    ("supply", "Dependency risk"),
    ("site", "Site headers"),
    ("cloud", "Cloud and DNS"),
    ("chain", "Attack paths"),
    ("host", "Host"),
];

fn area(f: &Finding) -> (&'static str, &'static str) {
    let i = match (f.source, f.check.as_str()) {
        ("library", _) => 4,
        ("software", _) => 5,
        ("posture", "config") => 6,
        ("posture", "repo") => 7,
        ("posture", "supply") => 8,
        ("posture", "site") => 9,
        ("posture", "cloud") => 10,
        ("posture", "chain") => 11,
        (_, "secrets") => 1,
        (_, "files") => 2,
        (_, "admin") => 3,
        _ => 0,
    };
    AREAS[i]
}

fn reachable(f: &Finding) -> bool {
    matches!(f.exposure.as_str(), "served" | "public")
}

fn running(f: &Finding) -> bool {
    reachable(f) || f.exposure == "local"
}

/// Some(true): requests were found. Some(false): searched, none found. None: not searched or cannot tell.
fn was_tried(f: &Finding) -> Option<bool> {
    let number: String = f.tried.chars().take_while(char::is_ascii_digit).collect();
    if !number.is_empty() && f.tried[number.len()..].starts_with(" request") {
        Some(true)
    } else if f.tried.starts_with("no requests found") {
        Some(false)
    } else {
        None
    }
}

fn tried_cell(f: &Finding) -> &'static str {
    match was_tried(f) {
        Some(true) => "<span class=\"yes\">\u{25B2} Yes</span>",
        Some(false) => "<span>None found</span>",
        None => "<span class=\"dim\">Unknown</span>",
    }
}

/// days since 1970 for "YYYY-MM-DD"
pub(crate) fn day_number(date: &str) -> Option<i64> {
    let mut p = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, d) = (p.next()??, p.next()??, p.next()??);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(1970..3000).contains(&y) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    Some(era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468)
}

fn age(c: &Ctx, f: &Finding) -> Option<i64> {
    day_number(&f.first).map(|d| (c.now.div_euclid(86400) - d).max(0))
}

/// None when no SLA targets are configured
fn sla_of(c: &Ctx, f: &Finding) -> Option<&'static str> {
    crate::sla::targets().map(|t| crate::sla::state(&t, f.sev, age(c, f)))
}

/// one horizontal bar; widths are SVG attributes, so no inline styles are needed
fn bar(parts: &[(&str, usize)], total: usize, label: &str) -> String {
    let mut o = format!("<svg class=\"bar\" viewBox=\"0 0 100 8\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{}\"><rect class=\"track\" width=\"100\" height=\"8\"/>", esc(label));
    let mut x = 0.0;
    for (class, n) in parts {
        let w = *n as f64 * 100.0 / total.max(1) as f64;
        if w > 0.0 {
            let _ = write!(o, "<rect class=\"{class}\" x=\"{x:.2}\" width=\"{w:.2}\" height=\"8\"/>");
        }
        x += w;
    }
    o.push_str("</svg>");
    o
}

fn count_sev<'a>(it: impl Iterator<Item = &'a Finding> + Clone) -> [usize; 5] {
    Sev::ALL.map(|s| it.clone().filter(|f| f.sev == s).count())
}

const SEV_FILL: [&str; 5] = ["f-critical", "f-high", "f-medium", "f-low", "f-unrated"];

/// `filter`: "" or "area=x&amp;" to make each count a link into Findings; None for plain text
fn severity_bar(counts: [usize; 5], filter: Option<&str>) -> String {
    let parts: Vec<(&str, usize)> = SEV_FILL.iter().copied().zip(counts).collect();
    let label = Sev::ALL.iter().zip(counts).map(|(s, n)| format!("{n} {}", s.label())).collect::<Vec<_>>().join(", ");
    let mut o = bar(&parts, counts.iter().sum(), &label);
    o.push_str("<p class=\"keys\">");
    for (s, n) in Sev::ALL.iter().zip(counts) {
        if n > 0 {
            let (tag, href) = filter.map_or(("span", String::new()), |x| ("a", format!(" href=\"/findings?{x}sev={}\"", s.label())));
            let _ = write!(o, "<{tag} class=\"k-{}\"{href}><span aria-hidden=\"true\">{}</span> {n} {}</{tag}>", s.label().to_ascii_lowercase(), s.shape(), s.label().to_ascii_lowercase());
        }
    }
    o.push_str("</p>");
    o
}

/// what one action deals with, counted the way the report counts: an installed package, the old archives
/// in a folder, or one file of secrets
fn thing(f: &Finding) -> (u8, String) {
    if !f.package.is_empty() && !crate::cve::carrier(&f.place).is_empty() {
        return (4, f.place.clone()); // one update of the package that carries the copies
    }
    if !f.package.is_empty() {
        return (0, format!("{}\t{}\t{}", f.place, f.package, f.version));
    }
    if let Some((archive, _)) = f.place.split_once('!') {
        return (1, archive.rsplit_once('/').map_or("", |x| x.0).to_string());
    }
    if f.check == "secrets" || (f.check == "pm2" || f.check == "compose") && f.title.starts_with("a secret is written into") {
        let file = f.place.rsplit_once(':').filter(|(_, n)| n.bytes().all(|b| b.is_ascii_digit())).map_or(f.place.as_str(), |x| x.0);
        return (2, file.to_string());
    }
    (3, format!("{}\t{}\t{}", f.check, f.place, f.title))
}

/// one finding for each thing to fix: the worst one
fn things(findings: &[Finding]) -> Vec<&Finding> {
    let mut worst: std::collections::HashMap<(u8, String), &Finding> = std::collections::HashMap::new();
    for f in findings {
        let at = worst.entry(thing(f)).or_insert(f);
        if f.sev < at.sev {
            *at = f;
        }
    }
    worst.into_values().collect()
}

pub fn overview(c: &Ctx) -> String {
    let s = c.s;
    let have = !s.sources.is_empty();
    // only the JSON holds reachability, dates and fixed findings; the text results do not
    let dated = s.sources.contains(&"app-scan.json");
    // application results exist but are not loaded: a total of nothing would be made up
    let lost = !dated && !s.sources.contains(&"app-findings.txt") && s.not_checked.iter().any(|m| m.starts_with("app-scan.json ") || m.starts_with("app-findings.txt "));
    let num = |known: bool, n: usize| if known { n.to_string() } else { "\u{2013}".into() };
    let mut o = String::new();
    notices(s, &mut o, true);
    let total = s.findings.len();
    let dormant = s.findings.iter().filter(|f| f.exposure == "dormant").count();
    let blocked = s.findings.iter().filter(|f| f.exposure == "blocked").count();
    let fresh = s.findings.iter().filter(|f| age(c, f).is_some_and(|d| d < 7)).count();
    let _ = write!(
        o,
        "<div class=\"stats\"><div class=\"card stat\"><a href=\"/findings\"><h2>Things to fix</h2><span class=\"num\">{}</span></a>{}{}</div>\
<a class=\"card stat\" href=\"/findings#exposure=dormant\"><h2>Dormant</h2><span class=\"num\">{}</span><p class=\"sub\">Nothing runs or serves them. Still open.{}</p></a>\
<a class=\"card stat\" href=\"/findings\"><h2>New in 7 days</h2><span class=\"num\">{}</span><p class=\"sub\">Application findings. Other kinds carry no date.</p></a>\
<a class=\"card stat\" href=\"/findings#fixed\"><h2>Fixed and verified</h2><span class=\"num\">{}</span><p class=\"sub\">Application findings, last 30 days.</p></a></div>",
        num(have && !(lost && total == 0), things(&s.findings).len()),
        if have { severity_bar(count_sev(things(&s.findings).into_iter()), Some("")) } else { String::new() },
        if total > 0 { format!("<p class=\"sub\">From {total} findings. One package, one file of secrets or one folder of old archives counts once.</p>") } else { String::new() },
        num(dated, dormant),
        if blocked > 0 { format!(" {blocked} more blocked by the web server.") } else { String::new() },
        num(dated, fresh),
        num(dated, s.fixed.len()),
    );

    let run = s.findings.iter().filter(|f| running(f)).count();
    let reach = s.findings.iter().filter(|f| reachable(f)).count();
    let tried = s.findings.iter().filter(|f| reachable(f) && was_tried(f) == Some(true)).count();
    let unknown = s.findings.iter().filter(|f| !matches!(f.exposure.as_str(), "served" | "public" | "local" | "blocked" | "dormant")).count();
    o.push_str("<section class=\"card funnel\"><h2>What to look at first</h2>");
    if total == 0 {
        o.push_str(&empty("Nothing to rank", if have { "No open findings in the data that was read." } else { "There is no data yet." }));
    } else {
        o.push_str("<ol>");
        for (name, hint, n, link) in [
            ("All open findings", "Everything Vorwatch reported", total, "/findings"),
            ("Running or served", "The code runs, or the file is handed out", run, "/findings#exposure=running"),
            ("Reachable", "Can be reached from outside this server", reach, "/findings#exploitable"),
            ("Someone tried it", "Reachable, and requests for it are in your logs", tried, "/findings#exposure=tried"),
        ] {
            let _ = write!(o, "<li><a href=\"{link}\"><span class=\"step\"><strong>{name}</strong><span class=\"sub\">{hint}</span></span>{}<span class=\"n\">{n}</span></a></li>",
                bar(&[("f-ink", n)], total, &format!("{n} of {total}")));
        }
        o.push_str("</ol>");
        if unknown > 0 {
            let _ = write!(o, "<p class=\"sub\">{unknown} of {total} are not assessed for reachability (libraries, software and some settings), so the lower steps do not count them. That does not make them safe.</p>");
        }
    }
    o.push_str("</section>");

    next_actions(c, &mut o);

    let first: Vec<&Finding> = s.findings.iter().filter(|f| reachable(f)).take(5).collect();
    if !first.is_empty() {
        o.push_str("<section class=\"card\"><h2>Exploitable now</h2><ul class=\"links\">");
        // by id: a long list is paged, so a row number would not reach it
        for f in first {
            let _ = write!(o, "<li><a href=\"/findings?id={}#f0\">{}<span><strong>{}</strong><span class=\"sub mono\">{}</span></span></a></li>", query_value(&f.id), badge(f.sev), esc(&f.title), esc(&f.place));
        }
        o.push_str("</ul></section>");
    }
    shell(c, "/", "Overview", &format!("Last application scan: {}", when(s.scanned_at)), &o, "")
}

/// up to five findings, ranked by what is known: exploited, reachable, tried, severity, fix listed
fn next_actions(c: &Ctx, o: &mut String) {
    let mut ranked: Vec<_> = c.s.findings.iter().filter_map(|f| {
        let facts = crate::cve::facts(c.s, c.now, f);
        let kev = facts.as_ref().is_some_and(|x| x.kev == Some(true));
        let fixed = facts.as_ref().map_or("", |x| x.fixed.as_str()).to_string();
        let tried = reachable(f) && was_tried(f) == Some(true);
        let epss = facts.as_ref().and_then(|x| x.epss).unwrap_or(-1.0);
        (kev || reachable(f) || !fixed.is_empty()).then_some((f, kev, tried, fixed, epss))
    }).collect();
    ranked.sort_by(|a, b| {
        (b.1, reachable(b.0), b.2).cmp(&(a.1, reachable(a.0), a.2))
            .then(a.0.sev.cmp(&b.0.sev))
            .then((!b.3.is_empty()).cmp(&!a.3.is_empty()))
            .then(b.4.total_cmp(&a.4))
    });
    if ranked.is_empty() {
        return;
    }
    o.push_str("<section class=\"card\" id=\"next\"><h2>Recommended next actions</h2><ul class=\"links\">");
    for (f, kev, tried, fixed, _) in ranked.into_iter().take(5) {
        let mut why = Vec::new();
        if kev {
            why.push("on CISA's known exploited list".to_string());
        }
        if reachable(f) {
            why.push("reachable from outside".to_string());
        }
        if tried {
            why.push("requests for it are in your logs".to_string());
        }
        if !fixed.is_empty() {
            why.push(format!("fixed version listed: {}", esc(&fixed)));
        }
        let _ = write!(o, "<li><a href=\"/findings?id={}#f0\">{}<span><strong>{}</strong><span class=\"sub mono\">{}</span><span class=\"sub\">Why: {}</span></span></a></li>",
            query_value(&f.id), badge(f.sev), esc(&f.title), esc(&f.place), why.join("; "));
    }
    o.push_str("</ul></section>");
}

/// the path without a trailing line number
pub(crate) fn file_of(place: &str) -> &str {
    match place.rsplit_once(':') {
        Some((file, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => file,
        _ => place,
    }
}

fn line_of(place: &str) -> u64 {
    place[file_of(place).len()..].trim_start_matches(':').parse().unwrap_or(0)
}

/// most groups drawn
const GROUPS: usize = 500;

/// /findings?group=package or file. There is no rule id in the results, so there is no grouping by rule.
fn groups(c: &Ctx, by: &str) -> String {
    let mut map: BTreeMap<&str, (usize, Sev)> = BTreeMap::new();
    let mut none = 0;
    for f in &c.s.findings {
        let key = if by == "package" { f.package.as_str() } else { file_of(&f.place) };
        if key.is_empty() {
            none += 1;
            continue;
        }
        let g = map.entry(key).or_insert((0, f.sev));
        *g = (g.0 + 1, g.1.min(f.sev));
    }
    let mut list: Vec<_> = map.into_iter().collect();
    list.sort_by(|a, b| a.1 .1.cmp(&b.1 .1).then(b.1 .0.cmp(&a.1 .0)));
    let mut o = String::new();
    notices(c.s, &mut o, false);
    o.push_str("<p class=\"sub\"><a class=\"button\" href=\"/findings\">All findings</a> <a class=\"button\" href=\"/findings?group=package\">By package</a> <a class=\"button\" href=\"/findings?group=file\">By file</a></p>");
    if none > 0 {
        let _ = write!(o, "<p class=\"sub\">{none} findings name no {by} and are not in this list.</p>");
    }
    if list.len() > GROUPS {
        let _ = write!(o, "<p class=\"sub\">Only the first {GROUPS} of {} groups are listed.</p>", list.len());
    }
    if list.is_empty() {
        o.push_str(&empty("No groups", "Nothing in the data that was read can be grouped this way."));
    } else {
        let param = if by == "package" { "pkg" } else { "file" };
        o.push_str("<section class=\"card\"><ul class=\"links\">");
        for (key, (n, worst)) in list.into_iter().take(GROUPS) {
            let _ = write!(o, "<li><a href=\"/findings?{param}={}\">{}<span><strong class=\"mono\">{}</strong><span class=\"sub\">{n} {}</span></span></a></li>",
                query_value(key), badge(worst), esc(key), if n == 1 { "finding" } else { "findings" });
        }
        o.push_str("</ul></section>");
    }
    shell(c, "/findings", "Findings", "Grouped, worst severity first. Select a group to see its rows.", &o, "")
}

fn panel(c: &Ctx, i: usize, f: &Finding) -> String {
    let (short, long) = exposure(&f.exposure);
    let none = "Not recorded. Run vorwatch app to see the advice.";
    let or_none = |v: &str| if v.is_empty() { none.to_string() } else { esc(v) };
    let note = if f.note.is_empty() { "No further detail was recorded.".to_string() } else { esc(&f.note) };
    let mut timeline = String::new();
    let seen = match age(c, f) {
        Some(d) => format!("{} ({d} {} ago)", esc(&f.first), if d == 1 { "day" } else { "days" }),
        None => "No date is recorded for this kind of finding.".into(),
    };
    let _ = write!(timeline, "<li><strong>First seen</strong><span>{seen}</span></li><li><strong>Tried</strong><span>{}</span></li>", esc(tried(f)));
    if let Some(x) = sla_of(c, f) {
        let _ = write!(timeline, "<li><strong>SLA</strong><span>{}</span></li>", crate::sla::word(x));
    }
    timeline.push_str("<li class=\"pending\"><strong>Fixed</strong><span>Not yet. It is listed as fixed once a complete re-check no longer finds it.</span></li>");
    let triage = c.triager().map_or(String::new(), |u| format!(
        "<h3>Set aside</h3><p class=\"sub\">Takes it off the open list and alerts until it expires. Nothing on the server is changed.</p>\
<form method=\"post\" action=\"/triage\" class=\"triage\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
{}<button type=\"submit\">Set aside</button></form>",
        esc(&u.csrf), esc(&f.id), verdict_fields()));
    format!(
        "<div class=\"panel\" id=\"f{i}\"><a class=\"scrim\" href=\"#list\" tabindex=\"-1\" aria-label=\"Close\"></a>\
<section role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"t{i}\"><div class=\"phead\"><div class=\"row\">{}<span class=\"tag tag-{}\">{short}</span><span class=\"tag\">OPEN</span></div>\
<a class=\"button close\" href=\"#list\">Close <kbd>Esc</kbd></a></div><h2 id=\"t{i}\">{}</h2><p class=\"mono sub\">{}</p>\
<h3>Why it matters</h3><p>{}</p><h3>How to fix</h3><p class=\"fix\">{}</p>\
<h3>Evidence</h3><dl><dt>Area</dt><dd>{}</dd><dt>Reported by</dt><dd>{} check: {}</dd><dt>Location</dt><dd class=\"mono\">{}</dd><dt>Access logs</dt><dd>{}</dd></dl>\
{exploit}<h3>Reachability</h3><p><strong>{long}.</strong></p><p class=\"sub\">{note}</p><h3>Timeline</h3><ol class=\"timeline\">{timeline}</ol>{triage}</section></div>",
        badge(f.sev),
        tag_class(&f.exposure),
        esc(&f.title),
        esc(&f.place),
        or_none(&f.why),
        or_none(&f.fix),
        area(f).1,
        f.source,
        esc(&f.check),
        esc(&f.place),
        esc(tried(f)),
        exploit = exploitation(c, f),
    )
}

/// what a set-aside asks for, in the panel and for selected rows
fn verdict_fields() -> String {
    let mut o = String::from("<label>Reason<input name=\"reason\" maxlength=\"200\" required></label><label>Days<input name=\"days\" type=\"number\" min=\"1\" max=\"365\" value=\"30\" required></label><label>As<select name=\"state\">");
    for (value, name) in crate::triage::OFFERED {
        let _ = write!(o, "<option value=\"{value}\">{name}</option>");
    }
    o.push_str("</select></label><label>Justification (for not affected)<select name=\"justification\"><option value=\"\">None</option>");
    for value in crate::triage::JUSTIFY {
        let _ = write!(o, "<option value=\"{value}\">{}</option>", value.replace('_', " "));
    }
    o.push_str("</select></label>");
    o
}

fn exploitation(c: &Ctx, f: &Finding) -> String {
    let Some(x) = crate::cve::facts(c.s, c.now, f) else { return String::new() };
    let score = |e: Option<f64>| if e.is_some() { crate::cve::percent(e) } else { "unknown".into() };
    let mut o = String::from("<h3>Exploitation</h3><dl>");
    if x.cves.is_empty() {
        o.push_str("<dt>CVE</dt><dd>No CVE number, so known exploited and EPSS are unknown.</dd>");
    }
    for (id, kev, epss) in &x.cves {
        let _ = write!(o, "<dt class=\"mono\">{}</dt><dd>Known exploited: {}, EPSS: {}</dd>", esc(id), crate::cve::kev_word(*kev), score(*epss));
    }
    let _ = write!(o, "<dt>Fixed in</dt><dd class=\"mono\">{}</dd></dl>", if x.fixed.is_empty() { "none listed".into() } else { esc(&x.fixed) });
    o
}

const KEV_OPTIONS: [(&str, &str); 4] = [("", "Exploited or not"), ("yes", "Known exploited"), ("no", "Not listed"), ("unknown", "Unknown")];

/// rows on one page; above this the filters run on the server
const PAGE: usize = 200;

fn search_text(f: &Finding) -> String {
    format!("{} {} {} {} {}", f.title, f.place, f.why, area(f).1, f.check).to_lowercase()
}

/// percent encoding for one value in a link
fn query_value(v: &str) -> String {
    v.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

pub fn findings(c: &Ctx, url: &str) -> String {
    let s = c.s;
    let query = url.split_once('?').map_or("", |x| x.1.split('#').next().unwrap_or(""));
    let group = crate::server::field(query, "group");
    if group == "package" || group == "file" {
        return groups(c, &group);
    }
    let mut o = String::new();
    let mut panels = String::new();
    notices(s, &mut o, false);
    if s.findings.is_empty() {
        o.push_str(&empty("No open findings", if s.sources.is_empty() { "There is no data yet, so this says nothing about the server." } else { "Nothing is open in the data that was read. See Coverage for what was not checked." }));
    } else {
        let unknown = s.findings.iter().filter(|f| exposure(&f.exposure).0 == "NOT ASSESSED").count();
        // these narrow the list on the server, however long it is
        let (pkg, file, id) = (crate::server::field(query, "pkg"), crate::server::field(query, "file"), crate::server::field(query, "id"));
        let base: Vec<&Finding> = s.findings.iter().filter(|f| {
            (pkg.is_empty() || f.package == pkg) && (file.is_empty() || file_of(&f.place) == file) && (id.is_empty() || f.id == id)
        }).collect();
        let paged = base.len() > PAGE;
        let ask = |name: &str| if paged { crate::server::field(query, name) } else { String::new() };
        let (q, want_area, want_sev, show, want_kev) = (ask("q").to_lowercase(), ask("area"), ask("sev"), ask("show"), ask("kev"));
        let (sort, dir) = (ask("sort"), ask("dir"));
        let targets = crate::sla::targets();
        let want_sla = if targets.is_some() { ask("sla") } else { String::new() };
        let kev_of = |f: &Finding| crate::cve::kev_word(crate::cve::facts(s, c.now, f).and_then(|x| x.kev));
        let mut found: Vec<&Finding> = base.iter().copied().filter(|f| {
            let reach = matches!(f.exposure.as_str(), "served" | "public");
            (q.is_empty() || search_text(f).contains(&q))
                && (want_area.is_empty() || area(f).0 == want_area)
                && (want_sev.is_empty() || f.sev.label() == want_sev)
                && (want_kev.is_empty() || kev_of(f) == want_kev)
                && (want_sla.is_empty() || sla_of(c, f) == Some(want_sla.as_str()))
                && match show.as_str() {
                    "now" => reach,
                    "running" => reach || f.exposure == "local",
                    "tried" => reach && was_tried(f) == Some(true),
                    "dormant" => f.exposure == "dormant",
                    _ => true,
                }
        }).collect();
        let up = dir == "asc";
        let turn = |o: std::cmp::Ordering| if up { o } else { o.reverse() };
        match sort.as_str() {
            // ascending is least severe first
            "sev" => found.sort_by(|a, b| turn(b.sev.cmp(&a.sev))),
            "loc" => found.sort_by(|a, b| turn((file_of(&a.place).to_lowercase(), line_of(&a.place)).cmp(&(file_of(&b.place).to_lowercase(), line_of(&b.place))))),
            // no date stays last both ways
            "age" => found.sort_by(|a, b| match (age(c, a), age(c, b)) {
                (Some(x), Some(y)) => turn(x.cmp(&y)),
                (x, y) => y.is_some().cmp(&x.is_some()),
            }),
            _ => {}
        }
        if !(pkg.is_empty() && file.is_empty() && id.is_empty()) {
            let what = if !pkg.is_empty() { format!("package {}", esc(&pkg)) } else if !file.is_empty() { format!("file {}", esc(&file)) } else { "one finding".into() };
            let _ = write!(o, "<section class=\"notice\"><p>Showing only {what} ({} of {}). <a href=\"/findings\">Show all</a></p></section>", base.len(), s.findings.len());
        }
        o.push_str("<p class=\"sub\">Group by <a href=\"/findings?group=package\">package</a> or <a href=\"/findings?group=file\">file</a></p>");
        // what every link and form of a long list has to carry
        let keep = |names: &[(&str, &str)]| names.iter().filter(|x| !x.1.is_empty()).map(|(n, v)| format!("{n}={}", query_value(v))).collect::<Vec<_>>().join("&amp;");
        let narrowed = [("pkg", pkg.as_str()), ("file", file.as_str()), ("id", id.as_str())];
        let filters = [("q", q.as_str()), ("area", want_area.as_str()), ("sev", want_sev.as_str()), ("show", show.as_str()), ("kev", want_kev.as_str()), ("sla", want_sla.as_str())];
        let pages = found.len().div_ceil(PAGE).max(1);
        let page = ask("page").parse::<usize>().unwrap_or(1).clamp(1, pages);
        if paged {
            let option = |value: &str, name: &str, chosen: &str| format!("<option value=\"{value}\"{}>{name}</option>", if value == chosen { " selected" } else { "" });
            let _ = write!(o, "<form class=\"filters\" id=\"paged\" method=\"get\" action=\"/findings\"><input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search all findings\" aria-label=\"Search findings\" autocomplete=\"off\">", esc(&ask("q")));
            o.push_str("<select name=\"show\" aria-label=\"Show\">");
            for (v, n) in [("", "All"), ("now", "Exploitable now"), ("running", "Running or served"), ("tried", "Reachable and tried"), ("dormant", "Dormant only")] {
                o.push_str(&option(v, n, &show));
            }
            o.push_str("</select><select name=\"area\" aria-label=\"Area\"><option value=\"\">All areas</option>");
            for (key, name) in &AREAS[..AREAS.len() - 1] {
                o.push_str(&option(key, name, &want_area));
            }
            o.push_str("</select><select name=\"sev\" aria-label=\"Severity\"><option value=\"\">All severities</option>");
            for sev in Sev::ALL {
                o.push_str(&option(sev.label(), &sev.label().to_ascii_lowercase(), &want_sev));
            }
            o.push_str("</select><select name=\"kev\" aria-label=\"Known exploited\">");
            for (v, n) in KEV_OPTIONS {
                o.push_str(&option(v, n, &want_kev));
            }
            o.push_str("</select>");
            if targets.is_some() {
                o.push_str("<select name=\"sla\" aria-label=\"SLA\"><option value=\"\">Any SLA state</option>");
                for (v, n) in crate::sla::OPTIONS {
                    o.push_str(&option(v, n, &want_sla));
                }
                o.push_str("</select>");
            }
            for (name, value) in narrowed.iter().copied().chain([("sort", sort.as_str()), ("dir", dir.as_str())]).filter(|x| !x.1.is_empty()) {
                let _ = write!(o, "<input type=\"hidden\" name=\"{name}\" value=\"{}\">", esc(value));
            }
            let _ = write!(o, "<button type=\"submit\">Filter</button></form><p class=\"sub\">{} of {} findings, page {page} of {pages}", found.len(), base.len());
            let link = |n: usize, name: &str| {
                let n_text = n.to_string();
                let all: Vec<(&str, &str)> = filters.iter().chain(&narrowed).copied().chain([("sort", sort.as_str()), ("dir", dir.as_str()), ("page", n_text.as_str())]).collect();
                format!(" <a class=\"button\" href=\"/findings?{}\">{name}</a>", keep(&all))
            };
            if page > 1 {
                o.push_str(&link(page - 1, "Previous"));
            }
            if page < pages {
                o.push_str(&link(page + 1, "Next"));
            }
            o.push_str("</p>");
        } else {
        o.push_str("<div class=\"filters\" data-filters><input type=\"search\" id=\"q\" placeholder=\"Search findings  ( / )\" aria-label=\"Search findings\" autocomplete=\"off\">\
<div class=\"switch\" role=\"group\" aria-label=\"Show\"><button type=\"button\" data-show=\"now\" aria-pressed=\"false\">Exploitable now</button><button type=\"button\" data-show=\"all\" aria-pressed=\"true\">All</button></div>\
<select id=\"area\" aria-label=\"Area\"><option value=\"\">All areas</option>");
        for (key, name) in &AREAS[..AREAS.len() - 1] {
            let _ = write!(o, "<option value=\"{key}\">{name}</option>");
        }
        o.push_str("</select><select id=\"sev\" aria-label=\"Severity\"><option value=\"\">All severities</option>");
        for sev in Sev::ALL {
            let _ = write!(o, "<option value=\"{}\">{}</option>", sev.label(), sev.label().to_ascii_lowercase());
        }
        o.push_str("</select><select id=\"kev\" aria-label=\"Known exploited\">");
        for (v, n) in KEV_OPTIONS {
            let _ = write!(o, "<option value=\"{v}\">{n}</option>");
        }
        if targets.is_some() {
            o.push_str("</select><select id=\"sla\" aria-label=\"SLA\"><option value=\"\">Any SLA state</option>");
            for (v, n) in crate::sla::OPTIONS {
                let _ = write!(o, "<option value=\"{v}\">{n}</option>");
            }
        }
        o.push_str("</select></div>");
        let _ = write!(o, "<p class=\"sub\" id=\"shown\" aria-live=\"polite\">{} findings</p>", base.len());
        if unknown > 0 {
            let _ = write!(o, "<p class=\"sub hint\" hidden>\"Exploitable now\" hides {unknown} findings whose reachability was not assessed.</p>");
        }
        }
        if let Some(u) = c.triager() {
            let _ = write!(o, "<details class=\"card\"><summary>Set aside selected rows</summary><form method=\"post\" action=\"/triage\" class=\"triage\" id=\"bulk\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">{}<button type=\"submit\">Set aside selected</button></form></details>", esc(&u.csrf), verdict_fields());
        }
        o.push_str("<div class=\"card table findings\" id=\"list\"><table><thead><tr>");
        for (name, key) in [("Type", ""), ("Finding", ""), ("Severity", "sev"), ("Location", "loc"), ("Tried?", ""), ("Age", "age")] {
            if key.is_empty() {
                let _ = write!(o, "<th>{name}</th>");
            } else if paged {
                let current = if sort == key { if up { "ascending" } else { "descending" } } else { "none" };
                // the first choice is worst, oldest, or A to Z
                let next = if current == "descending" || (current == "none" && key == "loc") { "asc" } else { "desc" };
                let all: Vec<(&str, &str)> = filters.iter().chain(&narrowed).copied().chain([("sort", key), ("dir", next)]).collect();
                let _ = write!(o, "<th aria-sort=\"{current}\"><a class=\"sort\" href=\"/findings?{}\">{name}</a></th>", keep(&all));
            } else {
                let _ = write!(o, "<th aria-sort=\"none\" data-sort=\"{key}\"><button type=\"button\" class=\"sort\">{name}</button></th>");
            }
        }
        o.push_str("</tr></thead><tbody>");
        for (i, f) in found.iter().copied().skip((page - 1) * PAGE).take(PAGE).enumerate() {
            let (key, name) = area(f);
            let search = search_text(f);
            let exp = match f.exposure.as_str() {
                e @ ("served" | "public" | "local" | "blocked" | "dormant") => e,
                _ => "unknown",
            };
            let facts = crate::cve::facts(s, c.now, f);
            let kev = facts.as_ref().and_then(|x| x.kev);
            let extra = facts.map_or(String::new(), |x| format!(
                "<span class=\"impact\">Known exploited: {} \u{00B7} EPSS: {} \u{00B7} Fixed in: {}</span>",
                crate::cve::kev_cell(x.kev),
                if x.epss.is_some() { crate::cve::percent(x.epss) } else { "unknown".into() },
                if x.fixed.is_empty() { "none listed".into() } else { esc(&x.fixed) }));
            let days = age(c, f);
            let pick = c.triager().map_or(String::new(), |_| format!("<input type=\"checkbox\" name=\"id\" value=\"{}\" form=\"bulk\" aria-label=\"Select {}\"> ", esc(&f.id), esc(&f.title)));
            let sla = sla_of(c, f);
            let sla_data = sla.map_or(String::new(), |x| format!(" data-sla=\"{x}\""));
            let sla_text = sla.map_or(String::new(), |x| format!("<span class=\"impact\">SLA: {}</span>", crate::sla::word(x)));
            let _ = write!(
                o,
                "<tr{sla_data} data-kev=\"{}\" data-rank=\"{}\" data-days=\"{}\" data-area=\"{key}\" data-sev=\"{}\" data-exp=\"{exp}\" data-tried=\"{}\" data-text=\"{}\"><td class=\"c-type\">{pick}<span class=\"tag\">{name}</span></td>\
<td class=\"c-name\"><a href=\"#f{i}\">{}</a><span class=\"impact\">{}</span>{extra}{sla_text}</td><td class=\"c-sev\">{}</td><td class=\"c-loc mono\">{}</td><td class=\"c-tried\" data-label=\"Tried\">{}</td><td class=\"c-age\" data-label=\"Age\">{}</td></tr>",
                crate::cve::kev_word(kev),
                5 - f.sev as u8,
                days.map_or(String::new(), |d| d.to_string()),
                f.sev.label(),
                was_tried(f) == Some(true),
                esc(&search),
                esc(&f.title),
                esc(if f.why.is_empty() { "No impact text recorded." } else { &f.why }),
                badge(f.sev),
                esc(&f.place),
                tried_cell(f),
                days.map_or("<span class=\"dim\">\u{2013}</span>".into(), |d| format!("{d}d")),
            );
            panels.push_str(&panel(c, i, f));
        }
        o.push_str("</tbody></table></div>");
        o.push_str("<div class=\"empty\" id=\"nomatch\" hidden><span aria-hidden=\"true\">\u{25CB}</span><h3>Nothing matches these filters</h3><p>Findings are hidden, not gone.</p><button type=\"button\" id=\"reset\">Clear filters</button></div>");
        o.push_str("<p class=\"sub keyhelp\"><kbd>\u{2191}</kbd> <kbd>\u{2193}</kbd> move, <kbd>Enter</kbd> open, <kbd>Esc</kbd> close, <kbd>/</kbd> search</p>");
    }
    if !s.aside.is_empty() {
        o.push_str("<section class=\"card\" id=\"aside\"><h2>Set aside</h2><ul class=\"list\">");
        for a in &s.aside {
            let undo = c.triager().map_or(String::new(), |u| format!("<form method=\"post\" action=\"/triage\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"op\" value=\"undo\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button type=\"submit\">Undo</button></form>", esc(&u.csrf), esc(&a.finding.id)));
            let _ = write!(o, "<li>{} <strong>{}</strong><span class=\"sub mono\">{}</span><span class=\"sub\">{} until {}{}: {}</span>{undo}</li>",
                badge(a.finding.sev), esc(&a.finding.title), esc(&a.finding.place), esc(&a.state), esc(&a.until),
                if a.by.is_empty() { String::new() } else { format!(" by {}", esc(&a.by)) }, esc(&a.reason));
        }
        o.push_str("</ul></section>");
    }
    o.push_str("<section class=\"card\" id=\"fixed\"><h2>Fixed and verified</h2>");
    if s.fixed.is_empty() {
        o.push_str("<p class=\"sub\">Nothing has been recorded as fixed in the last 30 days.</p>");
    } else {
        o.push_str("<ul class=\"list\">");
        for x in &s.fixed {
            let _ = write!(o, "<li><span class=\"tag\">\u{2713} FIXED</span> <strong>{}</strong><span class=\"sub mono\">{}</span><span class=\"sub\">Verified {} \u{00B7} first seen {}</span></li>",
                esc(&x.what), esc(&x.place), esc(&x.fixed), esc(&x.first));
        }
        o.push_str("</ul>");
    }
    o.push_str("</section>");
    shell(c, "/findings", "Findings", "Every open finding. Select a row for the detail.", &o, &panels)
}

#[derive(PartialEq, Debug, Clone, Copy)]
pub enum Checked {
    Yes,
    Partly,
    No,
    AlertsOnly,
}

/// whether an area was looked at, and what got in the way
pub fn checked(s: &Snapshot, key: &str) -> (Checked, Vec<String>) {
    let has = |n: &str| s.sources.contains(&n);
    let starting = |prefixes: &[&str]| -> Vec<String> {
        s.not_checked
            .iter()
            .filter(|m| {
                let m = m.strip_prefix("applications: ").unwrap_or(m);
                prefixes.iter().any(|p| m.strip_prefix(p).is_some_and(|r| r.starts_with(':') || r.starts_with('-') || r.starts_with(' ')))
            })
            .cloned()
            .collect()
    };
    match key {
        "config" | "repo" | "supply" | "site" | "cloud" | "chain" => {
            let rows: Vec<&(String, String, String)> = s.posture.iter().filter(|r| r.0 == key).collect();
            let ran = rows.iter().any(|r| r.1 == "ran");
            let mut why: Vec<String> = rows.iter().filter(|r| r.1 != "ran").map(|r| r.2.clone()).collect();
            why.extend(starting(&["extra-findings.txt", "extra-stats.txt"]));
            let state = match (ran, why.is_empty()) {
                (true, true) => Checked::Yes,
                (true, false) => Checked::Partly,
                _ => Checked::No,
            };
            if rows.is_empty() {
                return (state, vec!["No results yet. It runs daily with vorwatch check, or run vorwatch posture.".into()]);
            }
            (state, why)
        }
        "library" | "software" => {
            let (stats, list, word) = if key == "library" { ("libs-stats.txt", "libs-findings.txt", "libraries") } else { ("software-stats.txt", "software-findings.txt", "software") };
            let mut why = starting(&[word]);
            why.extend(s.not_checked.iter().filter(|m| m.starts_with(list) || m.starts_with(stats)).cloned());
            let ran = has(stats) || has(list);
            let state = match (ran, why.is_empty()) {
                (true, true) => Checked::Yes,
                // a failed library scan writes nothing new; the software check saves what it could
                (true, false) if key == "software" => Checked::Partly,
                _ => Checked::No,
            };
            if !ran && why.is_empty() {
                why.push("No scan results yet. It runs daily with vorwatch check.".into());
            }
            (state, why)
        }
        "host" => {
            if has("alerts.log") {
                (Checked::AlertsOnly, vec!["Host checks report through alerts. Vorwatch does not record which of them ran.".into()])
            } else {
                (Checked::No, vec!["No alert log was found.".into()])
            }
        }
        _ => {
            if !has("app-scan.json") && !has("app-findings.txt") {
                let mut why = starting(&["app-scan.json", "app-findings.txt"]);
                if why.is_empty() {
                    why.push("No application scan results were found.".into());
                }
                return (Checked::No, why);
            }
            let own: &[&str] = match key {
                "code" => &["code", "env", "external"],
                "secrets" => &["secrets"],
                "web" => &["files"],
                _ => &["admin"],
            };
            let mut why = starting(own);
            let failed = why.iter().any(|m| m.contains("crashed") || m.contains("self-test failed") || m.contains("none were tested") || (key == "web" && m.contains("no web folder")));
            why.extend(starting(&["app", "context", "proof", "app-scan.json", "app-findings.txt"]));
            if key == "admin" && s.admin_tested == Some(0) {
                if why.is_empty() {
                    why.push("No admin URLs are set to be tested.".into());
                }
                return (Checked::No, why);
            }
            let state = if failed { Checked::No } else if why.is_empty() { Checked::Yes } else { Checked::Partly };
            (state, why)
        }
    }
}

/// a result older than this is said to be old: the check runs every few hours
const BACKUP_STALE: i64 = 2 * 86400;

/// reads only: nothing here starts a backup, a check or a restore
fn backups(c: &Ctx, o: &mut String) {
    o.push_str("<section class=\"card\" id=\"backups\"><h2>Backups</h2>");
    let Some(b) = &c.s.backups else {
        o.push_str("<p class=\"sub\">Not checked. This is not the same as good. Set it up on the server: <code>vorwatch backup --help</code></p></section>");
        return;
    };
    let old = b.checked <= 0 || !c.demo && c.now - b.checked > BACKUP_STALE || !b.error.is_empty();
    let _ = write!(o, "<p class=\"sub\">Last checked: {}.{}</p>", when(b.checked), if old { " <strong>These results are not current.</strong>" } else { "" });
    if !b.error.is_empty() {
        let _ = write!(o, "<p>Not checked since then: {}</p>", esc(&b.error));
    }
    for x in &b.backups {
        let (mark, word) = match x.state.as_str() {
            _ if old => ("\u{25CB}", "UNKNOWN"),
            "ok" => ("\u{2713}", "OK"),
            "warning" => ("\u{25D0}", "WARNING"),
            "problem" => ("\u{2715}", "PROBLEM"),
            _ => ("\u{25CB}", "UNKNOWN"),
        };
        let last = x.last_success.map_or("not known".into(), when);
        let _ = write!(o, "<h3>{} <span class=\"sub\">{}</span> <span class=\"state\"><span aria-hidden=\"true\">{mark}</span> {word}</span></h3>\
<p class=\"sub\">Last backup: {}</p><ul class=\"why\">", esc(&x.name), esc(&x.tool), esc(&last));
        for k in &x.checks {
            let label = match k.state.as_str() {
                "problem" => badge(Sev::parse(&k.severity)),
                "ok" => "OK".into(),
                "note" => "Note".into(),
                _ => "Not known".into(),
            };
            let _ = write!(o, "<li>{label}: {}", esc(&k.text));
            if !k.fix.is_empty() {
                let _ = write!(o, "<br><span class=\"sub\">Fix: {}</span>", esc(&k.fix));
            }
            o.push_str("</li>");
        }
        o.push_str("</ul>");
    }
    o.push_str("</section>");
}

pub fn coverage(c: &Ctx) -> String {
    let s = c.s;
    let mut o = String::from("<div class=\"areas\">");
    for (key, name) in AREAS {
        let (state, why) = checked(s, key);
        let (mark, word, class) = match state {
            Checked::Yes => ("\u{2713}", "CHECKED", "ok"),
            Checked::Partly => ("\u{25D0}", "PARTLY CHECKED", "part"),
            Checked::No => ("\u{2715}", "NOT CHECKED", "no"),
            Checked::AlertsOnly => ("\u{25D0}", "ALERTS ONLY", "part"),
        };
        let _ = write!(o, "<section class=\"card area area-{class}\"><div class=\"areahead\"><h2>{name}</h2><span class=\"state\"><span aria-hidden=\"true\">{mark}</span> {word}</span></div>");
        let (counts, unit) = if key == "host" {
            let host = |m: &str| !["APP-", "LIB-", "SOFTWARE-", "IMAGE-", "POSTURE-"].iter().any(|p| m.starts_with(p));
            (Sev::ALL.map(|sv| s.alerts.iter().filter(|a| a.sev == sv && host(&a.message)).count()), "alerts in the log")
        } else {
            (count_sev(s.findings.iter().filter(|f| area(f).0 == key)), "open")
        };
        let total: usize = counts.iter().sum();
        if state == Checked::No && total == 0 {
            o.push_str("<span class=\"num dim\">\u{2013}</span><p class=\"sub\">No result. This is not the same as clean.</p>");
        } else {
            let _ = write!(o, "<span class=\"num\">{total}</span><span class=\"unit\">{unit}</span>");
            if total > 0 {
                let filter = format!("area={key}&amp;");
                // host counts are alerts, which have no filtered view
                o.push_str(&severity_bar(counts, (key != "host").then_some(filter.as_str())));
            }
        }
        if !why.is_empty() {
            o.push_str("<ul class=\"why\">");
            for w in why {
                let _ = write!(o, "<li>{}</li>", esc(&w));
            }
            o.push_str("</ul>");
        }
        let link = if key == "host" { "/alerts".to_string() } else { format!("/findings#area={key}") };
        if total > 0 {
            let _ = write!(o, "<a class=\"more\" href=\"{link}\">View \u{2192}</a>");
        }
        o.push_str("</section>");
    }
    o.push_str("</div>");
    backups(c, &mut o);
    o.push_str("<section class=\"card\" id=\"calls\"><h2>Outside calls</h2>");
    if s.calls.is_empty() {
        o.push_str("<p class=\"sub\">No calls are recorded here. Run <code>vorwatch cloud list</code> on the server to see which services are on.</p>");
    } else {
        o.push_str("<p class=\"sub\">The latest calls Vorwatch recorded, newest first. Switch services with <code>vorwatch cloud</code>.</p><ul class=\"list\">");
        for x in &s.calls {
            let _ = write!(o, "<li><strong>{}</strong><span class=\"sub mono\">{}</span><span class=\"sub\">{} \u{00B7} sent: {}</span></li>",
                esc(&x.service), esc(&x.to), esc(&x.time), esc(&x.sent));
        }
        o.push_str("</ul>");
    }
    o.push_str("</section>");
    shell(c, "/coverage", "Coverage", "What was looked at, what was found, and what was not checked.", &o, "")
}

/// the last 8 weeks, oldest first: [first seen and still open, fixed]. The scanner keeps fixes for 30 days.
fn per_week(c: &Ctx) -> Vec<(String, [u32; 3])> {
    let today = c.now.div_euclid(86400);
    let mut weeks: Vec<(String, [u32; 3])> = (0..8).rev().map(|w| (when((today - w * 7 - 6) * 86400).chars().take(10).collect(), [0; 3])).collect();
    let mut add = |date: &str, part: usize| {
        if let Some(d) = date.get(..10).and_then(day_number) {
            let ago = (today - d).div_euclid(7);
            if (0..8).contains(&ago) {
                weeks[7 - ago as usize].1[part] += 1;
            }
        }
    };
    c.s.findings.iter().for_each(|f| add(&f.first, 0));
    c.s.fixed.iter().for_each(|f| add(&f.fixed, 1));
    weeks
}

pub fn servers(c: &Ctx, list: Option<&[Server]>) -> String {
    let mut o = String::new();
    let row = |o: &mut String, name: &str, problem: &str, sevs: [usize; 5], notes: &[String], lines: &[(Sev, &str, &str)]| {
        let total: usize = sevs.iter().sum();
        let state = if problem.is_empty() { format!("<span>{total} open</span>") } else { format!("<span class=\"yes\">\u{2715} {}</span>", esc(problem)) };
        // trouble with a report must show without opening it
        let flag = match notes.len() {
            0 => String::new(),
            n => format!("<span class=\"sub\"><span aria-hidden=\"true\">\u{25D0}</span> {n} {}</span>", if n == 1 { "note" } else { "notes" }),
        };
        let _ = write!(o, "<details class=\"card server\"><summary><strong>{}</strong>{state}{flag}</summary>", esc(name));
        if total > 0 {
            o.push_str(&severity_bar(sevs, None));
        }
        if !notes.is_empty() {
            o.push_str("<ul class=\"why\">");
            for n in notes {
                let _ = write!(o, "<li>{}</li>", esc(n));
            }
            o.push_str("</ul>");
        }
        o.push_str("<ul class=\"list alerts\">");
        for (sev, what, place) in lines.iter().take(200) {
            let _ = write!(o, "<li>{}<span class=\"msg\">{}</span><span class=\"sub mono\">{}</span></li>", badge(*sev), esc(what), esc(place));
        }
        o.push_str("</ul>");
        if lines.len() > 200 {
            let _ = write!(o, "<p class=\"sub\">Only the first 200 of {} are listed.</p>", lines.len());
        }
        o.push_str("</details>");
    };
    let own: Vec<(Sev, &str, &str)> = c.s.findings.iter().map(|f| (f.sev, f.title.as_str(), f.place.as_str())).collect();
    let none = if c.s.sources.is_empty() { "no scan results, so nothing was checked" } else { "" };
    row(&mut o, &format!("{} (this server)", c.host), none, count_sev(c.s.findings.iter()), &c.s.not_checked, &own);
    match list {
        None => o.push_str(&empty("One server", "Start with --fleet FOLDER to show the reports made by vorwatch fleet export.")),
        Some([]) => o.push_str(&empty("No reports", "The fleet folder has no reports. That does not mean the servers are clean.")),
        Some(list) => {
            for v in list {
                let sevs = Sev::ALL.map(|s| v.findings.iter().filter(|f| f.0 == s).count());
                let lines: Vec<(Sev, &str, &str)> = v.findings.iter().map(|f| (f.0, f.1.as_str(), f.2.as_str())).collect();
                row(&mut o, &v.name, &v.problem, sevs, &v.notes, &lines);
            }
        }
    }
    shell(c, "/servers", "Servers", "Each server's last report. Nothing connects to them from here.", &o, "")
}

/// stacked columns, one per scan or day; each part has its own fill pattern
pub(crate) fn chart(class: &str, title: &str, names: &[&str], cols: &[(String, [u32; 3])]) -> String {
    let total = |p: &[u32; 3]| p.iter().fold(0u32, |a, b| a.saturating_add(*b));
    let max = cols.iter().map(|c| total(&c.1)).max().unwrap_or(0).max(1);
    let (w, h) = (600.0, 160.0);
    let step = w / cols.len().max(1) as f64;
    let mut o = format!(
        "<figure class=\"card {class}\"><figcaption><h2>{title}</h2><span class=\"sub\">Tallest column: {max}</span></figcaption><svg class=\"chart\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"{title}\">\
<defs><pattern id=\"p-{class}\" width=\"6\" height=\"6\" patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(45)\"><rect width=\"3\" height=\"6\" class=\"stripe\"/></pattern></defs>"
    );
    for (i, (label, parts)) in cols.iter().enumerate() {
        let mut y = h;
        for (n, v) in parts.iter().take(names.len()).enumerate() {
            let bar = f64::from(*v) / f64::from(max) * (h - 4.0);
            y -= bar;
            let _ = write!(o, "<rect class=\"b{n}\" x=\"{:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{bar:.1}\"><title>{}: {v} {}</title></rect>",
                i as f64 * step + step * 0.2, (step * 0.6).min(36.0), esc(label), names[n]);
        }
    }
    let _ = write!(o, "<line class=\"axis\" x1=\"0\" y1=\"{h}\" x2=\"{w}\" y2=\"{h}\"/></svg><p class=\"legend\">");
    for (n, name) in names.iter().enumerate() {
        let _ = write!(o, "<span><span class=\"key key{n}\"></span>{name}</span>");
    }
    if let (Some(a), Some(b)) = (cols.first(), cols.last()) {
        let _ = write!(o, "<span class=\"sub\">{} to {}</span>", esc(&a.0), esc(&b.0));
    }
    o.push_str("</p></figure>");
    o
}

fn per_day(s: &Snapshot) -> BTreeMap<String, [u32; 3]> {
    let mut days: BTreeMap<String, [u32; 3]> = BTreeMap::new();
    for a in &s.alerts {
        let day: String = a.time.chars().take(10).collect();
        days.entry(day).or_default()[match a.sev {
            Sev::Critical => 0,
            Sev::High => 1,
            _ => 2,
        }] += 1;
    }
    days
}

pub fn history(c: &Ctx) -> String {
    let s = c.s;
    let mut o = String::new();
    notices(s, &mut o, false);
    let skip = s.history.len().saturating_sub(30);
    let points: Vec<_> = s.history[skip..].iter().map(|p| (when(p.time), [p.high, p.medium, p.low])).collect();
    if points.is_empty() {
        o.push_str(&empty("No finding history yet", "It starts with the next application scan."));
    } else {
        o.push_str(&chart("by-finding", "Application findings per scan", &["high", "medium", "low"], &points));
    }
    let days = per_day(s);
    let older = days.len().saturating_sub(30);
    let cols: Vec<_> = days.into_iter().skip(older).collect();
    if cols.is_empty() {
        o.push_str(&empty("No alerts to chart", "No alerts were found in the log that was read."));
    } else {
        o.push_str(&chart("by-alert", "Alerts per day, days with alerts only", &["critical", "high", "other"], &cols));
    }
    let weeks = per_week(c);
    if weeks.iter().all(|w| w.1 == [0; 3]) {
        o.push_str(&empty("No dated changes", "Nothing dated was found or fixed in the last 8 weeks."));
    } else {
        o.push_str(&chart("by-week", "Application findings per week, by first day of the week", &["first seen, still open", "fixed"], &weeks));
    }
    if let (Some(a), Some(b)) = (s.history.get(skip), s.history.last()) {
        let change = |x: u32, y: u32| format!("{x} \u{2192} {y} ({:+})", i64::from(y) - i64::from(x));
        let _ = write!(o, "<section class=\"card\"><h2>Change since {}</h2><dl><dt>High</dt><dd>{}</dd><dt>Medium</dt><dd>{}</dd><dt>Low</dt><dd>{}</dd></dl></section>",
            esc(&when(a.time)), change(a.high, b.high), change(a.medium, b.medium), change(a.low, b.low));
    }
    o.push_str(&crate::trend::section(c));
    shell(c, "/history", "History", "Trends over the last 30 scans, alert days and 8 weeks.", &o, "")
}

pub fn alerts(c: &Ctx) -> String {
    let s = c.s;
    let mut o = String::new();
    notices(s, &mut o, false);
    let sending = if c.channels.is_empty() { "Off. See the README to send new high findings to a webhook, Slack or Telegram.".to_string() } else { format!("On: {}.", c.channels.join(", ")) };
    let _ = write!(o, "<section class=\"card\"><h2>Forwarding</h2><p>{}</p></section>", esc(&sending));
    if s.alerts.is_empty() {
        o.push_str(&empty("No alerts", "No alerts were found in the log that was read."));
    } else {
        o.push_str("<div class=\"filters\" data-filters><input type=\"search\" id=\"q\" placeholder=\"Search alerts  ( / )\" aria-label=\"Search alerts\" autocomplete=\"off\"><select id=\"sev\" aria-label=\"Severity\"><option value=\"\">All severities</option>");
        for sev in &Sev::ALL[..3] {
            let _ = write!(o, "<option value=\"{}\">{}</option>", sev.label(), sev.label().to_ascii_lowercase());
        }
        let shown = s.alerts.len().min(500);
        let _ = write!(o, "</select></div><p class=\"sub\" id=\"shown\" aria-live=\"polite\">{shown} alerts</p><div class=\"card matches\"><ul class=\"list alerts\">");
        for a in s.alerts.iter().take(500) {
            let _ = write!(o, "<li data-sev=\"{}\" data-text=\"{}\">{}<span class=\"msg\">{}</span><span class=\"sub mono\">{}</span></li>",
                a.sev.label(), esc(&a.message.to_lowercase()), badge(a.sev), esc(&a.message), esc(&a.time));
        }
        o.push_str("</ul></div>");
        if s.alerts.len() > shown {
            let _ = write!(o, "<p class=\"sub\">Only the newest {shown} of {} alerts are listed.</p>", s.alerts.len());
        }
        o.push_str("<div class=\"empty\" id=\"nomatch\" hidden><h3>Nothing matches</h3><button type=\"button\" id=\"reset\">Clear filters</button></div>");
    }
    shell(c, "/alerts", "Alerts", "What Vorwatch logged, newest first.", &o, "")
}

/// `saved_sbom`: there is a readable SBOM to download
pub fn reports(c: &Ctx, saved_sbom: bool) -> String {
    let mut o = String::new();
    notices(c.s, &mut o, false);
    let sbom = if !saved_sbom { "" } else { "<p class=\"actions\"><a class=\"button\" href=\"/sbom.cdx.json\" download>SBOM (CycloneDX)</a></p>" };
    let preview = crate::report::fragment(&crate::report::model(c.s, c.host, c.now, c.demo));
    let _ = write!(o, "<section class=\"card\"><h2>Evidence report</h2><p>What was found, what to do first, what was not checked, fixes and accepted risks. It is not a certification, audit or penetration test.</p>\
<p class=\"actions\"><a class=\"button primary\" href=\"/report.html\" download>Report (document)</a><a class=\"button\" href=\"/report.md\" download>Markdown</a><a class=\"button\" href=\"/report.txt\" download>Text</a><a class=\"button\" href=\"/export.csv\" download>Findings CSV</a><a class=\"button\" href=\"/export.json\" download>Findings JSON</a></p>\
<p class=\"sub\">The document opens in a browser (print it to save a PDF) or in Word.</p></section>\
<section class=\"card\"><h2>Send it on a schedule</h2><p>Schedules are set on the server, so this dashboard never changes what it sends. Daily, weekly, monthly, quarterly or cron; email, Slack, Telegram, webhook or a folder.</p>\
<pre>vorwatch schedule add weekly --day mon --time 08:00 --to you@example.com:summary\nvorwatch schedule list\nvorwatch schedule test weekly --dry-run\nvorwatch schedule --help</pre></section>\
<section class=\"card\"><h2>SBOM</h2>{sbom}<p class=\"sub\">The list of installed components, as last saved by <code>vorwatch sbom --out DATAFOLDER/sbom.cdx.json</code>.</p></section>\
<section class=\"card report\">{preview}</section>");
    shell(c, "/reports", "Reports", "Something you can hand to someone else.", &o, "")
}

const COLUMNS: [&str; 14] = ["id", "status", "severity", "title", "location", "source", "check", "exposure", "first_seen", "why", "fix", "aside_until", "aside_reason", "aside_by"];

fn row<'a>(f: &'a Finding, status: &'a str, until: &'a str, reason: &'a str, by: &'a str) -> [&'a str; 14] {
    [&f.id, status, f.sev.label(), &f.title, &f.place, f.source, &f.check, &f.exposure, &f.first, &f.why, &f.fix, until, reason, by]
}

fn rows(s: &Snapshot) -> impl Iterator<Item = [&str; 14]> {
    s.findings.iter().map(|f| row(f, "open", "", "", "")).chain(s.aside.iter().map(|a| row(&a.finding, &a.state, &a.until, &a.reason, &a.by)))
}

pub(crate) fn cell(v: &str) -> String {
    // a spreadsheet must not run a finding's text as a formula
    let guard = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", v.replace('"', "\"\""))
}

pub fn export_csv(s: &Snapshot) -> String {
    let mut o = COLUMNS.join(",") + "\r\n";
    for r in rows(s) {
        o.push_str(&r.map(cell).join(","));
        o.push_str("\r\n");
    }
    o
}

pub fn export_json(s: &Snapshot, host: &str, now: i64, demo: bool) -> String {
    let findings: Vec<serde_json::Map<String, serde_json::Value>> = rows(s).map(|r| COLUMNS.iter().zip(r).map(|(k, v)| (k.to_string(), v.into())).collect()).collect();
    serde_json::json!({ "server": host, "made": when(now), "sample_data": demo, "not_checked": s.not_checked, "extra_tier": s.extra_tier, "findings": findings }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::demo;

    fn pages(s: &Snapshot) -> Vec<String> {
        let c = Ctx { s, now: 1_798_016_400, demo: true, host: "h<i>", channels: &[], user: None };
        vec![overview(&c), findings(&c, "/findings"), coverage(&c), history(&c), alerts(&c), reports(&c, false)]
    }

    /// an application scan of one dormant finding, padded to about `pad` bytes
    fn scan_file(pad: usize) -> String {
        format!("{{\"time\":1798016000,\"findings\":[{{\"check\":\"code\",\"sev\":\"HIGH\",\"where\":\"/srv/a\",\"what\":\"x\",\"exposure\":\"dormant\",\"why\":\"{}\"}}],\"fixed\":[]}}", "y".repeat(pad))
    }

    #[test]
    fn a_scan_file_that_is_too_large_is_said_to_be_not_loaded() {
        let dir = std::env::temp_dir().join(format!("vw-ui-large-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alerts.log"), "[2026-12-23 10:00:00 UTC] ALERT: test\n").unwrap();
        let show = || {
            let s = crate::data::load_cached(&dir);
            let c = Ctx { s: &s, now: 1_798_016_400, demo: false, host: "h", channels: &[], user: None };
            let o = overview(&c);
            // the numbers of the four cards: open, dormant, new, fixed
            let n: Vec<String> = o.split("<span class=\"num\">").skip(1).take(4).map(|x| x.split('<').next().unwrap().to_string()).collect();
            (n.join(" "), o, coverage(&c))
        };
        // the same file at a normal size loads, and real zeros stay zeros
        std::fs::write(dir.join("app-scan.json"), scan_file(10)).unwrap();
        let (n, o, _) = show();
        assert_eq!(n, "1 1 0 0");
        assert!(!o.contains("not loaded"));

        // over the limit: no number is made up, and the page says why (this also needs the kept data to be dropped)
        std::fs::write(dir.join("app-scan.json"), scan_file(4 * 1024 * 1024)).unwrap();
        let (n, o, cov) = show();
        assert_eq!(n, "\u{2013} \u{2013} \u{2013} \u{2013}");
        assert!(o.contains("app-scan.json is over 4 MB") && o.contains("not loaded"), "{o}");
        assert!(!o.contains("damaged") && !o.contains("shown instead"));
        assert!(cov.contains("app-scan.json is over 4 MB") && !cov.contains("No application scan results were found"));

        // text results stand in, but hold no reachability or dates
        std::fs::write(dir.join("app-findings.txt"), "HIGH APP-WATCH: files - /srv/a.sql: dump\n").unwrap();
        let (n, o, _) = show();
        assert_eq!(n, "1 \u{2013} \u{2013} \u{2013}");
        assert!(o.contains("shown instead"));

        // damaged and small: the same rules, other words
        std::fs::remove_file(dir.join("app-findings.txt")).unwrap();
        std::fs::write(dir.join("app-scan.json"), "{\"findings\":[").unwrap();
        let (n, o, _) = show();
        assert_eq!(n, "\u{2013} \u{2013} \u{2013} \u{2013}");
        assert!(o.contains("app-scan.json is damaged") && !o.contains("shown instead"));

        // the only file there is, and too large: not "no results were found"
        std::fs::remove_file(dir.join("alerts.log")).unwrap();
        std::fs::write(dir.join("app-scan.json"), scan_file(4 * 1024 * 1024)).unwrap();
        assert!(!show().1.contains("No Vorwatch results were found"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn finding_text_is_escaped_on_every_page() {
        let mut s = demo();
        let bad = "<script>alert(1)</script>\"'&";
        for f in &mut s.findings {
            for v in [&mut f.title, &mut f.place, &mut f.why, &mut f.fix, &mut f.note, &mut f.tried, &mut f.check, &mut f.first] {
                *v = bad.into();
            }
        }
        s.findings[0].exposure = bad.into();
        for a in &mut s.alerts {
            a.message = bad.into();
            a.time = bad.into();
        }
        s.fixed[0].what = bad.into();
        s.not_checked.push(bad.into());
        s.not_checked.push(format!("admin: {bad}"));
        for html in pages(&s) {
            assert!(!html.contains("<script>alert") && !html.contains("h<i>"));
            assert!(!html.contains("style=\""), "inline styles are blocked by the content policy");
        }
    }

    #[test]
    fn pages_offer_no_actions_that_change_anything() {
        for html in pages(&demo()) {
            assert!(!html.contains("<form"));
        }
    }

    #[test]
    fn funnel_counts_are_real() {
        let s = demo();
        let reach = s.findings.iter().filter(|f| reachable(f)).count();
        assert_eq!((s.findings.len(), s.findings.iter().filter(|f| running(f)).count(), reach), (8, 3, 2));
        assert_eq!(s.findings.iter().filter(|f| reachable(f) && was_tried(f) == Some(true)).count(), 2);
        let mut f = s.findings[0].clone();
        for (text, want) in [("3 request(s) from a", Some(true)), ("no requests found; logs go back", Some(false)), ("cannot tell: no log", None), ("", None)] {
            f.tried = text.into();
            assert_eq!(was_tried(&f), want);
        }
    }

    #[test]
    fn backups_are_shown_escaped_and_never_good_when_old() {
        use crate::data::{Backup, BackupCheck, Backups};
        let page = |s: &Snapshot, now| {
            let c = Ctx { s, now, demo: false, host: "h", channels: &[], user: None };
            let p = coverage(&c);
            p[p.find("id=\"backups\"").unwrap()..p.find("id=\"calls\"").unwrap()].to_string()
        };
        let mut s = Snapshot::default();
        assert!(page(&s, 0).contains("Not checked"));
        let check = BackupCheck { state: "problem".into(), text: "<b>late".into(), severity: "HIGH".into(), fix: "\"x\"".into() };
        let one = Backup { name: "<i>n".into(), tool: "restic".into(), state: "ok".into(), last_success: Some(1000), checks: vec![check] };
        s.backups = Some(Backups { checked: 1000, error: String::new(), backups: vec![one] });
        let fresh = page(&s, 1500);
        assert!(fresh.contains("</span> OK</span>") && fresh.contains("&lt;b&gt;late") && fresh.contains("&lt;i&gt;n"));
        assert!(!fresh.contains("<form") && !fresh.contains("<button") && !fresh.contains("not current"));
        let old = page(&s, 1000 + BACKUP_STALE + 1);
        assert!(old.contains("not current") && old.contains("UNKNOWN") && !old.contains("</span> OK</span>"));
        s.backups.as_mut().unwrap().error = "gone".into();
        assert!(page(&s, 1500).contains("UNKNOWN"));
    }

    #[test]
    fn gaps_are_one_line_for_each_cause_and_name_every_place() {
        let got = group_gaps(&[
            "secrets: /a/x.tgz is an archive over 20 MB, so it was not searched".into(),
            "config: some folders could not be read (first: /r)".into(),
            "secrets: /b/y.zip is an archive over 20 MB, so it was not searched".into(),
            "supply: some folders could not be read (first: /s)".into(),
            "secrets: /c/z.zip could not be read as an archive (PermissionError)".into(),
            "repo: some folders could not be read (first: /srv/lost+found)".into(),
            "repo: some folders could not be read (first: /lost+found)".into(),
            "chain: an input scan was incomplete: config: some folders could not be read (first: /mnt/my disk/lost+found)".into(),
            "secrets: /srv/this is a test.zip could not be read as an archive (PermissionError)".into(),
        ]);
        assert_eq!(got, [
            "secrets: 2 files are archives over 20 MB, so they were not searched: /a/x.tgz, /b/y.zip",
            "config, supply: some folders could not be read (first: /r, /s)",
            "secrets: 2 files could not be read as archives (PermissionError): /c/z.zip, /srv/this is a test.zip",
        ]);
        assert_eq!(crate::cve::carrier("/usr/lib/node_modules/@a/b (global)"), "@a/b");
        assert_eq!(crate::cve::carrier("/usr/lib/node_modules (global)"), "");
        assert_eq!(crate::cve::carrier("/usr/lib/node_modules/a;id (global)"), "");
    }

    #[test]
    fn coverage_says_not_checked() {
        let none = Snapshot::default();
        for (key, _) in AREAS {
            assert_eq!(checked(&none, key).0, Checked::No, "{key}");
        }
        let s = demo();
        assert_eq!(checked(&s, "admin").0, Checked::No);
        assert_eq!(checked(&s, "code").0, Checked::Yes);
        assert_eq!(checked(&s, "software").0, Checked::Partly);
        assert_eq!(checked(&s, "library").0, Checked::Yes);
        assert_eq!(checked(&s, "host").0, Checked::AlertsOnly);
        let mut s = demo();
        s.not_checked.push("context: the list of running programs could not be read".into());
        assert_eq!(checked(&s, "code").0, Checked::Partly);
    }

    #[test]
    fn history_change_starts_at_the_oldest_of_the_last_30_scans() {
        let mut s = demo();
        s.history = (0..40).map(|i| crate::data::Point { time: 1_790_000_000 + i * 86400, high: i as u32, medium: 0, low: 0 }).collect();
        let c = Ctx { s: &s, now: 1_798_016_400, demo: true, host: "h", channels: &[], user: None };
        assert!(history(&c).contains("10 \u{2192} 39 (+29)"));
    }

    #[test]
    fn a_cut_list_says_so() {
        let mut s = demo();
        let one = s.alerts[0].clone();
        s.alerts = vec![one; 600];
        let many = s.findings[0].clone();
        s.findings = vec![many; 230];
        let c = Ctx { s: &s, now: 1_798_016_400, demo: true, host: "h", channels: &[], user: None };
        assert!(alerts(&c).contains("Only the newest 500 of 600 alerts are listed."));
        assert!(servers(&c, None).contains("Only the first 200 of 230 are listed."));
        let few = demo();
        let c = Ctx { s: &few, ..c };
        assert!(!alerts(&c).contains("are listed") && !servers(&c, None).contains("are listed"));
    }

    #[test]
    fn a_long_list_is_paged_and_filtered_on_the_server() {
        let mut s = demo();
        let one = s.findings[0].clone();
        s.findings = (0..450).map(|i| { let mut f = one.clone(); f.title = format!("item-{i:03}"); f }).collect();
        let c = Ctx { s: &s, now: 1_798_016_400, demo: true, host: "h", channels: &[], user: None };
        let first = findings(&c, "/findings");
        assert!(first.contains("item-199") && !first.contains("item-200") && first.contains("page 1 of 3"));
        let last = findings(&c, "/findings?page=3");
        assert!(last.contains("item-449") && !last.contains("item-399"));
        let one_hit = findings(&c, "/findings?q=ITEM-321&page=9");
        assert!(one_hit.contains("1 of 450 findings, page 1 of 1") && !one_hit.contains("item-320"));
        assert!(!findings(&c, "/findings?q=%22%3E%3Cscript%3E").contains("\"><script>"));
    }

    #[test]
    fn library_findings_show_their_cve_values_and_filter_and_sort() {
        let mut s = demo();
        let now = 1_798_016_400;
        let c = Ctx { s: &s, now, demo: true, host: "h", channels: &[], user: None };
        let f = s.findings.iter().find(|f| f.source == "library" && f.title.contains("CVE-2099-0001")).unwrap();
        let facts = crate::cve::facts(&s, now, f).unwrap();
        let row = crate::cve::rows(&s, now).into_iter().find(|r| r.id == "CVE-2099-0001").unwrap();
        assert_eq!((facts.kev, facts.epss, facts.fixed.as_str()), (row.kev, row.epss, row.fixed.as_str()));
        let page = findings(&c, "/findings");
        assert!(page.contains("data-kev=\"yes\"") && page.contains("data-kev=\"unknown\"") && page.contains("Fixed in: 1.2.9"));
        // an old list is unknown, not "no"
        let old = crate::cve::facts(&s, now + 30 * 86400, f).unwrap();
        assert_eq!(old.kev, None);
        assert!(overview(&c).contains("Recommended next actions") && overview(&c).contains("/findings?sev=CRITICAL"));
        assert!(coverage(&c).contains("/findings?area=library&amp;sev=CRITICAL"));
        let groups = findings(&c, "/findings?group=package");
        assert_eq!(groups.matches("?pkg=").count(), 2, "{groups}");
        assert!(findings(&c, "/findings?pkg=npm%3Aexample%2Dparser").contains("Showing only package npm:example-parser (1 of"));

        // a long list: filtered and sorted here, undated last both ways
        let one = f.clone();
        s.findings = (0..250).map(|i| { let mut f = one.clone(); f.title = format!("item-{i:03}"); f.first = String::new(); f }).collect();
        s.findings[240].first = "2026-12-01".into();
        let c = Ctx { s: &s, now, demo: true, host: "h", channels: &[], user: None };
        for dir in ["asc", "desc"] {
            let p = findings(&c, &format!("/findings?sort=age&dir={dir}&kev=yes"));
            assert!(p.find("item-240").unwrap() < p.find("item-000").unwrap());
            assert!(p.contains("aria-sort=\"") && p.contains("250 of 250") && p.contains("kev=yes&amp;sort=age&amp;dir="));
        }
        assert!(findings(&c, "/findings?kev=no").contains("0 of 250"));
    }

    #[test]
    fn every_overview_link_to_a_finding_reaches_a_panel_on_a_long_list() {
        let mut s = demo();
        let mut far = s.findings.iter().find(|f| reachable(f)).unwrap().clone();
        far.id = "far-one".into();
        let mut quiet = far.clone();
        quiet.exposure = "dormant".into();
        quiet.id = "q".into();
        s.findings = vec![quiet; PAGE + 20];
        s.findings.push(far);
        let c = Ctx { s: &s, now: 1_798_016_400, demo: true, host: "h", channels: &[], user: None };
        let o = overview(&c);
        assert!(!o.contains("href=\"/findings#f0\"") && !o.contains(&format!("href=\"/findings#f{}\"", PAGE + 20)), "a row number does not reach a paged list");
        assert!(o.contains("href=\"/findings?id=far%2Done#f0\""));
        assert!(findings(&c, "/findings?id=far%2Done").contains("id=\"f0\""));
    }

    #[test]
    fn a_download_is_offered_only_when_there_is_something_to_download() {
        let s = demo();
        let c = Ctx { s: &s, now: s.scanned_at, demo: false, host: "h", channels: &[], user: None };
        assert!(!reports(&c, false).contains("href=\"/sbom.cdx.json\""));
        assert!(reports(&c, true).contains("href=\"/sbom.cdx.json\""));
        assert!(crate::cve::page(&c).contains("/openvex.json"));
        let mut s = demo();
        s.cve.history = None;
        let c = Ctx { s: &s, ..c };
        assert!(!crate::cve::page(&c).contains("/openvex.json"));
    }

    #[test]
    fn dates() {
        assert_eq!(when(0), "unknown");
        assert_eq!(when(1_767_225_600), "2026-01-01 00:00 UTC");
        assert_eq!(day_number("2026-01-01"), Some(1_767_225_600 / 86400));
        assert_eq!(day_number("nonsense"), None);
    }

    #[test]
    fn empty_is_not_called_clean() {
        let all = pages(&Snapshot::default());
        assert!(all[0].contains("does not mean the server is clean"));
        assert!(all[2].contains("not the same as clean"));
    }
}
