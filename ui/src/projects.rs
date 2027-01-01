//! Two pages: results per project folder (grade, gate, trend) and the attack path picture.
//! Grades and gates are read from what `vorwatch projects record` saved. A link nothing shows is drawn as "not known".

use crate::data::{clean, Finding, Sev, Snapshot};
use crate::render::{self, badge, esc, Ctx};
use std::collections::BTreeMap;
use std::fmt::Write;

/// trend points drawn per project
const POINTS: usize = 30;
/// paths drawn in the picture
const PATHS: usize = 25;

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Data {
    pub time: i64,
    pub gate: String,
    pub grade_rule: String,
    pub projects: Vec<Project>,
    /// oldest first: (time, folder to [critical, high, medium, low])
    #[serde(skip)]
    pub history: Vec<Point>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Project {
    pub folder: String,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub grade: String,
    pub grade_why: String,
    pub gate: String,
    pub gate_why: String,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct Point {
    pub time: i64,
    pub projects: BTreeMap<String, [u32; 4]>,
}

/// false when the file is damaged
pub fn read(d: &mut Data, text: &str) -> bool {
    let Ok(mut got) = serde_json::from_str::<Data>(text) else { return false };
    got.gate = clean(&got.gate);
    got.grade_rule = clean(&got.grade_rule);
    for p in &mut got.projects {
        for s in [&mut p.folder, &mut p.grade, &mut p.grade_why, &mut p.gate, &mut p.gate_why] {
            *s = clean(s);
        }
    }
    got.history = std::mem::take(&mut d.history);
    *d = got;
    true
}

pub fn read_history(d: &mut Data, text: &str) {
    for line in text.lines() {
        if let Ok(p) = serde_json::from_str::<Point>(line) {
            d.history.push(Point { time: p.time, projects: p.projects.into_iter().map(|(k, v)| (clean(&k), v)).collect() });
        }
    }
}

pub fn page(c: &Ctx) -> String {
    let d = &c.s.projects;
    let mut o = String::new();
    render::notices(c.s, &mut o, false);
    if d.projects.is_empty() {
        o.push_str("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>No project results</h3><p>They are saved by <code>vorwatch check</code>, or <code>vorwatch projects record</code>. This does not mean the projects are clean.</p></div>");
    } else {
        let _ = write!(o, "<p class=\"sub\">Saved {}. Gate: {}.</p>", esc(&render::when(d.time)), esc(&d.gate));
    }
    for p in &d.projects {
        let grade = if p.grade.is_empty() { "-" } else { &p.grade };
        let mark = if p.gate == "failed" { "\u{2715}" } else if p.gate == "passed" { "\u{2713}" } else { "\u{25D0}" };
        let _ = write!(o, "<section class=\"card project\"><div class=\"grade\" title=\"{}\">{}</div><h2 class=\"mono\">{}</h2><p><strong><span aria-hidden=\"true\">{mark}</span> Gate {}</strong> {}</p>\
<p>{} critical, {} high, {} medium, {} low</p><p class=\"sub\">{}</p>",
            esc(&p.grade_why), esc(grade), esc(&p.folder), esc(&p.gate), esc(&p.gate_why), p.critical, p.high, p.medium, p.low, esc(&p.grade_why));
        let mut cols: Vec<(String, [u32; 3])> = d
            .history
            .iter()
            .rev()
            .filter_map(|h| h.projects.get(&p.folder).map(|v| (render::when(h.time), [v[0].saturating_add(v[1]), v[2], v[3]])))
            .take(POINTS)
            .collect();
        cols.reverse();
        if cols.len() < 2 {
            o.push_str("<p class=\"sub\">Trend: not enough saved results yet.</p></section>");
        } else {
            let (a, b) = (&cols[0], &cols[cols.len() - 1]);
            let _ = write!(o, "<p class=\"sub\">Since {}: critical and high {} \u{2192} {}, medium {} \u{2192} {}</p></section>", esc(&a.0), a.1[0], b.1[0], a.1[1], b.1[1]);
            o.push_str(&render::chart("by-finding", "Trend", &["critical and high", "medium", "low"], &cols));
        }
    }
    if !d.grade_rule.is_empty() {
        let _ = write!(o, "<p class=\"sub\">{}</p>", esc(&d.grade_rule));
    }
    render::shell(c, "/projects", "Projects", "Each project folder, with its grade, merge gate and trend.", &o, "")
}

// ---------------------------------------------------------------- attack paths

fn digits(s: &str) -> Option<u16> {
    s.chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
}

/// the port the scanner's own note names, if it names one
pub fn port(note: &str) -> Option<u16> {
    for key in ["listens on port ", "requests to port "] {
        if let Some((_, rest)) = note.split_once(key) {
            return digits(rest);
        }
    }
    let (scheme, rest) = note.split_once("://")?;
    let host = rest.split(['/', ' ', '?']).next().unwrap_or("");
    match host.rsplit_once(':') {
        Some((_, p)) if !p.ends_with(']') => digits(p),
        _ if scheme.ends_with("https") => Some(443),
        _ if scheme.ends_with("http") => Some(80),
        _ => None,
    }
}

fn under(place: &str, folder: &str) -> bool {
    place.strip_prefix(folder.trim_end_matches('/')).is_some_and(|r| r.is_empty() || r.starts_with(['/', '\\', ':']))
}

/// the deepest saved project folder that holds the place, else its own folder
fn service(s: &Snapshot, place: &str) -> String {
    if let Some(p) = s.projects.projects.iter().filter(|p| under(place, &p.folder)).max_by_key(|p| p.folder.len()) {
        return p.folder.clone();
    }
    let file = place.split_once(':').filter(|(a, _)| a.len() > 1).map_or(place, |(a, _)| a);
    match file.rsplit_once('/') {
        Some((dir, name)) if name.contains('.') && !dir.is_empty() => dir.to_string(),
        _ => file.to_string(),
    }
}

pub struct Path {
    pub open: bool,
    pub port: Option<u16>,
    pub service: String,
    pub what: String,
    pub sev: Sev,
    /// whether the weakness is known to be in use by the service
    pub used: bool,
}

fn open_to_internet(f: &Finding) -> bool {
    matches!(f.exposure.as_str(), "public" | "served")
}

/// reachable findings and library advisories, joined by project folder; reachable first, then worst first
pub fn paths(s: &Snapshot) -> Vec<Path> {
    // what is known about each service from any finding in it
    let mut front: BTreeMap<String, (bool, Option<u16>)> = BTreeMap::new();
    for f in s.findings.iter().filter(|f| open_to_internet(f)) {
        let got = front.entry(service(s, &f.place)).or_default();
        got.0 = true;
        got.1 = got.1.or_else(|| port(&f.note));
    }
    let running: std::collections::HashSet<(&str, &str)> =
        s.projects_running.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let mut out: Vec<Path> = s
        .findings
        .iter()
        .filter(|f| open_to_internet(f) || !f.advisories.is_empty())
        .map(|f| {
            let service = service(s, &f.place);
            let (open, seen) = front.get(&service).copied().unwrap_or_default();
            let library = !f.advisories.is_empty();
            let what = if library {
                let id = f.advisories.iter().find(|a| a.starts_with("CVE-")).unwrap_or(&f.advisories[0]);
                clean(&format!("{id} in {} {}", f.package.split_once(':').map_or(f.package.as_str(), |p| p.1), f.version))
            } else {
                f.title.clone()
            };
            let used = !library || running.contains(&(f.advisories[0].as_str(), f.place.as_str()));
            Path { open, port: port(&f.note).or(seen), service, what, sev: f.sev, used }
        })
        .collect();
    out.sort_by_key(|p| (!p.open, p.sev));
    out
}

/// the end of a long text is the telling part of a folder, the start of anything else
fn short(s: &str, max: usize, keep_end: bool) -> String {
    let n = s.chars().count();
    if n <= max {
        s.to_string()
    } else if keep_end {
        format!("\u{2026}{}", s.chars().skip(n - max + 1).collect::<String>())
    } else {
        format!("{}\u{2026}", s.chars().take(max - 1).collect::<String>())
    }
}

fn picture(list: &[Path]) -> String {
    const X: [u32; 4] = [0, 180, 360, 660];
    const W: [u32; 4] = [90, 90, 210, 340];
    const ROW: u32 = 56;
    let h = ROW * list.len() as u32;
    let mut o = format!("<svg class=\"paths\" viewBox=\"0 0 1000 {h}\" role=\"img\" aria-label=\"Attack paths from the internet to each weakness. The table below says the same.\">");
    for (i, p) in list.iter().enumerate() {
        let y = i as u32 * ROW + 10;
        let port = p.port.map_or_else(|| "port not known".to_string(), |n| format!("port {n}"));
        let text = [("Internet".to_string(), "Internet".to_string()), (port.clone(), port), (short(&p.service, 30, true), p.service.clone()), (short(&p.what, 48, false), p.what.clone())];
        for (n, (label, full)) in text.iter().enumerate() {
            let class = if n == 3 { format!("node sev-{}", p.sev.label().to_ascii_lowercase()) } else { "node".into() };
            let _ = write!(o, "<g class=\"{class}\"><title>{}</title><rect x=\"{}\" y=\"{y}\" width=\"{}\" height=\"34\" rx=\"7\"/><text x=\"{}\" y=\"{}\">{}</text></g>",
                esc(full), X[n] + 1, W[n] - 2, X[n] + W[n] / 2, y + 21, esc(label));
        }
        for (n, known) in [p.open, p.port.is_some(), p.used].into_iter().enumerate() {
            let (a, b) = (X[n] + W[n], X[n + 1]);
            let class = if known { "link" } else { "link unknown" };
            let _ = write!(o, "<line class=\"{class}\" x1=\"{a}\" y1=\"{}\" x2=\"{b}\" y2=\"{}\"/>", y + 17, y + 17);
            if !known {
                let _ = write!(o, "<text class=\"gap\" x=\"{}\" y=\"{}\">not known</text>", (a + b) / 2, y + 12);
            }
        }
    }
    o.push_str("</svg>");
    o
}

pub fn path_page(c: &Ctx) -> String {
    let mut o = String::new();
    render::notices(c.s, &mut o, false);
    let all = paths(c.s);
    if all.is_empty() {
        o.push_str("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>No path to draw</h3><p>No finding was seen as reachable and no library advisory was listed. That is not proof that nothing can be reached.</p></div>");
    } else {
        let list = &all[..all.len().min(PATHS)];
        let _ = write!(o, "<section class=\"card scroll\">{}<p class=\"legend\">Solid line: seen by a scan. Dashed line: not known.</p></section>", picture(list));
        o.push_str("<section class=\"card scroll\"><table><thead><tr><th>Severity</th><th>From the internet</th><th>Port</th><th>Service</th><th>Weakness</th><th>In use</th></tr></thead><tbody>");
        for p in list {
            let _ = write!(o, "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
                badge(p.sev), if p.open { "reachable" } else { "not known" }, p.port.map_or("not known".to_string(), |n| n.to_string()),
                esc(&p.service), esc(&p.what), if p.used { "yes" } else { "not known" });
        }
        o.push_str("</tbody></table></section>");
        if all.len() > PATHS {
            let _ = write!(o, "<p class=\"sub\">The {PATHS} most serious of {} are drawn; reachable ones come first. The rest are under Findings.</p>", all.len());
        }
    }
    render::shell(c, "/paths", "Attack paths", "Internet, port, service, weakness: joined only from what was already found.", &o, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_come_only_from_what_the_note_says() {
        assert_eq!(port("it is running and listens on port 3000 on all interfaces"), Some(3000));
        assert_eq!(port("the web server forwards requests to port 8080"), Some(8080));
        assert_eq!(port("PROVEN served: http://shop.invalid/a.sql answered 200"), Some(80));
        assert_eq!(port("hands it out at https://x.invalid:8443/a"), Some(8443));
        assert_eq!(port("it is inside a web folder"), None);
    }

    #[test]
    fn folders_match_whole_names() {
        assert!(under("/srv/api/routes/a.js:4", "/srv/api"));
        assert!(!under("/srv/api2/a.js", "/srv/api"));
    }

    #[test]
    fn demo_pages_draw_and_say_not_known() {
        let s = crate::data::demo();
        assert!(!s.projects.projects.is_empty());
        let list = paths(&s);
        assert!(list.first().is_some_and(|p| p.open));
        assert!(picture(&list).contains("not known"));
        let c = Ctx { s: &s, now: s.scanned_at, demo: true, host: "h", channels: &[], user: None };
        assert!(page(&c).contains("Gate failed"));
        assert!(path_page(&c).contains("<svg class=\"paths\""));
    }
}
