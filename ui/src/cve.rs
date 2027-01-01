//! The CVE page: one row per id, package, version and place, built from what Vorwatch already saved.
//! Unknown is shown as unknown: a missing or old list never reads as "not exploited".

use crate::data::{clean, Finding, Sev, Snapshot};
use crate::render::{self, badge, cell, esc, Ctx};
use std::collections::hash_map::Entry as Slot;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// most rows drawn on the page; the CSV has all of them
const SHOWN: usize = 1500;
/// the same age limit the scanner uses for the known exploited list
const KEV_MAX_AGE: i64 = 48 * 3600;

#[derive(Debug, Default)]
pub struct Data {
    pub kev_at: i64,
    pub kev: HashSet<String>,
    pub epss: HashMap<String, f64>,
    /// the scanner's dated record; None when there is none
    pub history: Option<History>,
    /// finding key to (fixed version, package name as written)
    pub fixed: HashMap<String, (String, String)>,
    /// system packages, which are not findings elsewhere in the dashboard
    pub system: Vec<Row>,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub id: String,
    pub advisory: String,
    pub package: String,
    pub version: String,
    pub sev: Sev,
    /// empty: none is listed
    pub fixed: String,
    pub place: String,
    pub kev: Option<bool>,
    pub epss: Option<f64>,
    pub first: String,
    /// the upgrade command to copy; empty when none can be written safely
    pub command: String,
    /// "running", "installed only" or "not known"
    pub in_use: &'static str,
}

fn in_use(run: &str) -> &'static str {
    match run {
        "running" => "running",
        "installed" => "installed only",
        _ => "not known",
    }
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct History {
    pub started: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub package: String,
    pub version: String,
    pub severity: String,
    pub fixed: String,
    pub place: String,
    pub first_seen: String,
    pub last_seen: String,
    pub gone: String,
    pub status: String,
    pub run: String,
}

fn version_ok(v: &str) -> bool {
    let rest = v.strip_prefix('v').unwrap_or(v);
    v.len() <= 100 && rest.starts_with(|c: char| c.is_ascii_digit()) && rest.chars().all(|c| c.is_ascii_alphanumeric() || "._+~:-".contains(c))
}

/// a name part that cannot be read as an option or reach the shell
fn part(s: &str, extra: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphanumeric()) && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// the globally installed npm package that holds the copy, or "" when the package itself was installed
pub fn carrier(place: &str) -> &str {
    let name = place.strip_suffix(" (global)").and_then(|p| p.rsplit_once("/node_modules/")).map_or("", |x| x.1);
    let whole = name.strip_prefix('@').map_or_else(|| part(name, "._-"), |s| s.split_once('/').is_some_and(|(a, b)| part(a, "._-") && part(b, "._-")));
    if whole { name } else { "" }
}

/// the upgrade command, or nothing. The same rules as vorwatch-cvehistory.
pub fn fix_command(eco: &str, name: &str, fixed: &str, tool: &str) -> String {
    let lower = !name.chars().any(|c| c.is_ascii_uppercase());
    let ok = match eco {
        "npm" => lower && name.strip_prefix('@').map_or_else(|| part(name, "._-"), |s| s.split_once('/').is_some_and(|(a, b)| part(a, "._-") && part(b, "._-"))),
        "PyPI" | "RubyGems" => part(name, "._-"),
        "crates.io" => part(name, "_-"),
        "Packagist" => lower && name.split_once('/').is_some_and(|(a, b)| part(a, "_.-") && part(b, "_.-")),
        "Go" => name.split_once('/').is_some_and(|(host, rest)| {
            !host.chars().any(|c| c.is_ascii_uppercase()) && part(host, ".-") && rest.split('/').all(|p| !p.is_empty() && !p.starts_with('.') && p.chars().all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c)))
        }),
        "os" => part(name, "+._-"),
        _ => false,
    };
    if !ok || name.len() > 200 || !version_ok(fixed) {
        return String::new();
    }
    match (eco, tool) {
        ("npm", "global") => format!("npm install -g {name}@{fixed}"),
        ("npm", _) => format!("npm install {name}@{fixed}"),
        ("PyPI", _) => format!("python3 -m pip install \"{name}>={fixed}\""),
        ("crates.io", _) => format!("cargo update -p {name} --precise {fixed}"),
        ("Go", _) => format!("go get {name}@v{}", fixed.trim_start_matches('v')),
        ("RubyGems", _) => format!("bundle update {name} --conservative"),
        ("Packagist", _) => format!("composer require \"{name}:>={fixed}\""),
        ("os", "dnf") => format!("sudo dnf upgrade {name}"),
        ("os", "yum") => format!("sudo yum update {name}"),
        ("os", "zypper") => format!("sudo zypper update {name}"),
        _ => String::new(),
    }
}

fn version_like(v: &str) -> bool {
    v.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit())
}

/// the CVE inside an id such as UBUNTU-CVE-2024-1234, else the id itself
fn cve_of(id: &str) -> &str {
    id.find("CVE-").map_or(id, |i| &id[i..])
}

fn row(id: &str, advisory: &str, package: &str, version: &str, sev: Sev, fixed: &str, place: &str) -> Row {
    Row {
        id: clean(id),
        advisory: clean(advisory),
        package: clean(package),
        version: clean(version),
        sev,
        fixed: clean(fixed),
        place: clean(place),
        kev: None,
        epss: None,
        first: String::new(),
        command: String::new(),
        in_use: "not known",
    }
}

/// kev-cache.txt: "# cached at N", then one id per line
pub fn read_kev(d: &mut Data, text: &str) {
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("# cached at ") {
            d.kev_at = t.trim().parse().unwrap_or(0);
        } else if line.starts_with("CVE-") {
            d.kev.insert(line.trim().to_string());
        }
    }
}

/// epss-cache.json: {"CVE-...": [score or null, time]}
pub fn read_epss(d: &mut Data, text: &str) {
    if let Ok(m) = serde_json::from_str::<HashMap<String, (Option<f64>, f64)>>(text) {
        d.epss = m.into_iter().filter_map(|(k, v)| v.0.filter(|s| (0.0..=1.0).contains(s)).map(|s| (k, s))).collect();
    }
}

/// cve-history.json, written by vorwatch-cvehistory
pub fn read_history(d: &mut Data, text: &str) {
    if let Ok(mut h) = serde_json::from_str::<History>(text) {
        h.started = clean(&h.started);
        for e in &mut h.entries {
            for v in [&mut e.id, &mut e.package, &mut e.version, &mut e.severity, &mut e.fixed, &mut e.place, &mut e.first_seen, &mut e.last_seen, &mut e.gone, &mut e.status, &mut e.run] {
                *v = clean(v);
            }
        }
        d.history = Some(h);
    }
}

/// system-advisories.txt, the FIND lines of an RPM host
pub fn read_advisories(d: &mut Data, text: &str) {
    for line in text.lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() < 8 || p[0] != "FIND" {
            continue;
        }
        let cves: Vec<&str> = p.get(8).map_or(Vec::new(), |c| c.split([',', ' ']).filter(|x| !x.is_empty()).collect());
        let fixed = if version_like(p[6]) { p[6] } else { "" };
        for id in if cves.is_empty() { vec![p[4]] } else { cves } {
            let mut r = row(id, p[4], &format!("os:{}", p[2].to_lowercase()), p[3], Sev::parse(p[5]), fixed, p[7]);
            r.command = fix_command("os", p[2], fixed, p[7]);
            d.system.push(r);
        }
    }
}

/// vuln-cache.txt, a dpkg host: "name version: ID,ID"; no severity or fixed version is saved
pub fn read_os_cache(d: &mut Data, text: &str) {
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((pkg, ids)) = line.split_once(": ") else { continue };
        let Some((name, version)) = pkg.split_once(' ') else { continue };
        for id in ids.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            d.system.push(row(cve_of(id), id, &format!("os:{name}"), version, Sev::Unrated, "", "this server"));
        }
    }
}

fn kev_fresh(d: &Data, now: i64) -> bool {
    d.kev_at > 0 && now - d.kev_at < KEV_MAX_AGE && !d.kev.is_empty()
}

/// what the CVE page knows about one library finding
pub struct Facts {
    /// (CVE id, on the known exploited list, EPSS)
    pub cves: Vec<(String, Option<bool>, Option<f64>)>,
    /// yes if any id is listed; no only if every id is known not to be; else unknown
    pub kev: Option<bool>,
    /// the highest saved score
    pub epss: Option<f64>,
    /// empty: none is listed
    pub fixed: String,
}

/// None for findings that are not libraries
pub fn facts(s: &Snapshot, now: i64, f: &Finding) -> Option<Facts> {
    if f.source != "library" {
        return None;
    }
    let d = &s.cve;
    let fresh = kev_fresh(d, now);
    let ids: BTreeSet<String> = f.advisories.iter().map(|a| clean(cve_of(a))).filter(|a| a.starts_with("CVE-")).collect();
    let cves: Vec<_> = ids.into_iter().map(|id| { let (k, e) = (fresh.then(|| d.kev.contains(&id)), d.epss.get(&id).copied()); (id, k, e) }).collect();
    let kev = if cves.iter().any(|c| c.1 == Some(true)) {
        Some(true)
    } else {
        (!cves.is_empty() && cves.iter().all(|c| c.1 == Some(false))).then_some(false)
    };
    let epss = cves.iter().filter_map(|c| c.2).max_by(f64::total_cmp);
    let fixed = d.fixed.get(&f.key()).map_or(String::new(), |v| clean(&v.0));
    Some(Facts { cves, kev, epss, fixed })
}

/// most urgent first
pub fn rows(s: &Snapshot, now: i64) -> Vec<Row> {
    let d = &s.cve;
    let mut all = d.system.clone();
    for f in s.findings.iter().filter(|f| f.source == "library") {
        let cves: BTreeSet<&str> = f.advisories.iter().map(|a| cve_of(a)).filter(|a| a.starts_with("CVE-")).collect();
        let advisory = f.advisories.first().map_or("", String::as_str);
        let (fixed, name) = d.fixed.get(&f.key()).map_or(("", ""), |v| (v.0.as_str(), v.1.as_str()));
        let holder = carrier(&f.place);
        let command = if f.check == "npm" && !holder.is_empty() {
            if holder.chars().any(|c| c.is_ascii_uppercase()) { String::new() } else { format!("npm install -g {holder}@latest") }
        } else {
            fix_command(&f.check, name, fixed, if f.place.contains("(global)") { "global" } else { "" })
        };
        for id in if cves.is_empty() { vec![advisory] } else { cves.into_iter().collect() } {
            let mut r = row(id, advisory, &f.package, &f.version, f.sev, fixed, &f.place);
            r.command = command.clone();
            all.push(r);
        }
    }
    let fresh = kev_fresh(d, now);
    let mut seen = HashSet::new();
    all.retain(|r| seen.insert((r.id.clone(), r.package.clone(), r.version.clone(), r.place.clone())));
    let firsts: HashMap<(&str, &str, &str, &str), (&str, &str)> = d.history.iter().flat_map(|h| &h.entries).filter(|e| e.status != "gone")
        .map(|e| ((e.id.as_str(), e.package.as_str(), e.version.as_str(), e.place.as_str()), (e.first_seen.as_str(), e.run.as_str()))).collect();
    for r in &mut all {
        // only CVE ids are on either list
        if r.id.starts_with("CVE-") {
            r.kev = fresh.then(|| d.kev.contains(&r.id));
            r.epss = d.epss.get(&r.id).copied();
        }
        let seen = firsts.get(&(r.id.as_str(), r.package.as_str(), r.version.as_str(), r.place.as_str())).copied().unwrap_or(("", ""));
        (r.first, r.in_use) = (seen.0.to_string(), in_use(seen.1));
    }
    all.sort_by(|a, b| {
        (b.kev == Some(true))
            .cmp(&(a.kev == Some(true)))
            .then(a.sev.cmp(&b.sev))
            .then(b.epss.unwrap_or(-1.0).total_cmp(&a.epss.unwrap_or(-1.0)))
            .then_with(|| (&a.package, &a.id).cmp(&(&b.package, &b.id)))
    });
    all
}

pub(crate) fn kev_word(k: Option<bool>) -> &'static str {
    match k {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

pub(crate) fn percent(e: Option<f64>) -> String {
    e.map_or(String::new(), |e| format!("{:.1}%", e * 100.0))
}

const DASH: &str = "<span class=\"dim\">\u{2013}</span>";

fn or_dash(s: &str) -> String {
    if s.is_empty() {
        DASH.into()
    } else {
        esc(s)
    }
}

pub(crate) fn kev_cell(k: Option<bool>) -> &'static str {
    match k {
        Some(true) => "<span class=\"tag tag-exposed\">\u{25B2} EXPLOITED</span>",
        Some(false) => "<span>Not listed</span>",
        None => "<span class=\"dim\">Unknown</span>",
    }
}

fn panel(i: usize, r: &Row) -> String {
    let fix = if r.fixed.is_empty() {
        "No fixed version is recorded. Check the advisory and your package manager.".to_string()
    } else {
        format!("Upgrade <strong>{}</strong> to {} or later, then restart what uses it.", esc(&r.package), esc(&r.fixed))
    };
    let link = if r.advisory.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)) {
        format!("<p class=\"mono sub\">https://osv.dev/vulnerability/{}</p>", esc(&r.advisory))
    } else {
        String::new()
    };
    let exploited = match r.kev {
        Some(true) => "On CISA's Known Exploited Vulnerabilities list: attacks have been seen.",
        Some(false) => "Not on CISA's list. That does not make it safe.",
        None => "Unknown: there is no current list here, or this id has no CVE number.",
    };
    let epss = r.epss.map_or("No score saved. vorwatch cloud on epss, then vorwatch triage, fetches them.".to_string(), |_| format!("{} chance of exploitation in the next 30 days (EPSS).", percent(r.epss)));
    let command = if r.command.is_empty() {
        "<p class=\"sub\">No command is offered: it needs a fixed version, a supported package manager and a plain package name.</p>".to_string()
    } else {
        format!("<h3>What to run</h3><pre class=\"cmd\" id=\"cmd{i}\">{}</pre><p><button type=\"button\" class=\"copy\" data-copy=\"cmd{i}\">Copy</button></p>\
<p class=\"sub\">Vorwatch does not run it. Check it first; run library commands in that project's folder. If another package pulls this one in, upgrade that one instead.</p>", esc(&r.command))
    };
    format!(
        "<div class=\"panel\" id=\"c{i}\"><a class=\"scrim\" href=\"#list\" tabindex=\"-1\" aria-label=\"Close\"></a>\
<section role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"ct{i}\"><div class=\"phead\"><div class=\"row\">{}</div><a class=\"button close\" href=\"#list\">Close <kbd>Esc</kbd></a></div>\
<h2 id=\"ct{i}\">{}</h2><p class=\"mono sub\">{} {}</p><h3>How to fix</h3><p class=\"fix\">{fix}</p>\
{command}<h3>Exploitation</h3><p>{exploited}</p><p class=\"sub\">{epss}</p>\
<h3>Details</h3><dl><dt>Advisory</dt><dd class=\"mono\">{}</dd><dt>Found in</dt><dd class=\"mono\">{}</dd><dt>First seen</dt><dd>{}</dd><dt>In use</dt><dd>{}</dd></dl><p class=\"sub\">\"Running\" means a process had it loaded at the last check. \"Not known\" is not \"not running\".</p>{link}</section></div>",
        badge(r.sev),
        esc(&r.id),
        esc(&r.package),
        esc(&r.version),
        esc(&r.advisory),
        esc(&r.place),
        or_dash(&r.first),
        r.in_use,
    )
}

/// for the page only: one kernel source is installed as many packages that share every id, so those are one row.
/// The CSV, SBOM and VEX keep a row for each package
fn grouped(rows: Vec<Row>) -> Vec<Row> {
    let mut at: HashMap<(String, String, String), usize> = HashMap::new();
    let mut out: Vec<(Row, usize)> = Vec::new();
    for r in rows {
        if !r.package.starts_with("os:") {
            out.push((r, 0));
            continue;
        }
        match at.entry((r.id.clone(), r.version.clone(), r.place.clone())) {
            Slot::Occupied(e) => out[*e.get()].1 += 1,
            Slot::Vacant(e) => {
                e.insert(out.len());
                out.push((r, 0));
            }
        }
    }
    out.into_iter()
        .map(|(mut r, more)| {
            if more > 0 {
                let _ = write!(r.package, " (+{more} more from the same version)");
            }
            r
        })
        .collect()
}

pub fn page(c: &Ctx) -> String {
    let all = grouped(rows(c.s, c.now));
    let mut o = String::new();
    let mut panels = String::new();
    render::notices(c.s, &mut o, false);
    if all.is_empty() {
        o.push_str("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>No CVEs listed</h3><p>No package results here name one. See Coverage for what was not checked.</p></div>");
    } else {
        let ids: HashSet<&str> = all.iter().map(|r| r.id.as_str()).collect();
        let kev: HashSet<&str> = all.iter().filter(|r| r.kev == Some(true)).map(|r| r.id.as_str()).collect();
        let known = all.iter().any(|r| r.kev.is_some());
        let fixable = all.iter().filter(|r| !r.fixed.is_empty()).count();
        let _ = write!(
            o,
            "<div class=\"stats cvestats\"><div class=\"card stat\"><h2>Distinct ids</h2><span class=\"num\">{}</span></div>\
<div class=\"card stat\"><h2>Known exploited</h2><span class=\"num\">{}</span><p class=\"sub\">{}</p></div>\
<div class=\"card stat\"><h2>With a fixed version</h2><span class=\"num\">{fixable}</span><p class=\"sub\">of {} rows</p></div></div>",
            ids.len(),
            if known { kev.len().to_string() } else { "\u{2013}".into() },
            if known { "On CISA's list." } else { "No current CISA list here." },
            all.len()
        );
        o.push_str("<div class=\"filters\" data-filters><input type=\"search\" id=\"q\" placeholder=\"Search CVE, package, path  ( / )\" aria-label=\"Search CVEs\" autocomplete=\"off\">\
<select id=\"sev\" aria-label=\"Severity\"><option value=\"\">All severities</option>");
        for sev in Sev::ALL {
            let _ = write!(o, "<option value=\"{}\">{}</option>", sev.label(), sev.label().to_ascii_lowercase());
        }
        o.push_str("</select><select id=\"kev\" aria-label=\"Known exploited\"><option value=\"\">Exploited or not</option><option value=\"yes\">Known exploited</option><option value=\"no\">Not listed</option><option value=\"unknown\">Unknown</option></select>\
<select id=\"fix\" aria-label=\"Fix\"><option value=\"\">Any fix state</option><option value=\"yes\">Fixed version listed</option><option value=\"no\">No fixed version</option></select>\
<select id=\"use\" aria-label=\"In use\"><option value=\"\">Any use</option><option value=\"running\">Running</option><option value=\"installed only\">Installed only</option><option value=\"not known\">Use not known</option></select>");
        if c.may("GET", "/cves.csv") {
            // VEX is made from the history; without one the link only fails
            if !c.demo && c.s.cve.history.is_some() {
                o.push_str("<a class=\"button\" href=\"/openvex.json\" download>OpenVEX</a><a class=\"button\" href=\"/cyclonedx-vex.json\" download>CycloneDX VEX</a>");
            }
            o.push_str("<a class=\"button\" href=\"/cves.csv\" download>Export CSV</a><a class=\"button\" href=\"/cve-history.csv\" download>History CSV</a><a class=\"button\" href=\"/cve-history.json\" download>History JSON</a>");
        }
        o.push_str("</div>");
        let _ = write!(o, "<p class=\"sub\" id=\"shown\" data-noun=\"rows\" aria-live=\"polite\">{} rows</p>", all.len().min(SHOWN));
        if all.len() > SHOWN {
            let _ = write!(o, "<p class=\"sub\">The {SHOWN} most urgent of {} rows are drawn here. The CSV has all of them.</p>", all.len());
        }
        o.push_str("<div class=\"card table cves\" id=\"list\"><table><thead><tr>");
        for h in ["CVE", "Package", "Severity", "Known exploited", "EPSS", "Fixed in", "First seen", "In use"] {
            let _ = write!(o, "<th aria-sort=\"none\"><button type=\"button\" class=\"sort\">{h}</button></th>");
        }
        o.push_str("</tr></thead><tbody>");
        for (i, r) in all.iter().take(SHOWN).enumerate() {
            let search = format!("{} {} {} {} {}", r.id, r.advisory, r.package, r.version, r.place).to_lowercase();
            let _ = write!(
                o,
                "<tr data-use=\"{}\" data-sev=\"{}\" data-kev=\"{}\" data-fix=\"{}\" data-text=\"{}\"><td class=\"c-id mono\"><a href=\"#c{i}\">{}</a></td>\
<td class=\"c-pkg\" data-v=\"{}\">{}<span class=\"impact mono\">{}</span></td><td class=\"c-sev\" data-v=\"{}\">{}</td><td data-v=\"{}\">{}</td>\
<td data-label=\"EPSS\" data-v=\"{}\">{}</td><td data-label=\"Fixed in\" data-v=\"{}\">{}</td><td data-label=\"First seen\" data-v=\"{}\">{}</td><td data-label=\"In use\">{}</td></tr>",
                r.in_use,
                r.sev.label(),
                kev_word(r.kev),
                if r.fixed.is_empty() { "no" } else { "yes" },
                esc(&search),
                esc(&r.id),
                esc(&r.package),
                esc(&r.package),
                esc(&r.version),
                5 - r.sev as u8,
                badge(r.sev),
                match r.kev { Some(true) => "2", Some(false) => "1", None => "" },
                kev_cell(r.kev),
                r.epss.map_or(String::new(), |e| e.to_string()),
                or_dash(&percent(r.epss)),
                esc(&r.fixed),
                or_dash(&r.fixed),
                esc(&r.first),
                or_dash(&r.first),
                r.in_use,
            );
            panels.push_str(&panel(i, r));
        }
        o.push_str("</tbody></table></div><div class=\"empty\" id=\"nomatch\" hidden><span aria-hidden=\"true\">\u{25CB}</span><h3>Nothing matches these filters</h3><p>Rows are hidden, not gone.</p><button type=\"button\" id=\"reset\">Clear filters</button></div>");
    }
    render::shell(c, "/cves", "CVEs", "Published vulnerabilities in installed packages. Select a column to sort, a row for the detail.", &o, &panels)
}

pub fn csv(s: &Snapshot, now: i64) -> String {
    let mut o = String::from("cve,advisory,package,version,severity,known_exploited,epss,fixed_version,first_seen,found_in,command,in_use\r\n");
    for r in rows(s, now) {
        let epss = r.epss.map_or(String::new(), |e| e.to_string());
        let line = [&r.id, &r.advisory, &r.package, &r.version, r.sev.label(), kev_word(r.kev), &epss, &r.fixed, &r.first, &r.place, &r.command, r.in_use].map(cell);
        o.push_str(&line.join(","));
        o.push_str("\r\n");
    }
    o
}

/// found-and-gone history as CSV or JSON; an empty list when the scanner has not recorded any
pub fn history_export(s: &Snapshot, json: bool) -> String {
    let empty = History::default();
    let h = s.cve.history.as_ref().unwrap_or(&empty);
    if json {
        let entries: Vec<_> = h.entries.iter().map(|e| serde_json::json!({"first_seen": e.first_seen, "last_seen": e.last_seen, "gone": e.gone,
            "status": e.status, "cve": e.id, "package": e.package, "version": e.version, "severity": e.severity, "fixed_version": e.fixed, "found_in": e.place, "in_use": in_use(&e.run)})).collect();
        return serde_json::json!({"history_started": h.started, "entries": entries}).to_string();
    }
    let mut o = String::from("first_seen,last_seen,gone,status,cve,package,version,severity,fixed_version,found_in,in_use\r\n");
    for e in &h.entries {
        let line = [&e.first_seen, &e.last_seen, &e.gone, &e.status, &e.id, &e.package, &e.version, &e.severity, &e.fixed, &e.place].map(|v| cell(v));
        let line = [line.join(","), cell(in_use(&e.run))];
        o.push_str(&line.join(","));
        o.push_str("\r\n");
    }
    o
}

/// the VEX documents are made by the installed helper, so the rules live in one place
pub fn vex(dir: &std::path::Path, kind: &str) -> Result<String, String> {
    let bin = std::env::var_os("VORWATCH_CVEHISTORY_BIN").unwrap_or_else(|| "/usr/local/bin/vorwatch-cvehistory".into());
    let out = std::process::Command::new("python3").arg("-I").arg(bin).arg("vex").arg(dir).arg(kind).output().map_err(|_| "python3 could not be started".to_string())?;
    let body = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() || !body.starts_with('{') {
        return Err("no VEX document: there is no CVE history yet, or the vorwatch-cvehistory helper is missing".into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::demo;

    #[test]
    fn lists_are_joined_and_unknown_stays_unknown() {
        let s = demo();
        let now = s.scanned_at;
        let r = rows(&s, now);
        let top = &r[0];
        assert_eq!((top.id.as_str(), top.kev, top.fixed.as_str()), ("CVE-2099-0001", Some(true), "1.2.9"));
        assert!(top.epss.is_some() && !top.first.is_empty());
        assert!(r.iter().any(|r| r.package.starts_with("os:") && r.sev == Sev::Unrated));
        assert!(r.iter().any(|r| r.id.starts_with("GHSA-") && r.kev.is_none()));
        assert_eq!(top.command, "npm install example-parser@1.2.9");
        assert!(history_export(&s, false).contains("\"gone\"") && history_export(&s, true).contains("history_started"));
        // an old list marks nothing either way
        assert!(rows(&s, now + 10 * 86400).iter().all(|r| r.kev.is_none()));
    }

    /// the same list as tests/test_cvehistory.py
    #[test]
    fn fix_commands_cannot_be_injected() {
        for (a, want) in [
            (["npm", "@scope/a", "1.2.3", ""], "npm install @scope/a@1.2.3"),
            (["npm", "tar", "7.5.24", "global"], "npm install -g tar@7.5.24"),
            (["PyPI", "Django", "4.2.1", ""], "python3 -m pip install \"Django>=4.2.1\""),
            (["Go", "github.com/Masterminds/semver", "v3.2.1", ""], "go get github.com/Masterminds/semver@v3.2.1"),
            (["os", "openssl", "3.0.2", "dnf"], "sudo dnf upgrade openssl"),
            (["os", "openssl", "3.0.2", "trivy"], ""),
            (["npm", "a;id", "1.0.0", ""], ""),
            (["npm", "$(id)", "1.0.0", ""], ""),
            (["npm", "--registry=x", "1.0.0", ""], ""),
            (["npm", "a", "1.0.0 && id", ""], ""),
            (["npm", "a", "-", ""], ""),
            (["npm", "a\nid", "1.0.0", ""], ""),
            (["PyPI", "a\"b", "1.0", ""], ""),
            (["Maven", "g:a", "1.0", ""], ""),
        ] {
            assert_eq!(fix_command(a[0], a[1], a[2], a[3]), want, "{a:?}");
        }
    }

    #[test]
    fn page_and_csv_escape() {
        let mut s = demo();
        let bad = "<script>\"'";
        for r in &mut s.cve.system {
            (r.id, r.advisory, r.package, r.version, r.fixed, r.place) = (bad.into(), bad.into(), bad.into(), bad.into(), bad.into(), bad.into());
        }
        s.cve.system.push(row("=1+1", "a", "p", "1", Sev::Low, "", "x"));
        let c = Ctx { s: &s, now: s.scanned_at, demo: true, host: "h", channels: &[], user: None };
        let html = page(&c);
        assert!(!html.contains("<script>\"") && !html.contains("style=\"") && html.contains("&lt;script&gt;"));
        assert!(!csv(&s, s.scanned_at).contains("\"=1+1"));
    }
}
