//! The licence report and SBOM that `vorwatch sbom` saved in the data folder. Only read; nothing is scanned here.

use crate::data::clean;
use crate::render::{self, esc, Ctx};
use std::collections::HashMap;
use std::fmt::Write;
use std::io::Read;
use std::path::Path;

pub const NO_SBOM: &str = "There is no readable SBOM in the data folder (up to 16 MB). Run: vorwatch sbom --out DATAFOLDER/sbom.cdx.json";

/// a regular file of at most `limit` bytes; a link is not followed
fn read(dir: Option<&Path>, name: &str, limit: u64) -> Option<(String, i64)> {
    let path = dir?.join(name);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let at = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    let mut text = String::new();
    std::fs::File::open(&path).ok()?.take(limit).read_to_string(&mut text).ok()?;
    Some((text, at))
}

/// the saved file, only if it says it is CycloneDX
pub fn cyclonedx(dir: Option<&Path>) -> Option<String> {
    let (text, _) = read(dir, "sbom.cdx.json", 16 << 20)?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    (v["bomFormat"] == "CycloneDX").then_some(text)
}

struct Licence {
    name: String,
    count: u32,
    /// "strong copyleft", "weak copyleft", "unknown" or ""
    mark: &'static str,
    /// the packages the report names, for marked licences only
    packages: Vec<String>,
}

/// the text `vorwatch sbom` writes: a header, "  %5d  licence  [mark]", then indented package names
fn parse(text: &str) -> Option<Vec<Licence>> {
    let mut lines = text.lines();
    if !lines.next()?.starts_with("Licence report:") {
        return None;
    }
    let mut out: Vec<Licence> = Vec::new();
    for line in lines {
        if let Some(package) = line.strip_prefix("           ") {
            if let Some(l) = out.last_mut() {
                l.packages.push(package.to_string());
            }
        } else if let Some((n, rest)) = line.trim_start().split_once("  ") {
            let Ok(count) = n.parse() else { continue };
            let (name, mark) = [("  [check: strong copyleft]", "strong copyleft"), ("  [note: weak copyleft]", "weak copyleft"), ("  [check: unknown]", "unknown")]
                .into_iter().find_map(|(tail, mark)| rest.strip_suffix(tail).map(|n| (n, mark))).unwrap_or((rest, ""));
            out.push(Licence { name: name.to_string(), count, mark, packages: Vec::new() });
        }
    }
    Some(out)
}

pub fn page(c: &Ctx, dir: Option<&Path>) -> String {
    let mut o = String::new();
    let saved = read(dir, "licences.txt", 4 << 20).and_then(|(t, at)| parse(&t).map(|l| (l, at)));
    match saved {
        None => o.push_str("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>Licences not checked</h3><p>There is no readable licences.txt in the data folder. Run <code>vorwatch sbom --out DATAFOLDER/sbom.cdx.json</code>, which writes it beside the SBOM.</p></div>"),
        Some((list, at)) => {
            let days = (c.now - at).max(0) / 86400;
            let _ = write!(o, "<p class=\"sub\">Written {} ({days} {} old). It shows what was installed then. Not legal advice.</p>", render::when(at), if days == 1 { "day" } else { "days" });
            o.push_str("<section class=\"card\"><ul class=\"list\">");
            for l in list {
                let tag = if l.mark.is_empty() { String::new() } else { format!(" <span class=\"tag\">{}</span>", l.mark.to_uppercase()) };
                let _ = write!(o, "<li><strong>{}</strong>{tag}<span class=\"sub\">{} {}</span>", esc(&l.name), l.count, if l.count == 1 { "package" } else { "packages" });
                if !l.packages.is_empty() {
                    let _ = write!(o, "<span class=\"sub mono\">{}</span>", esc(&l.packages.join(", ")));
                }
                o.push_str("</li>");
            }
            o.push_str("</ul></section>");
        }
    }
    render::shell(c, "/licences", "Licences", "Licences of installed packages, as vorwatch sbom last saved them.", &o, "")
}

/// rows on one page of the inventory
const PAGE: usize = 200;

#[derive(PartialEq)]
struct Component {
    name: String,
    version: String,
    /// the purl type, such as npm or deb
    kind: String,
}

fn inventory(text: &str) -> Vec<Component> {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let mut out: Vec<Component> = v["components"].as_array().into_iter().flatten().filter_map(|c| {
        let word = |key: &str| clean(c[key].as_str().unwrap_or(""));
        let name = word("name");
        let kind = word("purl").strip_prefix("pkg:").and_then(|p| p.split('/').next()).unwrap_or("").to_string();
        (!name.is_empty()).then(|| Component { name, version: word("version"), kind })
    }).collect();
    out.sort_by_cached_key(|c| (c.name.to_lowercase(), c.version.clone(), c.kind.clone()));
    out
}

/// one spelling for a package, from either side
fn matching(kind: &str, name: &str, version: &str) -> (String, String, String) {
    let mut name = name.to_lowercase();
    if kind == "pypi" {
        name = name.replace(['_', '.'], "-");
    }
    (kind.to_string(), name, version.to_string())
}

/// (purl type, name, version) of a CVE row, whose package is "ecosystem:name"
fn row_key(package: &str, version: &str) -> (String, String, String) {
    let (eco, name) = package.split_once(':').unwrap_or(("", package));
    let kind = match eco {
        "PyPI" => "pypi",
        "Go" => "golang",
        "crates.io" => "cargo",
        "Packagist" => "composer",
        "RubyGems" => "gem",
        "SwiftURL" => "swift",
        "ConanCenter" => "conan",
        "os" => "os",
        other => return matching(&other.to_lowercase(), name, version),
    };
    matching(kind, name, version)
}

pub fn components(c: &Ctx, dir: Option<&Path>, url: &str) -> String {
    let query = url.split_once('?').map_or("", |x| x.1.split('#').next().unwrap_or(""));
    let wanted = crate::server::field(query, "q");
    let mut o = String::new();
    match cyclonedx(dir).and_then(|t| read(dir, "sbom.cdx.json", 16 << 20).map(|(_, at)| (inventory(&t), at))) {
        None => o.push_str("<div class=\"empty\"><span aria-hidden=\"true\">\u{25CB}</span><h3>Components not checked</h3><p>There is no readable SBOM in the data folder. Run <code>vorwatch sbom --out DATAFOLDER/sbom.cdx.json</code>.</p></div>"),
        Some((all, at)) => {
            let mut cves: HashMap<(String, String, String), Vec<(usize, String)>> = HashMap::new();
            // the row number is the panel on the CVE page
            for (i, r) in crate::cve::rows(c.s, c.now).iter().enumerate() {
                let list = cves.entry(row_key(&r.package, &r.version)).or_default();
                if !list.iter().any(|x| x.1 == r.id) {
                    list.push((i, r.id.clone()));
                }
            }
            let needle = wanted.to_lowercase();
            let found: Vec<&Component> = all.iter().filter(|x| needle.is_empty() || format!("{} {} {}", x.name, x.version, x.kind).to_lowercase().contains(&needle)).collect();
            let pages = found.len().div_ceil(PAGE).max(1);
            let page = crate::server::field(query, "page").parse::<usize>().unwrap_or(1).clamp(1, pages);
            let days = (c.now - at).max(0) / 86400;
            let _ = write!(o, "<p class=\"sub\">Written {} ({days} {} old). It shows what was installed then.</p>\
<form class=\"filters\" method=\"get\" action=\"/components\"><input type=\"search\" name=\"q\" value=\"{}\" placeholder=\"Search every package\" aria-label=\"Search components\" autocomplete=\"off\"><button type=\"submit\">Search</button></form>\
<p class=\"sub\">{} of {} components, page {page} of {pages}", render::when(at), if days == 1 { "day" } else { "days" }, esc(&wanted), found.len(), all.len());
            let encoded: String = wanted.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
            for (n, label) in [(page - 1, "Previous"), (page + 1, "Next")] {
                if (1..=pages).contains(&n) && n != page {
                    let _ = write!(o, " <a class=\"button\" href=\"/components?q={encoded}&amp;page={n}\">{label}</a>");
                }
            }
            o.push_str("</p><section class=\"card\"><ul class=\"list\">");
            for x in found.iter().skip((page - 1) * PAGE).take(PAGE) {
                let _ = write!(o, "<li><strong>{}</strong> <span class=\"mono\">{}</span> <span class=\"tag\">{}</span>", esc(&x.name), esc(&x.version), esc(&x.kind));
                // system packages are cached without their distribution family
                let kind = if matches!(x.kind.as_str(), "deb" | "apk" | "rpm") { "os" } else { &x.kind };
                let mut name = x.name.clone();
                if kind == "maven" && !name.contains(':') {
                    name = name.replacen('/', ":", 1);
                }
                if let Some(list) = cves.get(&matching(kind, &name, &x.version)) {
                    o.push_str("<span class=\"sub mono\">");
                    for (i, id) in list {
                        // the CVE page draws the first 1500 rows
                        let to = if *i < 1500 { format!("#c{i}") } else { String::new() };
                        let _ = write!(o, "<a href=\"/cves{to}\">{}</a> ", esc(id));
                    }
                    o.push_str("</span>");
                }
                o.push_str("</li>");
            }
            o.push_str("</ul></section><p class=\"sub\">A package with no CVE beside it was not necessarily checked. See Coverage.</p>");
        }
    }
    render::shell(c, "/components", "Components", "Every package in the saved SBOM, vulnerable or not.", &o, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_files_are_read_escaped_and_absence_is_not_clean() {
        let dir = std::env::temp_dir().join(format!("vw-ui-sbom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let s = crate::data::Snapshot::default();
        let c = Ctx { s: &s, now: crate::server::now(), demo: false, host: "h", channels: &[], user: None };
        assert!(page(&c, Some(&dir)).contains("Licences not checked"));
        assert!(cyclonedx(Some(&dir)).is_none());
        // the layout bin/vorwatch-sbom writes
        std::fs::write(dir.join("licences.txt"), "Licence report: 3 package(s), 3 licence(s). Not legal advice.\n      1  GPL-3.0  [check: strong copyleft]\n           <b>pkg 1.0\n      1  MIT\n      1  unknown  [check: unknown]\n           x 2\n").unwrap();
        let p = page(&c, Some(&dir));
        assert!(p.contains("STRONG COPYLEFT") && p.contains("&lt;b&gt;pkg 1.0") && p.contains("UNKNOWN") && p.contains("0 days old"), "{p}");
        std::fs::write(dir.join("sbom.cdx.json"), "{\"x\":1}").unwrap();
        assert!(cyclonedx(Some(&dir)).is_none());
        std::fs::write(dir.join("sbom.cdx.json"), "{\"bomFormat\":\"CycloneDX\"}").unwrap();
        assert!(cyclonedx(Some(&dir)).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn inventory_is_searched_paged_and_linked_to_cves() {
        let dir = std::env::temp_dir().join(format!("vw-ui-inv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = crate::data::Snapshot::default();
        crate::cve::read_os_cache(&mut s.cve, "zlib 1.2: CVE-2024-1\n");
        let c = Ctx { s: &s, now: crate::server::now(), demo: false, host: "h", channels: &[], user: None };
        assert!(components(&c, Some(&dir), "/components").contains("Components not checked"));
        let mut list: Vec<String> = (0..201).map(|i| format!("{{\"name\":\"p{i:03}\",\"version\":\"1\",\"purl\":\"pkg:npm/p@1\"}}")).collect();
        list.push("{\"name\":\"zlib\",\"version\":\"1.2\",\"purl\":\"pkg:deb/debian/zlib@1.2\"}".into());
        list.push("{\"name\":\"<x>\",\"version\":\"1\"}".into());
        std::fs::write(dir.join("sbom.cdx.json"), format!("{{\"bomFormat\":\"CycloneDX\",\"components\":[{}]}}", list.join(","))).unwrap();
        let first = components(&c, Some(&dir), "/components");
        assert!(first.contains("203 of 203") && first.contains("page=2") && first.contains("&lt;x&gt;") && !first.contains("<x>"));
        let found = components(&c, Some(&dir), "/components?q=zlib");
        assert!(found.contains("1 of 203") && found.contains("href=\"/cves#c0\">CVE-2024-1<"), "{found}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
