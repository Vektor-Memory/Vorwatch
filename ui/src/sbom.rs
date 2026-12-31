//! The licence report and SBOM that `vorwatch sbom` saved in the data folder. Only read; nothing is scanned here.

use crate::render::{self, esc, Ctx};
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
}
