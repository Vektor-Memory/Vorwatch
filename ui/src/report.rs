//! The evidence report: one model, rendered as plain text, Markdown, a printable HTML document and the page preview.
//! Every string in the model is treated as untrusted when it is rendered.

use crate::data::{Sev, Snapshot};
use crate::render::{esc, exposure, when};
use std::fmt::Write;

pub enum Block {
    Title(String),
    H2(&'static str),
    H3(String),
    P(String),
    /// numbered when true
    List(bool, Vec<String>),
    /// the first row is the head
    Table(Vec<Vec<String>>),
    Fields(Vec<(&'static str, String)>),
}
use Block::*;

const LIMITS: [&str; 3] = [
    "This report is not a certification, an audit or a penetration test.",
    "A finding is a report, not proof. Reachable means an address answered, not that a weakness was used.",
    "No finding does not mean there is no weakness. Only what is described here was looked at.",
];

fn row(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|c| c.to_string()).collect()
}

fn or<'a>(s: &'a str, other: &'a str) -> &'a str {
    if s.is_empty() { other } else { s }
}

pub fn model(s: &Snapshot, host: &str, now: i64, demo: bool) -> Vec<Block> {
    let count = |v: Sev| s.findings.iter().filter(|f| f.sev == v).count();
    let urgent = count(Sev::Critical) + count(Sev::High);
    let reached = s.findings.iter().filter(|f| matches!(f.exposure.as_str(), "served" | "public")).count();
    let mut o = vec![Title(format!("Vorwatch evidence report{}", if demo { " (sample data, not a real server)" } else { "" }))];
    o.push(P(format!("Server: {host}. Report made {}. Last application scan: {}. Scope: the data Vorwatch holds for this server; nothing else was looked at.", when(now), when(s.scanned_at))));
    o.push(P(LIMITS[0].into()));

    o.push(H2("Summary"));
    if s.sources.is_empty() {
        o.push(P("No scan data was found, so nothing can be said about this server.".into()));
    } else if s.findings.is_empty() {
        o.push(P("No open findings were reported. This is not proof that the server is secure.".into()));
    } else {
        o.push(P(format!("Vorwatch has {} open finding(s). {urgent} of them are serious (critical or high) and should be dealt with first. Start with the list under Top actions.", s.findings.len())));
        if reached > 0 {
            o.push(P(format!("{reached} finding(s) look reachable from outside, so treat those as urgent.")));
        }
    }
    if !s.not_checked.is_empty() {
        o.push(P("Some things could not be checked (see Not checked), so this picture is incomplete.".into()));
    }

    o.push(H2("Severity"));
    let mut table = vec![row(&["Severity", "Open", "What it means"])];
    for (v, means) in Sev::ALL.into_iter().zip(["Act now", "Act this week", "Plan a fix", "Fix when convenient", "Look and decide"]) {
        table.push(row(&[v.label(), &count(v).to_string(), means]));
    }
    o.push(Table(table));

    let targets = crate::sla::targets();
    let sla = |f: &crate::data::Finding| {
        let t = targets.as_ref()?;
        let today = if demo { s.scanned_at } else { now }.div_euclid(86400);
        Some(crate::sla::state(t, f.sev, crate::render::day_number(&f.first).map(|d| (today - d).max(0))))
    };
    if let Some(t) = &targets {
        o.push(H2("SLA targets"));
        let days: Vec<String> = Sev::ALL.iter().zip(t).filter_map(|(v, d)| d.map(|d| format!("{} {d} days", v.label().to_ascii_lowercase()))).collect();
        o.push(P(format!("Time allowed from first seen: {}. A finding with no date is not counted as within its target.", days.join(", "))));
        let mut table = vec![row(&["State", "Open"])];
        for (key, name) in crate::sla::OPTIONS {
            table.push(row(&[name, &s.findings.iter().filter(|f| sla(f) == Some(key)).count().to_string()]));
        }
        o.push(Table(table));
    }

    o.push(H2("Top actions"));
    let mut actions: Vec<String> = Vec::new();
    for f in &s.findings {
        let line = format!("{} ({}, {})", or(&f.fix, "Look at this finding"), f.sev.label().to_ascii_lowercase(), f.place);
        if actions.len() < 5 && !actions.contains(&line) {
            actions.push(line);
        }
    }
    o.push(if actions.is_empty() { P("Nothing to act on in this data.".into()) } else { List(true, actions) });

    o.push(H2("Findings"));
    for (i, f) in s.findings.iter().take(50).enumerate() {
        let (short, long) = exposure(&f.exposure);
        let mut proof = format!("{short}: {long}");
        if !f.note.is_empty() {
            let _ = write!(proof, "; {}", f.note);
        }
        if !f.tried.is_empty() {
            let _ = write!(proof, "; access logs: {}", f.tried);
        }
        o.push(H3(format!("{}. {}: {}", i + 1, f.sev.label(), f.title)));
        let mut fields = vec![
            ("Where", f.place.clone()),
            ("Check", format!("{} {}", f.source, f.check)),
            ("Why", or(&f.why, "not stated").into()),
            ("How to fix", or(&f.fix, "not stated").into()),
            ("Evidence", proof),
            ("Date", if f.first.is_empty() { format!("in the data read {}", when(now)) } else { format!("first seen {}", f.first) }),
        ];
        if let Some(x) = sla(f) {
            fields.push(("SLA", crate::sla::word(x).into()));
        }
        o.push(Fields(fields));
    }
    if s.findings.is_empty() {
        o.push(P("None.".into()));
    } else if s.findings.len() > 50 {
        o.push(P(format!("The 50 most urgent are listed above. {} more are not listed here: download the findings CSV or JSON for all of them.", s.findings.len() - 50)));
    }

    o.push(H2("Not checked"));
    let mut gaps = s.not_checked.clone();
    let unknown = s.findings.iter().filter(|f| exposure(&f.exposure).0 == "NOT ASSESSED").count();
    if unknown > 0 {
        gaps.push(format!("Reachability was not assessed for {unknown} finding(s)."));
    }
    if gaps.is_empty() {
        gaps.push("No scan errors were recorded. This does not mean everything was looked at.".into());
    }
    o.push(List(false, gaps));

    o.push(H2("Fixes verified"));
    o.push(if s.fixed.is_empty() {
        P("None recorded.".into())
    } else {
        List(false, s.fixed.iter().map(|x| format!("{}: {} (verified {}, first seen {})", x.place, x.what, x.fixed, x.first)).collect())
    });

    o.push(H2("Age and time to fix"));
    let a = crate::trend::ages(s, now);
    let mut table = vec![row(&["Severity", "CVE open age (median)", "CVE time to fix (median)", "Application open age (median)"])];
    for ((v, open, fix), (_, app)) in a.cve.iter().zip(&a.app) {
        table.push(row(&[v.label(), open, fix, app]));
    }
    o.push(Table(table));
    o.push(P(format!("Application time to fix, all severities: {}. {}", a.app_fix, a.window.join(" "))));

    o.push(H2("Accepted risks and set aside"));
    if s.aside.is_empty() {
        o.push(P("None.".into()));
    } else {
        let mut table = vec![row(&["Finding", "Decision", "Reason", "Expires"])];
        for a in &s.aside {
            let by = if a.by.is_empty() { String::new() } else { format!(" by {}", a.by) };
            table.push(vec![format!("{}: {} at {}", a.finding.sev.label(), a.finding.title, a.finding.place), format!("{}{by}", a.state), a.reason.clone(), a.until.clone()]);
        }
        o.push(Table(table));
    }

    o.push(H2("Method and limits"));
    o.push(P("Vorwatch reads files, settings, installed versions and logs on the server and reports what matches its checks. It changes nothing and attacks nothing.".into()));
    o.push(P(format!("Data read: {}.", if s.sources.is_empty() { "none".into() } else { s.sources.join(", ") })));
    o.push(List(false, LIMITS.iter().map(|x| x.to_string()).collect()));

    if !s.alerts.is_empty() {
        o.push(H2("Latest alerts (up to 100, newest first)"));
        o.push(List(false, s.alerts.iter().take(100).map(|a| format!("{} [{}] {}", a.time, a.sev.label(), a.message)).collect()));
    }
    o
}

/// untrusted text inside Markdown: a code span where it could become a link, otherwise every marker escaped
fn md_text(v: &str, label: &str) -> String {
    let low = v.to_ascii_lowercase();
    if matches!(label, "Where" | "Evidence" | "Check") || ["://", "www.", "@", "mailto:"].iter().any(|x| low.contains(x)) {
        // a pipe ends a table cell even inside a code span, and what follows would be live
        return format!("`{}`", if v.is_empty() { "-".into() } else { v.replace('`', "'").replace('|', "\u{00A6}").replace(['\r', '\n'], " ") });
    }
    let mut o = String::new();
    let digits = v.len() - v.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    for (i, c) in v.char_indices() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            _ => {
                let start = i == 0 && matches!(c, '#' | '+' | '-' | '=');
                let number = digits > 0 && i == digits && matches!(c, '.' | ')');
                if start || number || matches!(c, '\\' | '`' | '*' | '_' | '[' | ']' | '|' | '~') {
                    o.push('\\');
                }
                o.push(c);
            }
        }
    }
    o
}

pub fn markdown(blocks: &[Block]) -> String {
    let parts: Vec<String> = blocks
        .iter()
        .map(|b| match b {
            Title(v) => format!("# {}", md_text(v, "")),
            H2(v) => format!("## {v}"),
            H3(v) => format!("### {}", md_text(v, "")),
            P(v) => md_text(v, ""),
            List(n, l) => l.iter().enumerate().map(|(i, x)| format!("{} {}", if *n { format!("{}.", i + 1) } else { "-".into() }, md_text(x, ""))).collect::<Vec<_>>().join("\n"),
            Fields(f) => f.iter().map(|(k, v)| format!("- **{k}:** {}", md_text(v, k))).collect::<Vec<_>>().join("\n"),
            Table(rows) => {
                let mut l: Vec<String> = rows.iter().map(|r| format!("| {} |", r.iter().map(|c| md_text(c, "")).collect::<Vec<_>>().join(" | "))).collect();
                l.insert(1, format!("|{}", " --- |".repeat(rows[0].len())));
                l.join("\n")
            }
        })
        .collect();
    parts.join("\n\n") + "\n"
}

/// lines of at most 78 characters, except where one word is longer
fn wrap(v: &str, first: &str, indent: usize) -> String {
    let mut o = first.to_string();
    let mut width = first.chars().count();
    let mut start = true;
    for word in v.split_whitespace() {
        let n = word.chars().count();
        if !start && width + 1 + n > 78 {
            o.push('\n');
            o.push_str(&" ".repeat(indent));
            width = indent;
        } else if !start {
            o.push(' ');
            width += 1;
        }
        o.push_str(word);
        width += n;
        start = false;
    }
    o
}

fn labelled(label: &str, value: &str) -> String {
    wrap(value, &format!("   {:<11} ", format!("{label}:")), 15)
}

pub fn text(blocks: &[Block]) -> String {
    let under = |v: &str, c: &str| format!("{}\n{}", wrap(&v.to_uppercase(), "", 0), c.repeat(v.chars().count().min(78)));
    let parts: Vec<String> = blocks
        .iter()
        .map(|b| match b {
            Title(v) => under(v, "="),
            H2(v) => format!("\n{}", under(v, "-")),
            H3(v) => wrap(v, "", 3),
            P(v) => wrap(v, "", 0),
            List(n, l) => l
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    let mark = if *n { format!("  {}. ", i + 1) } else { "  - ".into() };
                    wrap(x, &mark, mark.len())
                })
                .collect::<Vec<_>>()
                .join("\n"),
            Fields(f) => f.iter().map(|(k, v)| labelled(k, v)).collect::<Vec<_>>().join("\n"),
            Table(rows) => {
                let widths: Vec<usize> = (0..rows[0].len()).map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0)).collect();
                // a wide table is written row by row so lines stay short
                if widths.iter().sum::<usize>() > 70 {
                    rows[1..].iter().map(|r| rows[0].iter().zip(r).map(|(k, v)| labelled(k, v)).collect::<Vec<_>>().join("\n")).collect::<Vec<_>>().join("\n\n")
                } else {
                    let line = |r: &[String]| format!("  {}", r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect::<Vec<_>>().join("  ").trim_end());
                    let mut l: Vec<String> = rows.iter().map(|r| line(r)).collect();
                    l.insert(1, line(&widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>()));
                    l.join("\n")
                }
            }
        })
        .collect();
    parts.join("\n\n") + "\n"
}

/// the body of the report: used by the downloaded document and by the preview on the page
pub fn fragment(blocks: &[Block]) -> String {
    let mut o = String::new();
    for b in blocks {
        match b {
            Title(v) => {
                let _ = writeln!(o, "<h1>{}</h1>", esc(v));
            }
            H2(v) => {
                let _ = writeln!(o, "<h2>{v}</h2>");
            }
            H3(v) => {
                let _ = writeln!(o, "<h3>{}</h3>", esc(v));
            }
            P(v) => {
                let _ = writeln!(o, "<p>{}</p>", esc(v));
            }
            List(n, l) => {
                let tag = if *n { "ol" } else { "ul" };
                let _ = writeln!(o, "<{tag}>{}</{tag}>", l.iter().map(|x| format!("<li>{}</li>", esc(x))).collect::<String>());
            }
            Fields(f) => {
                let _ = writeln!(o, "<table class=\"fields\">{}</table>", f.iter().map(|(k, v)| format!("<tr><th>{k}</th><td>{}</td></tr>", esc(v))).collect::<String>());
            }
            Table(rows) => {
                o.push_str("<table>");
                for (i, r) in rows.iter().enumerate() {
                    let tag = if i == 0 { "th" } else { "td" };
                    let _ = write!(o, "<tr>{}</tr>", r.iter().map(|c| format!("<{tag}>{}</{tag}>", esc(c))).collect::<String>());
                }
                o.push_str("</table>\n");
            }
        }
    }
    o
}

pub fn html(blocks: &[Block]) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Vorwatch evidence report</title>\n<style>{STYLE}</style></head><body>\n<div class=\"brand\">V&#214;RWATCH</div>\n{}</body></html>\n",
        fragment(blocks)
    )
}

const STYLE: &str = r#"@page{margin:18mm}
body{margin:0 auto;max-width:780px;padding:32px 24px;background:#fff;color:#000;font:11pt/1.5 Inter,"Segoe UI",Arial,sans-serif;overflow-wrap:anywhere}
.brand{letter-spacing:.3em;font-weight:700;font-size:10pt;border-bottom:3px solid #000;padding-bottom:8px}
h1{font-size:22pt;margin:18px 0 8px}
h2{font-size:10pt;letter-spacing:.14em;text-transform:uppercase;border-bottom:1px solid #000;padding-bottom:4px;margin:28px 0 10px;page-break-after:avoid}
h3{font-size:12pt;margin:18px 0 6px;page-break-after:avoid}
table{border-collapse:collapse;width:100%;margin:0 0 10px}
th,td{border:1px solid #999;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#000;color:#fff}
table.fields{page-break-inside:avoid}
table.fields th{width:110px;background:#f2f2f2;color:#000}
pre{white-space:pre-wrap;font:9pt/1.45 Consolas,Menlo,monospace;border:1px solid #999;padding:10px}
li{margin:0 0 4px}
@media print{body{padding:0;max-width:none}th{-webkit-print-color-adjust:exact;print-color-adjust:exact}}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::demo;

    #[test]
    fn every_format_has_every_section_and_says_what_it_is_not() {
        let m = model(&demo(), "demo", 1_798_000_000, true);
        let (t, md, h) = (text(&m), markdown(&m), html(&m));
        for head in ["Summary", "Severity", "Top actions", "Findings", "Not checked", "Fixes verified", "Accepted risks", "Method and limits"] {
            assert!(t.contains(&head.to_uppercase()) && md.contains(&format!("## {head}")) && h.contains(&format!("<h2>{head}")), "{head}");
        }
        for r in [&t, &md, &h].map(|r| r.split_whitespace().collect::<Vec<_>>().join(" ")) {
            assert!(r.contains("not a certification") && r.to_lowercase().contains("sample data") && r.contains("EXPOSED"));
        }
        assert!(t.lines().all(|l| l.chars().count() <= 78 || l.split_whitespace().count() <= 2), "{t}");
    }

    #[test]
    fn a_pipe_cannot_break_out_of_a_table_cell() {
        let md = markdown(&[Block::Table(vec![vec!["Finding".into()], vec!["a@b | <img src=x>".into()]])]);
        assert!(md.contains("| `a@b \u{00A6} <img src=x>` |"), "{md}");
    }

    #[test]
    fn a_long_report_lists_the_top_50() {
        let mut s = demo();
        s.findings = vec![s.findings[0].clone(); 60];
        let t = text(&model(&s, "h", 1_798_000_000, false));
        assert!(t.contains("50. ") && !t.contains("51. ") && t.contains("10 more are not listed"), "{t}");
    }

    #[test]
    fn finding_text_cannot_become_markup() {
        let mut s = demo();
        let bad = "<script>x</script> ![i](http://evil.test) [a](b) | `c`";
        for f in &mut s.findings {
            for v in [&mut f.title, &mut f.place, &mut f.why, &mut f.fix, &mut f.note, &mut f.first, &mut f.check] {
                *v = bad.into();
            }
        }
        s.not_checked.push("# [x](y) <img>".into());
        let m = model(&s, "h<i>", 1_798_000_000, false);
        let h = html(&m);
        assert!(!h.contains("<script") && !h.contains("<img") && !h.contains("h<i>"));
        // outside code spans nothing is live
        let outside: String = markdown(&m).lines().map(|l| l.replace("\\`", "").replace("\\]", "").split('`').step_by(2).collect::<String>() + "\n").collect();
        assert!(!outside.contains("<script") && !outside.contains("<img") && !outside.contains("]("), "{outside}");
    }
}
