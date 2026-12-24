'use strict';
// Shows Vorwatch SARIF findings in the Problems panel. It only reads files: nothing is run or sent.
// A SARIF file is untrusted input, so paths that leave the workspace folder are dropped.
const path = require('path');
const vscode = require('vscode');

const MAX_BYTES = 8 * 1024 * 1024;
const MAX_RESULTS = 5000;

/** [{file, line, message, level, rule}] from SARIF text; only Vorwatch runs, only paths under root */
function parse(text, root) {
  const out = [];
  let dropped = 0;
  const data = JSON.parse(text);
  for (const run of Array.isArray(data.runs) ? data.runs : []) {
    if (!run || !run.tool || !run.tool.driver || run.tool.driver.name !== 'Vorwatch') continue;
    for (const r of Array.isArray(run.results) ? run.results : []) {
      if (out.length >= MAX_RESULTS) return { findings: out, dropped: dropped + 1, incomplete: true };
      const place = r && r.locations && r.locations[0] && r.locations[0].physicalLocation;
      const uri = place && place.artifactLocation && place.artifactLocation.uri;
      if (typeof uri !== 'string' || /^[a-z][a-z0-9+.-]+:/i.test(uri)) { dropped++; continue; }
      let name;
      try { name = decodeURIComponent(uri); } catch (e) { name = uri; }
      const file = path.resolve(root, name);
      const rel = path.relative(root, file);
      if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) { dropped++; continue; }
      const line = place.region && Number.isInteger(place.region.startLine) ? Math.max(1, place.region.startLine) : 1;
      out.push({ file, line, rule: String(r.ruleId || 'vorwatch'), level: r.level,
        message: String((r.message && r.message.text) || 'finding').slice(0, 1000) });
    }
  }
  const incomplete = (data.runs || []).some(x => x && (x.invocations || []).some(i => i.executionSuccessful === false));
  return { findings: out, dropped, incomplete };
}

async function load(collection, status) {
  const glob = vscode.workspace.getConfiguration('vorwatch').get('sarifGlob', '**/*.sarif');
  const byFile = new Map();
  const seen = new Set();
  let problems = 0, incomplete = false;
  for (const uri of await vscode.workspace.findFiles(glob, '**/{node_modules,.git}/**', 50)) {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) continue;
    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if (stat.size > MAX_BYTES) { problems++; continue; }
      const text = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
      const got = parse(text.replace(/^\uFEFF/, ''), folder.uri.fsPath);
      incomplete = incomplete || got.incomplete;
      for (const f of got.findings) {
        const key = [f.file, f.line, f.rule, f.message].join('\0');
        if (seen.has(key)) continue;
        seen.add(key);
        const severity = f.level === 'error' ? vscode.DiagnosticSeverity.Error
          : f.level === 'warning' ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
        const d = new vscode.Diagnostic(new vscode.Range(f.line - 1, 0, f.line - 1, 1000), f.message, severity);
        d.source = 'Vorwatch';
        d.code = f.rule;
        if (!byFile.has(f.file)) byFile.set(f.file, []);
        byFile.get(f.file).push(d);
      }
    } catch (e) {
      problems++;
    }
  }
  collection.clear();
  for (const [file, list] of byFile) collection.set(vscode.Uri.file(file), list);
  // an unreadable or partial scan must not look like a clean one
  status.text = `Vorwatch: ${seen.size}${problems || incomplete ? ' (incomplete)' : ''}`;
  status.tooltip = problems ? `${problems} SARIF file(s) could not be read` : incomplete ? 'The scan reported parts it could not check' : 'Findings from SARIF files';
  if (seen.size || problems || incomplete) status.show(); else status.hide();
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection('vorwatch');
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  const watcher = vscode.workspace.createFileSystemWatcher('**/*.sarif');
  let timer;
  const reload = () => { clearTimeout(timer); timer = setTimeout(() => load(collection, status), 300); };
  context.subscriptions.push(collection, status, watcher,
    watcher.onDidCreate(reload), watcher.onDidChange(reload), watcher.onDidDelete(reload),
    vscode.workspace.onDidChangeConfiguration(e => { if (e.affectsConfiguration('vorwatch')) reload(); }),
    vscode.commands.registerCommand('vorwatch.reload', () => load(collection, status)),
    vscode.commands.registerCommand('vorwatch.clear', () => { collection.clear(); status.hide(); }),
    { dispose: () => clearTimeout(timer) });
  return load(collection, status);
}

module.exports = { activate, deactivate() {}, parse };
