'use strict';
// Shows Vorwatch SARIF findings in the Problems panel and inline.
// It reads files. Only the "Scan workspace" command runs anything, and only in a trusted workspace.
// A SARIF file is untrusted input, so paths that leave the workspace folder are dropped.
const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vscode = require('vscode');

const MAX_BYTES = 8 * 1024 * 1024;
const MAX_RESULTS = 5000;

const local = new Map();   // workspace folder -> SARIF text of the last local run
const partial = new Set(); // workspace folders whose last local run ended with an error
let shown = new Map();     // file -> diagnostics, for the inline notes
let inline;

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
  const ran = (data.runs || []).some(x => x && x.tool && x.tool.driver && x.tool.driver.name === 'Vorwatch');
  return { findings: out, dropped, incomplete, ran };
}

function decorate() {
  if (!inline) return;
  const on = vscode.workspace.getConfiguration('vorwatch').get('inline', true);
  for (const editor of vscode.window.visibleTextEditors || []) {
    const lines = new Map();
    for (const d of (on && shown.get(editor.document.uri.fsPath)) || []) {
      const n = d.range.start.line;
      if (n >= editor.document.lineCount) continue;
      if (!lines.has(n)) lines.set(n, []);
      lines.get(n).push(d);
    }
    editor.setDecorations(inline, [...lines].map(([n, list]) => {
      const first = list.reduce((a, b) => (b.severity < a.severity ? b : a));
      const text = first.message.replace(/\s+/g, ' ').slice(0, 120) + (list.length > 1 ? ` (+${list.length - 1} more)` : '');
      const end = editor.document.lineAt(n).range.end;
      return { range: new vscode.Range(end, end), renderOptions: { after: { contentText: `  Vorwatch: ${text}` } } };
    }));
  }
}

/** Runs vorwatch-ci on one folder and returns the SARIF text. No shell, no network options. */
function run(folder) {
  const config = vscode.workspace.getConfiguration('vorwatch');
  const ci = config.get('ciPath', '');
  if (!ci || !path.isAbsolute(ci)) return Promise.reject(new Error('set "vorwatch.ciPath" to the full path of vorwatch-ci'));
  const python = config.get('pythonPath', '') || (process.platform === 'win32' ? 'python' : 'python3');
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'vorwatch-'));
  return new Promise((resolve, reject) => {
    // cwd is the empty output folder, so nothing in the workspace can stand in for the interpreter
    childProcess.execFile(python, [ci, folder, '--out', out, '--fail-on', 'NONE'],
      { cwd: out, timeout: 15 * 60 * 1000, maxBuffer: MAX_BYTES, windowsHide: true }, error => {
        try {
          const file = path.join(out, 'vorwatch.sarif');
          if (fs.statSync(file).size > MAX_BYTES) throw new Error('the result file is too large');
          // with --fail-on NONE an error (exit 2 or 3) means something was not checked
          resolve({ text: fs.readFileSync(file, 'utf8'), failed: !!error });
        } catch (e) {
          reject(error || e);
        } finally {
          fs.rmSync(out, { recursive: true, force: true });
        }
      });
  });
}

async function scan(collection, status) {
  if (vscode.workspace.isTrusted !== true) {
    vscode.window.showWarningMessage('Vorwatch: trust this workspace before running a scan.');
    return;
  }
  status.text = 'Vorwatch: scanning';
  status.show();
  let failed;
  for (const folder of vscode.workspace.workspaceFolders || []) {
    try {
      const got = await run(folder.uri.fsPath);
      local.set(folder.uri.fsPath, got.text);
      partial[got.failed ? 'add' : 'delete'](folder.uri.fsPath);
    } catch (e) {
      local.delete(folder.uri.fsPath);
      partial.delete(folder.uri.fsPath);
      failed = e;
    }
  }
  await load(collection, status);
  if (failed) {
    status.text += status.text.endsWith('(incomplete)') ? '' : ' (incomplete)';
    status.show();
    vscode.window.showErrorMessage(`Vorwatch scan failed: ${String(failed.message).slice(0, 300)}`);
  }
}

async function load(collection, status) {
  const glob = vscode.workspace.getConfiguration('vorwatch').get('sarifGlob', '**/*.sarif');
  const byFile = new Map();
  const seen = new Set();
  let problems = 0, incomplete = partial.size > 0, ran = false;
  for (const uri of await vscode.workspace.findFiles(glob, '**/{node_modules,.git}/**', 50)) {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder) continue;
    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if (stat.size > MAX_BYTES) { problems++; continue; }
      const text = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
      const got = parse(text.replace(/^\uFEFF/, ''), folder.uri.fsPath);
      incomplete = incomplete || got.incomplete;
      ran = ran || got.ran;
      add(got.findings);
    } catch (e) {
      problems++;
    }
  }
  for (const [root, text] of local) {
    try {
      const got = parse(text, root);
      incomplete = incomplete || got.incomplete;
      ran = ran || got.ran;
      add(got.findings);
    } catch (e) {
      problems++;
    }
  }
  function add(findings) {
    for (const f of findings) {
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
}
  shown = byFile;
  decorate();
  collection.clear();
  for (const [file, list] of byFile) collection.set(vscode.Uri.file(file), list);
  // an unreadable or partial scan must not look like a clean one
  const clean = ran && !seen.size && !problems && !incomplete;
  status.text = `Vorwatch: ${seen.size}${problems || incomplete ? ' (incomplete)' : clean ? ' (scan clean)' : ''}`;
  status.tooltip = problems ? `${problems} SARIF file(s) could not be read` : incomplete ? 'The scan reported parts it could not check' : 'Findings from SARIF files';
  if (ran || seen.size || problems || incomplete) status.show(); else status.hide();
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection('vorwatch');
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 0);
  const watcher = vscode.workspace.createFileSystemWatcher('**/*.sarif');
  let timer;
  const extra = [];
  if (vscode.window.createTextEditorDecorationType) {
    inline = vscode.window.createTextEditorDecorationType({ after: { color: new vscode.ThemeColor('editorCodeLens.foreground') } });
    extra.push(inline, vscode.window.onDidChangeVisibleTextEditors(decorate));
  }
  const reload = () => { clearTimeout(timer); timer = setTimeout(() => load(collection, status), 300); };
  context.subscriptions.push(collection, status, watcher,
    watcher.onDidCreate(reload), watcher.onDidChange(reload), watcher.onDidDelete(reload),
    vscode.workspace.onDidChangeConfiguration(e => { if (e.affectsConfiguration('vorwatch')) reload(); }),
    vscode.commands.registerCommand('vorwatch.reload', () => load(collection, status)),
    vscode.commands.registerCommand('vorwatch.scan', () => scan(collection, status)),
    vscode.commands.registerCommand('vorwatch.clear', () => { local.clear(); partial.clear(); shown = new Map(); decorate(); collection.clear(); status.hide(); }),
    ...extra,
    { dispose: () => clearTimeout(timer) });
  return load(collection, status);
}

module.exports = { activate, deactivate() {}, parse };
