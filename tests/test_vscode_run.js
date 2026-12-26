'use strict';
// Local scan and inline notes, against a stand-in for VS Code and for the process call.
const assert = require('assert');
const cp = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Module = require('module');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-run-'));
const commands = {};
const calls = [], notes = [], errors = [];
const status = { text: '', show() {}, hide() {} };
const settings = { ciPath: path.join(root, 'vorwatch-ci') };
const noop = () => ({ dispose() {} });
const editor = { document: { uri: { fsPath: path.join(root, 'a.py') }, lineCount: 5, lineAt: n => ({ range: { end: n } }) },
  setDecorations: (_, list) => notes.splice(0, notes.length, ...list) };
const vscode = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  StatusBarAlignment: { Left: 1 },
  ThemeColor: class {},
  Range: class { constructor(a, b) { this.start = typeof a === 'number' ? { line: a } : a; this.end = b; } },
  Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
  Uri: { file: f => ({ fsPath: f }) },
  languages: { createDiagnosticCollection: () => ({ clear() {}, set() {}, dispose() {} }) },
  window: { createStatusBarItem: () => status, createTextEditorDecorationType: noop, onDidChangeVisibleTextEditors: noop,
    visibleTextEditors: [editor], showWarningMessage: m => errors.push(m), showErrorMessage: m => errors.push(m) },
  commands: { registerCommand: (n, f) => { commands[n] = f; return noop(); } },
  workspace: { isTrusted: false, workspaceFolders: [{ uri: { fsPath: root } }],
    getConfiguration: () => ({ get: (k, d) => (k in settings ? settings[k] : d) }),
    findFiles: async () => [], createFileSystemWatcher: () => ({ onDidCreate: noop, onDidChange: noop, onDidDelete: noop, dispose() {} }),
    onDidChangeConfiguration: noop }
};
let write = true, exit = null, empty = false;
cp.execFile = (file, args, options, done) => {
  calls.push({ file, args, options });
  if (write) {
    const result = level => ({ ruleId: 'r' + level, level, message: { text: level + ' finding' },
      locations: [{ physicalLocation: { artifactLocation: { uri: 'a.py' }, region: { startLine: 2 } } }] });
    fs.writeFileSync(path.join(args[3], 'vorwatch.sarif'), JSON.stringify({ runs: [{ tool: { driver: { name: 'Vorwatch' } },
      results: empty ? [] : [result('note'), result('error')] }] }));
  }
  done(write ? exit : new Error('boom'));
};
const original = Module._load;
Module._load = function (request, ...rest) { return request === 'vscode' ? vscode : original.call(this, request, ...rest); };
const extension = require('../vscode/extension.js');

(async () => {
  await extension.activate({ subscriptions: [] });
  await commands['vorwatch.scan']();
  assert.strictEqual(calls.length, 0);                          // untrusted: nothing runs
  vscode.workspace.isTrusted = true;
  await commands['vorwatch.scan']();
  assert.deepStrictEqual(calls[0].args.slice(0, 2), [settings.ciPath, root]);
  assert(!calls[0].options.shell && !calls[0].args.includes('--online-libs'));
  assert(!fs.existsSync(calls[0].options.cwd));                 // temporary output removed
  assert.strictEqual(status.text, 'Vorwatch: 2');
  assert.deepStrictEqual(notes.map(n => n.renderOptions.after.contentText), ['  Vorwatch: error finding (+1 more)']);
  empty = true;
  await commands['vorwatch.scan']();
  assert.strictEqual(status.text, 'Vorwatch: 0 (scan clean)');
  exit = new Error('exit 3');
  await commands['vorwatch.scan']();
  assert.strictEqual(status.text, 'Vorwatch: 0 (incomplete)');     // never "clean" after a failing exit
  exit = null; empty = false;
  write = false;
  await commands['vorwatch.scan']();
  assert(status.text.endsWith('(incomplete)') && errors.pop().includes('boom'));
  assert.strictEqual(notes.length, 0);
  console.log('vscode local run: ok');
})().catch(e => { console.error(e); process.exit(1); });
