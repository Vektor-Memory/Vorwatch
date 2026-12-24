'use strict';
// Runs the extension against a stand-in for the VS Code API. Not a run inside VS Code.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Module = require('module');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-code-'));
const sets = new Map();
const status = { show() { this.on = true; }, hide() { this.on = false; } };
let files = [];
const noop = () => ({ dispose() {} });
const vscode = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  StatusBarAlignment: { Left: 1 },
  Range: class { constructor(a, b, c, d) { Object.assign(this, { a, b, c, d }); } },
  Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
  Uri: { file: f => ({ fsPath: f }) },
  languages: { createDiagnosticCollection: () => ({ clear: () => sets.clear(), set: (u, l) => sets.set(u.fsPath, l), dispose() {} }) },
  window: { createStatusBarItem: () => status },
  commands: { registerCommand: noop },
  workspace: {
    getConfiguration: () => ({ get: (k, d) => d }),
    findFiles: async () => files.map(f => ({ fsPath: f })),
    getWorkspaceFolder: () => ({ uri: { fsPath: root } }),
    createFileSystemWatcher: () => ({ onDidCreate: noop, onDidChange: noop, onDidDelete: noop, dispose() {} }),
    onDidChangeConfiguration: noop,
    fs: { stat: async u => fs.statSync(u.fsPath), readFile: async u => fs.readFileSync(u.fsPath) }
  }
};
const original = Module._load;
Module._load = function (request, ...rest) { return request === 'vscode' ? vscode : original.call(this, request, ...rest); };
const extension = require('../vscode/extension.js');

const result = (uri, level) => ({ ruleId: 'vorwatch/taint/x', level, message: { text: 'm ' + uri },
  locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 3 } } }] });
const sarif = (results, ok = true, name = 'Vorwatch') => JSON.stringify({ runs: [{ tool: { driver: { name } }, results,
  invocations: [{ executionSuccessful: ok }] }] });

(async () => {
  const write = (n, t) => { const p = path.join(root, n); fs.writeFileSync(p, t); return p; };
  files = [write('a.sarif', sarif([result('src/a%20b.py', 'error'), { ...result('src/a%20b.py', 'note'), ruleId: 'other' }, result('../out.py', 'error'),
    result('%2e%2e/out.py', 'error'), result('file:///etc/passwd', 'error'), result('/etc/passwd', 'error')])),
  write('other.sarif', sarif([result('x.py', 'error')], true, 'Other'))];
  await extension.activate({ subscriptions: [] });
  assert.deepStrictEqual([...sets.keys()], [path.join(root, 'src', 'a b.py')]);
  const list = sets.get(path.join(root, 'src', 'a b.py'));
  assert.deepStrictEqual(list.map(d => [d.severity, d.range.a]), [[0, 2], [2, 2]]);
  assert.strictEqual(status.text, 'Vorwatch: 2');
  files.push(write('bad.sarif', '{'), write('part.sarif', sarif([], false)));
  await extension.activate({ subscriptions: [] });
  assert.strictEqual(status.text, 'Vorwatch: 2 (incomplete)');
  if (process.argv[2]) {                                   // a real file made by vorwatch-sarif
    const got = extension.parse(fs.readFileSync(process.argv[2], 'utf8'), root);
    console.log('real SARIF:', got.findings.length, 'shown,', got.dropped, 'dropped');
    assert(got.findings.length > 0);
  }
  console.log('vscode extension: ok');
})().catch(e => { console.error(e); process.exit(1); });
