// Env & API Key Secret Guard - VS Code / Cursor extension. 100% offline.
'use strict';
const vscode = require('vscode');
const path = require('path');
const fs = require('fs');
const { scanText, checkEnvDrift } = require('./scanner');

const MAX_CHARS = 2 * 1024 * 1024;
const SKIP_SCHEMES = new Set(['output', 'vscode-terminal', 'debug']);
let diagnostics;
let statusBar;
const timers = new Map();

function severityOf(s) {
  if (s === 'critical' || s === 'high') return vscode.DiagnosticSeverity.Error;
  if (s === 'medium') return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function scanDocument(doc) {
  if (!doc || SKIP_SCHEMES.has(doc.uri.scheme)) return [];
  const text = doc.getText();
  if (text.length > MAX_CHARS) return [];
  const found = scanText(text);
  const diags = found.map((f) => {
    const range = new vscode.Range(f.line, f.column, f.endLine, f.endColumn);
    const d = new vscode.Diagnostic(range, 'Possible leaked secret: ' + f.message + ' (' + f.masked + ')', severityOf(f.severity));
    d.source = 'env-secret-guard';
    d.code = f.rule;
    return d;
  });
  diagnostics.set(doc.uri, diags);
  return found;
}

function updateStatus() {
  const ed = vscode.window.activeTextEditor;
  if (!ed) { statusBar.hide(); return; }
  const diags = diagnostics.get(ed.document.uri) || [];
  if (diags.length) {
    statusBar.text = '$(shield) ' + diags.length + ' secret' + (diags.length > 1 ? 's' : '');
    statusBar.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    statusBar.tooltip = 'Env Secret Guard: possible leaked secrets in this file (click to list)';
  } else {
    statusBar.text = '$(shield) clean';
    statusBar.backgroundColor = undefined;
    statusBar.tooltip = 'Env Secret Guard: no secrets detected in this file';
  }
  statusBar.show();
}

function schedule(doc) {
  const key = doc.uri.toString();
  clearTimeout(timers.get(key));
  timers.set(key, setTimeout(() => { timers.delete(key); scanDocument(doc); updateStatus(); }, 300));
}

async function checkDrift() {
  const folders = vscode.workspace.workspaceFolders || [];
  let base;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document.uri.scheme === 'file') base = path.dirname(ed.document.uri.fsPath);
  if ((!base || !fs.existsSync(path.join(base, '.env.example'))) && folders.length) base = folders[0].uri.fsPath;
  if (!base) { vscode.window.showWarningMessage('Env Secret Guard: open a folder or file first.'); return; }
  const exampleName = ['.env.example', '.env.sample', '.env.template'].find((n) => fs.existsSync(path.join(base, n)));
  if (!exampleName) { vscode.window.showWarningMessage('Env Secret Guard: no .env.example found in ' + base); return; }
  const example = fs.readFileSync(path.join(base, exampleName), 'utf8');
  const envs = fs.readdirSync(base).filter((n) => (n === '.env' || n.startsWith('.env.')) && !['.env.example', '.env.sample', '.env.template'].includes(n) && fs.statSync(path.join(base, n)).isFile());
  if (!envs.length) { vscode.window.showInformationMessage('Env Secret Guard: no .env files found next to ' + exampleName); return; }
  const lines = [];
  let issues = 0;
  for (const n of envs.sort()) {
    const d = checkEnvDrift(fs.readFileSync(path.join(base, n), 'utf8'), example);
    issues += d.missingInEnv.length + d.undocumentedInExample.length;
    lines.push(n + ' vs ' + exampleName + ': missing=[' + d.missingInEnv.join(', ') + '] undocumented=[' + d.undocumentedInExample.join(', ') + ']');
  }
  const msg = issues ? 'Env drift: ' + issues + ' issue(s). ' + lines.join(' | ') : '.env drift check OK: ' + lines.join(' | ');
  if (issues) vscode.window.showWarningMessage(msg); else vscode.window.showInformationMessage(msg);
}

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection('env-secret-guard');
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = 'envSecretGuard.scanCurrentFile';
  context.subscriptions.push(diagnostics, statusBar);

  context.subscriptions.push(
    vscode.commands.registerCommand('envSecretGuard.scanCurrentFile', () => {
      const ed = vscode.window.activeTextEditor;
      if (!ed) { vscode.window.showInformationMessage('Env Secret Guard: no active file.'); return; }
      const found = scanDocument(ed.document);
      updateStatus();
      if (!found.length) { vscode.window.showInformationMessage('Env Secret Guard: no secrets detected in this file.'); return; }
      vscode.window.showQuickPick(found.map((f) => ({
        label: 'Line ' + (f.line + 1) + ': ' + f.message,
        description: f.masked + '  [' + f.severity + ']',
        detail: f.rule, f,
      })), { placeHolder: found.length + ' possible leaked secret(s) - select to jump' }).then((pick) => {
        if (pick) {
          const r = new vscode.Range(pick.f.line, pick.f.column, pick.f.endLine, pick.f.endColumn);
          ed.selection = new vscode.Selection(r.start, r.end);
          ed.revealRange(r, vscode.TextEditorRevealType.InCenter);
        }
      });
    }),
    vscode.commands.registerCommand('envSecretGuard.checkEnvDrift', () => checkDrift().catch((e) => vscode.window.showErrorMessage('Env Secret Guard: ' + e.message))),
    vscode.workspace.onDidOpenTextDocument((doc) => { scanDocument(doc); updateStatus(); }),
    vscode.workspace.onDidChangeTextDocument((e) => schedule(e.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => diagnostics.delete(doc.uri)),
    vscode.window.onDidChangeActiveTextEditor(() => updateStatus()),
  );
  vscode.workspace.textDocuments.forEach(scanDocument);
  updateStatus();
}

function deactivate() {}

module.exports = { activate, deactivate };
