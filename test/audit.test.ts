// audit-approvals. Fakes only: a temp directory of settings files. The
// credential-shaped values are assembled at run time, so this file holds none
// a secret scanner would stop a push over, and none that work.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { auditApprovals, renderAudit } from '../src/audit.ts';

const GH = 'ghp_' + 'Q7x'.repeat(12);
const AWS = 'AKIA' + 'Z'.repeat(16);

function project(files: Record<string, string>, opts: { git?: boolean } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'rth-audit-'));
  if (opts.git) mkdirSync(join(root, '.git'));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, '..'), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return root;
}

const claudeSettings = (allow: string[]) => JSON.stringify({ permissions: { allow, deny: [] } }, null, 2);

test('a credential saved into an allow rule is found, and never printed', () => {
  const root = project({
    '.claude/settings.json': claudeSettings([`Bash(curl -H "Authorization: token ${GH}" https://api.github.com/user)`, 'Bash(npm test)']),
  }, { git: true });
  const r = auditApprovals(root);
  const f = r.findings.find(x => x.kind === 'secret')!;
  assert.equal(f.file, '.claude/settings.json');
  assert.equal(f.severity, 'high');
  assert.equal(f.tracked, true, 'not ignored, so it goes out with the next push');
  assert.match(f.detail, /GitHub token/);
  assert.equal(f.preview, `ghp_... (${GH.length} characters)`);
  assert.equal(r.clean, false);
  const text = renderAudit(r);
  assert.ok(!text.includes(GH) && !JSON.stringify(r).includes(GH), 'the value appears nowhere in the output');
  assert.match(text, /Revoke every secret/);
});

test('secrets on a command line, and in other agents\' folders, are found', () => {
  const root = project({
    '.cursor/cli.json': JSON.stringify({ permissions: { allow: [`Shell(deploy --api-key=${'k'.repeat(6)}9X2mQ7)`] } }),
    '.gemini/settings.json': JSON.stringify({ env: { note: `aws ${AWS}` } }),
    '.vscode/settings.json': JSON.stringify({ 'chat.tools.terminal.autoApprove': { [`psql postgres://app:${'p'.repeat(10)}@db.internal/prod`]: true } }),
  });
  const kinds = auditApprovals(root).findings.filter(f => f.kind === 'secret').map(f => `${f.file} ${f.detail.split(' in ')[0]}`).sort();
  assert.deepEqual(kinds, [
    '.cursor/cli.json secret on a command line',
    '.gemini/settings.json AWS access key id',
    '.vscode/settings.json credentials',
  ]);
});

test('a variable reference is not a secret', () => {
  const root = project({ '.claude/settings.json': claudeSettings(['Bash(gh api --token=${GH_TOKEN} /user)', 'Bash(TOKEN=$TOKEN make)']) });
  assert.equal(auditApprovals(root).findings.filter(f => f.kind === 'secret').length, 0);
});

test('an approval for a whole tool is flagged, and is high when it travels', () => {
  const root = project({
    '.claude/settings.json': claudeSettings(['Bash(*)', 'Bash(curl:*)', 'Bash(npm run test:*)', 'Read']),
    '.claude/settings.local.json': claudeSettings(['Bash']),
    '.gitignore': '.claude/settings.local.json\n',
  }, { git: true });
  const broad = auditApprovals(root).findings.filter(f => f.kind === 'broad');
  const shared = broad.filter(f => f.file === '.claude/settings.json');
  assert.deepEqual(shared.map(f => f.detail.match(/^"([^"]+)"/)![1]).sort(), ['Bash(*)', 'Bash(curl:*)']);
  assert.ok(shared.every(f => f.severity === 'high'));
  const local = broad.find(f => f.file === '.claude/settings.local.json')!;
  assert.equal(local.tracked, false);
  assert.equal(local.severity, 'medium', 'ignored, so it stays on this machine');
});

test('clean settings report clean', () => {
  const root = project({ '.claude/settings.json': claudeSettings(['Bash(npm test)', 'Bash(git status)']) });
  const r = auditApprovals(root);
  assert.equal(r.clean, true);
  assert.equal(r.filesScanned, 1);
  assert.match(renderAudit(r), /^No secrets and no standing broad approvals in 1 agent settings file\./);
});

test('node_modules is skipped and symlinks are not followed', () => {
  const outside = project({ '.claude/settings.json': claudeSettings([`Bash(x ${GH})`]) });
  const root = project({ 'node_modules/pkg/.claude/settings.json': claudeSettings([`Bash(x ${GH})`]) });
  symlinkSync(join(outside, '.claude'), join(root, '.claude'));
  assert.equal(auditApprovals(root).findings.length, 0);
});

test('a file committed to git counts as tracked even when it is ignored now', (t) => {
  try { execFileSync('git', ['--version'], { stdio: 'ignore' }); } catch { t.skip('no git binary'); return; }
  const root = project({ '.claude/settings.local.json': claudeSettings([`Bash(x ${GH})`]) });
  const git = (...a: string[]) => execFileSync('git', ['-C', root, '-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...a], { stdio: 'ignore' });
  git('init', '-q');
  git('add', '.claude/settings.local.json');
  git('commit', '-qm', 'x');
  writeFileSync(join(root, '.gitignore'), '.claude/settings.local.json\n');
  const f = auditApprovals(root).findings.find(x => x.kind === 'secret')!;
  assert.equal(f.tracked, true, 'ignoring a file after committing it does not take it back out');
});

test('gitignore folder and glob patterns are read correctly', () => {
  const root = project({
    '.claude/settings.json': claudeSettings(['Bash']),
    '.cursor/cli.json': JSON.stringify({ permissions: { allow: ['Shell'] } }),
    '.gemini/settings.json': JSON.stringify({ tools: { allowed: ['run_shell_command'] } }),
    '.gitignore': '.claude/\n.cursor/*.json\n',
  }, { git: true });
  const tracked = Object.fromEntries(auditApprovals(root).findings.map(f => [f.file, f.tracked]));
  assert.deepEqual(tracked, { '.claude/settings.json': false, '.cursor/cli.json': false, '.gemini/settings.json': true });
});
