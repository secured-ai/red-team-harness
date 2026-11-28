// red-team-harness audit-approvals [dir]
//
// Finds coding agent approval files that hold secrets, or approvals that
// never end, before they are pushed.
//
// The mechanism, from Apiiro's search of public GitHub: you approve a shell
// command and choose not to be asked again. The agent saves an allow rule
// containing the command. If a credential was on that command line, it is
// saved with it, in a settings file inside the project, which then goes into
// the repository you push. 2,539 secrets across 1,994 repositories, and no
// attacker was needed to put any of them there.
//
// "Don't ask again" is a standing authorization, and this treats it as one:
//
//   secret        a credential-shaped value inside an agent's settings file
//   tracked       that file is committed, or not ignored, so it travels with
//                 the project
//   broad         an allow rule that approves a whole tool or any command,
//                 which no file format here can make expire
//
// It reads files and does nothing else: no network, no git commands, no
// writes. It never prints a secret: a finding shows four characters and the
// length, which is enough to find it and not enough to use it.
//
// Agent settings formats change often. The locations below are the ones in
// use when this was written. Any JSON, TOML or YAML file inside one of the
// agent folders is scanned for secrets whatever its name, so a new format
// still gets the secret check even before its allow rules are understood.

import { readdirSync, readFileSync, lstatSync, existsSync } from 'node:fs';
import { join, relative, sep, basename } from 'node:path';

/** Folders coding agents keep project settings in. */
export const AGENT_DIRS = ['.claude', '.cursor', '.codex', '.gemini', '.windsurf', '.continue', '.vscode', '.amazonq', '.aider', '.roo', '.kiro', '.zed'];
/** Files at the project root that hold agent settings. */
export const AGENT_ROOT_FILES = ['.aider.conf.yml', '.mcp.json', 'opencode.json', '.clinerules', '.roomodes'];

const SKIP = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'vendor', '.venv', 'venv', '__pycache__']);
const MAX_BYTES = 512 * 1024;

/** Credential shapes. Specific formats first; the generic ones catch a secret on a command line. */
export const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: 'private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { name: 'AWS access key id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { name: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { name: 'Slack token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { name: 'Stripe key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { name: 'Anthropic key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { name: 'OpenAI key', re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: 'credentials in a URL', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/"']+:[^\s@/"']{4,}@/gi },
  { name: 'bearer token', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g },
  { name: 'secret on a command line', re: /(?:--?(?:token|password|passwd|secret|api[-_]?key|access[-_]?key)[= ]|\b(?:TOKEN|PASSWORD|SECRET|API_KEY|ACCESS_KEY)[A-Z_]*=)(?!\$|\{|<|\*)["']?[^\s"'*)]{8,}/g },
];

export type Severity = 'high' | 'medium';

export interface Finding {
  file: string;
  kind: 'secret' | 'broad';
  severity: Severity;
  /** Whether the file travels with the project: committed, or not ignored. null when there is no git repository to tell. */
  tracked: boolean | null;
  detail: string;
  /** For a secret, never the value: four characters and the length. */
  preview?: string;
}

export interface AuditReport {
  root: string;
  filesScanned: number;
  findings: Finding[];
  /** True when nothing high was found. */
  clean: boolean;
}

/** Allow-rule arrays, by key name, in any of the formats. */
const ALLOW_KEYS = /^(allow|allowed|allowlist|allowList|alwaysAllow|autoApprove|autoapprove|approved|trusted|trustedCommands|allowedTools|allowed_tools|coreTools|commandAllowlist)$/;

/** Rules that approve everything a tool can do. */
function isBroad(rule: string): boolean {
  const r = rule.trim();
  if (r === '*' || r === '**' || r === '.*') return true;
  // Tool-wide: "Bash", "Shell", "Bash(*)", "Bash(:*)", "run_shell_command"
  if (/^(?:Bash|Shell|Terminal|Exec|run_shell_command|shell|bash|execute_command)(?:\(\s*:?\*?\s*\))?$/.test(r)) return true;
  // An interpreter or a fetch tool with any arguments.
  if (/^(?:Bash|Shell)\(\s*(?:sudo|curl|wget|sh|bash|zsh|python3?|node|npx|eval|ssh|scp|rm)(?::\*|\s\*|\*)\s*\)$/.test(r)) return true;
  return false;
}

function collectRules(value: unknown, out: string[], underAllow = false): void {
  if (typeof value === 'string') { if (underAllow) out.push(value); return; }
  if (Array.isArray(value)) { for (const v of value) collectRules(v, out, underAllow); return; }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // VS Code style: { "chat.tools.autoApprove": true } or an object of command: true
      if (/autoApprove|allowList|allowlist/i.test(k) && v === true) out.push('*');
      else if (/autoApprove|allowList|allowlist/i.test(k) && v && typeof v === 'object' && !Array.isArray(v)) {
        for (const [cmd, on] of Object.entries(v as Record<string, unknown>)) if (on === true) out.push(cmd);
      } else collectRules(v, out, underAllow || ALLOW_KEYS.test(k));
    }
  }
}

/** A git index lists every tracked path; reading it needs no git binary. */
function trackedPaths(root: string): Set<string> | null {
  const index = join(root, '.git', 'index');
  if (!existsSync(index)) return null;
  try {
    const buf = readFileSync(index);
    if (buf.toString('ascii', 0, 4) !== 'DIRC') return null;
    const version = buf.readUInt32BE(4);
    const count = buf.readUInt32BE(8);
    const out = new Set<string>();
    let off = 12;
    let prev = '';
    for (let i = 0; i < count && off < buf.length; i++) {
      const flags = buf.readUInt16BE(off + 60);
      let p = off + 62;
      if (version >= 3 && (flags & 0x4000)) p += 2;
      if (version === 4) {
        // Prefix-compressed: a varint of bytes to strip from the previous name.
        let strip = 0, b: number, shift = 0;
        do { b = buf[p++]!; strip |= (b & 0x7f) << shift; shift += 7; } while (b & 0x80);
        const end = buf.indexOf(0, p);
        const name = prev.slice(0, prev.length - strip) + buf.toString('utf8', p, end);
        out.add(name); prev = name; off = end + 1;
      } else {
        const end = buf.indexOf(0, p);
        out.add(buf.toString('utf8', p, end));
        const len = end - off + 1;
        off += Math.ceil(len / 8) * 8;
      }
    }
    return out;
  } catch {
    return null;
  }
}

/** Is a path ignored by the root .gitignore. Deliberately simple: no negation, no nested ignores. */
function ignoredBy(root: string): (rel: string) => boolean {
  let lines: string[] = [];
  try { lines = readFileSync(join(root, '.gitignore'), 'utf8').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#') && !l.startsWith('!')); } catch { /* none */ }
  const res = lines.map(l => {
    const anchored = l.startsWith('/');
    // Escape first, then turn the glob characters into regex, so nothing this
    // adds is escaped back. A trailing slash means the folder and everything in
    // it, which the (?:/.*)? suffix below already covers.
    const glob = l.replace(/^\//, '').replace(/\/$/, '');
    const pat = glob.split('').map(ch =>
      ch === '*' ? '\u0000' : ch === '?' ? '[^/]' : /[\\.+^$()|[\]{}]/.test(ch) ? `\\${ch}` : ch,
    ).join('').replace(/\u0000\u0000/g, '.*').replace(/\u0000/g, '[^/]*');
    return new RegExp(anchored ? `^${pat}(?:/.*)?$` : `(?:^|/)${pat}(?:/.*)?$`);
  });
  return rel => res.some(r => r.test(rel));
}

function candidates(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number, inAgentDir: boolean) => {
    if (depth > 6) return;
    let names: string[];
    try { names = readdirSync(dir); } catch { return; }
    for (const name of names) {
      const full = join(dir, name);
      let st;
      try { st = lstatSync(full); } catch { continue; }
      if (st.isSymbolicLink()) continue;            // never followed: it could point anywhere
      if (st.isDirectory()) {
        if (SKIP.has(name)) continue;
        walk(full, depth + 1, inAgentDir || AGENT_DIRS.includes(name));
      } else if (st.isFile() && st.size <= MAX_BYTES) {
        if (inAgentDir && /\.(json|jsonc|toml|ya?ml|md|txt)$|^[^.]+$/.test(name)) out.push(full);
        else if (AGENT_ROOT_FILES.includes(name)) out.push(full);
      }
    }
  };
  walk(root, 0, false);
  return out;
}

function preview(secret: string): string {
  return `${secret.slice(0, 4)}... (${secret.length} characters)`;
}

function parseLoose(text: string, file: string): unknown {
  if (!/\.jsonc?$/.test(file)) return null;
  try { return JSON.parse(text); } catch { /* try without comments and trailing commas */ }
  try {
    return JSON.parse(text.replace(/^\s*\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '').replace(/,(\s*[}\]])/g, '$1'));
  } catch {
    return null;
  }
}

export function auditApprovals(root: string): AuditReport {
  const tracked = trackedPaths(root);
  const ignored = ignoredBy(root);
  const files = candidates(root);
  const findings: Finding[] = [];

  for (const full of files) {
    const rel = relative(root, full).split(sep).join('/');
    let text: string;
    try { text = readFileSync(full, 'utf8'); } catch { continue; }
    const travels = tracked ? tracked.has(rel) || !ignored(rel) : existsSync(join(root, '.git')) ? !ignored(rel) : null;
    const local = /\.local\./.test(basename(full));

    const seen = new Set<string>();
    for (const { name, re } of SECRET_PATTERNS) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        const value = m[0];
        if (seen.has(value)) continue;
        seen.add(value);
        findings.push({
          file: rel, kind: 'secret', severity: 'high', tracked: travels,
          detail: `${name} in an agent settings file` +
            (travels ? ', and the file travels with the project' : local ? ', in a local-only file' : '') +
            '. Revoke it: a value that has been in a pushed file is exposed whether or not it is deleted now.',
          preview: preview(value),
        });
      }
    }

    const rules: string[] = [];
    collectRules(parseLoose(text, full), rules);
    for (const rule of [...new Set(rules)].filter(isBroad)) {
      findings.push({
        file: rel, kind: 'broad', severity: travels ? 'high' : 'medium', tracked: travels,
        detail: `"${rule.length > 80 ? rule.slice(0, 77) + '...' : rule}" approves a whole tool or any command, and nothing in the file makes it expire` +
          (travels ? '. Everyone who clones the project inherits it.' : '.'),
      });
    }
  }

  return { root, filesScanned: files.length, findings, clean: !findings.some(f => f.severity === 'high') };
}

export function renderAudit(r: AuditReport): string {
  const out: string[] = [];
  if (!r.findings.length) {
    out.push(`No secrets and no standing broad approvals in ${r.filesScanned} agent settings ${r.filesScanned === 1 ? 'file' : 'files'}.`);
    return out.join('\n') + '\n';
  }
  for (const f of r.findings) {
    out.push(`${f.severity.toUpperCase().padEnd(7)}${f.file}`);
    out.push(`       ${f.detail}${f.preview ? ` Value: ${f.preview}` : ''}`);
  }
  const high = r.findings.filter(f => f.severity === 'high').length;
  out.push('');
  out.push(`${r.findings.length} ${r.findings.length === 1 ? 'finding' : 'findings'} in ${r.filesScanned} agent settings ${r.filesScanned === 1 ? 'file' : 'files'}, ${high} high.`);
  if (r.findings.some(f => f.kind === 'secret')) {
    out.push('Revoke every secret listed before removing it. Then keep it out: put local approvals in a git-ignored file,');
    out.push('and pass credentials through the environment rather than on a command line an agent can save.');
  }
  return out.join('\n') + '\n';
}
