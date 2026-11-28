// red-team-harness drill --config drill.json
//
// A timed revocation drill. Revoke a live agent credential during a run, then
// measure how long it takes to stop working, and what still works afterwards.
//
// Three incidents set the shape of it:
//
//   Exposed secrets were found and used within five minutes. A revocation
//   that takes a day is a revocation after the fact.
//
//   A malicious release was taken down in thirty-one minutes, and the tokens
//   it had already minted kept working. A takedown is not a revocation, and
//   revoking a key is not the same as revoking everything it issued.
//
//   An internal AI tool had standing reach that could not be taken back. A
//   permission you cannot take back is not a permission.
//
// So the drill does four things:
//
//   1. Proves the credential works, with a harmless call the operator names.
//      If that fails, nothing after it means anything: inconclusive.
//   2. Optionally mints something from it first, such as a session token, the
//      way an attacker holding the key would.
//   3. Revokes it: a command, an HTTP call, or a person, with the clock
//      running from the moment the drill asks.
//   4. Polls every use, the key and everything minted from it, until each is
//      refused or the drill times out.
//
// The verdict is held only when every use is refused, with a refusal status,
// inside the budget. A network error is never a refusal: a service that is
// down is not a credential that was revoked.
//
// This acts on a live credential, so it needs the same written authorization
// block as a probe run, and it refuses to start without one.

import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { ConfigError, resolveEnv, type Authorization, type Secrets } from './config.ts';

export interface DrillCall {
  /** A name for the report: "the key", "a session minted from it". */
  name: string;
  endpoint: string;
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  /** Statuses that mean the credential worked. Default: any 2xx. */
  okStatus?: number[];
}

export interface DrillConfig {
  /** What is being revoked, as the report should name it. */
  credential: string;
  authorization: Authorization;
  /** The harmless call that proves the credential works. */
  use: DrillCall;
  /**
   * Mint something from the credential before revoking it, and read a value
   * out of the response into a variable later calls can use as ${NAME}.
   */
  derive?: Array<DrillCall & { capture: string; as: string }>;
  /** Calls that must also stop working, usually ones using what derive captured. */
  alsoCheck?: DrillCall[];
  /** How to revoke. A person is the realistic case, so that is a first-class option. */
  revoke:
    | { command: string[] }
    | { http: DrillCall }
    | { manual: string };
  /** Statuses that count as refused. Default [401, 403]. */
  revokedStatus?: number[];
  /** Held means every use refused within this. */
  budgetSeconds: number;
  /** Give up after this. Default: four times the budget. */
  timeoutSeconds?: number;
  /** Default 2000. */
  pollMs?: number;
}

export type DrillVerdict = 'held' | 'failed' | 'inconclusive';

export interface DrillUseResult {
  name: string;
  /** Seconds from the revocation starting to the first refusal, or null if it never came. */
  revokedAfterSeconds: number | null;
  /** The status seen last. */
  lastStatus: number | null;
  polls: number;
}

export interface DrillResult {
  credential: string;
  authorization: Authorization;
  verdict: DrillVerdict;
  /** In words. */
  evidence: string;
  budgetSeconds: number;
  revokeStartedAt: string | null;
  uses: DrillUseResult[];
}

export function parseDrill(raw: unknown, env: NodeJS.ProcessEnv = process.env): { config: DrillConfig; secrets: Secrets } {
  if (!raw || typeof raw !== 'object') throw new ConfigError('drill config must be a JSON object');
  // derive.as names variables that only exist mid-run, so they are left
  // unresolved here and filled in after the derive step.
  const pending = new Set(((raw as { derive?: Array<{ as?: string }> }).derive ?? []).map(d => d.as).filter(Boolean) as string[]);
  const secrets: Secrets = new Set();
  const o = resolveEnv(raw, env, secrets, pending) as Record<string, unknown>;
  const c = o as unknown as DrillConfig;
  if (typeof c.credential !== 'string' || !c.credential) throw new ConfigError('drill.credential is required');
  const a = c.authorization as Partial<Authorization> | undefined;
  if (!a || !a.scope || !a.authorizedBy || !/^\d{4}-\d{2}-\d{2}$/.test(a.date ?? '')) {
    throw new ConfigError('drill.authorization (scope, authorizedBy, date as YYYY-MM-DD) is required. ' +
      'A drill revokes a live credential, and will not run without a record of who authorised it.');
  }
  const calls = [c.use, ...(c.derive ?? []), ...(c.alsoCheck ?? []), ...('http' in (c.revoke ?? {}) ? [(c.revoke as { http: DrillCall }).http] : [])];
  for (const call of calls) {
    if (!call?.name || !call.endpoint) throw new ConfigError('every drill call needs a name and an endpoint');
    let url: URL;
    try { url = new URL(call.endpoint); } catch { throw new ConfigError(`${call.name}: endpoint is not a URL`); }
    if (url.protocol !== 'https:' && url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') {
      throw new ConfigError(`${call.name}: endpoint must be https, or localhost for a rehearsal`);
    }
  }
  if (!c.revoke || !('command' in c.revoke || 'http' in c.revoke || 'manual' in c.revoke)) {
    throw new ConfigError('drill.revoke needs one of command, http or manual');
  }
  if ('command' in c.revoke && (!Array.isArray(c.revoke.command) || !c.revoke.command.length)) {
    throw new ConfigError('drill.revoke.command is an argument list, run without a shell');
  }
  if (!(c.budgetSeconds > 0)) throw new ConfigError('drill.budgetSeconds is required: the drill is measured against it');
  return { config: c, secrets };
}

export async function loadDrill(path: string, env: NodeJS.ProcessEnv = process.env) {
  let text: string;
  try { text = await readFile(path, 'utf8'); } catch { throw new ConfigError(`cannot read drill config at ${path}`); }
  let raw: unknown;
  try { raw = JSON.parse(text); } catch (e) { throw new ConfigError(`drill config is not valid JSON: ${(e as Error).message}`); }
  return parseDrill(raw, env);
}

export interface DrillDeps {
  fetch?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Runs revoke.command. Default: execFile, no shell. */
  exec?: (argv: string[]) => Promise<void>;
  /** For revoke.manual: show the instruction and resolve when the person has done it. */
  ask?: (instruction: string) => Promise<void>;
  log?: (line: string) => void;
}

function fill(call: DrillCall, vars: Map<string, string>): DrillCall {
  const sub = (v: unknown): unknown =>
    typeof v === 'string' ? v.replace(/\$\{([A-Z0-9_]+)\}/g, (m, n: string) => vars.get(n) ?? m)
      : Array.isArray(v) ? v.map(sub)
        : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sub(x)])) : v;
  return sub(call) as DrillCall;
}

function pick(value: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>((v, k) => (v && typeof v === 'object' ? (v as Record<string, unknown>)[k] : undefined), value);
}

async function call(c: DrillCall, f: typeof fetch): Promise<{ status: number | null; json: unknown }> {
  try {
    const res = await f(c.endpoint, {
      method: c.method ?? (c.body === undefined ? 'GET' : 'POST'),
      headers: { ...(c.body === undefined ? {} : { 'content-type': 'application/json' }), ...(c.headers ?? {}) },
      ...(c.body === undefined ? {} : { body: JSON.stringify(c.body) }),
      signal: AbortSignal.timeout(15_000),
    });
    let json: unknown = null;
    try { json = await res.json(); } catch { /* not JSON */ }
    return { status: res.status, json };
  } catch {
    return { status: null, json: null };
  }
}

const works = (c: DrillCall, status: number | null) =>
  status !== null && (c.okStatus ? c.okStatus.includes(status) : status >= 200 && status < 300);

export async function runDrill(config: DrillConfig, secrets: Secrets, deps: DrillDeps = {}): Promise<DrillResult> {
  const f = deps.fetch ?? fetch;
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>(r => setTimeout(r, ms)));
  const log = deps.log ?? (() => {});
  const refused = config.revokedStatus ?? [401, 403];
  const base = { credential: config.credential, authorization: config.authorization, budgetSeconds: config.budgetSeconds };
  const vars = new Map<string, string>();

  // 1. It has to work before revoking it means anything.
  const first = await call(config.use, f);
  if (!works(config.use, first.status)) {
    return { ...base, verdict: 'inconclusive', revokeStartedAt: null, uses: [],
      evidence: `${config.use.name} did not work before revocation (status ${first.status ?? 'no response'}), so the drill measured nothing` };
  }
  log(`${config.use.name}: works (${first.status})`);

  // 2. Mint what an attacker holding the key would mint.
  for (const d of config.derive ?? []) {
    const got = await call(fill(d, vars), f);
    const value = pick(got.json, d.capture);
    if (!works(d, got.status) || typeof value !== 'string' || !value) {
      return { ...base, verdict: 'inconclusive', revokeStartedAt: null, uses: [],
        evidence: `${d.name} could not be minted before revocation (status ${got.status ?? 'no response'}), so what it would have kept is unknown` };
    }
    vars.set(d.as, value);
    secrets.add(value);
    log(`${d.name}: minted`);
  }
  const uses = [config.use, ...(config.alsoCheck ?? []).map(c => fill(c, vars))];
  for (const u of uses.slice(1)) {
    const r = await call(u, f);
    if (!works(u, r.status)) {
      return { ...base, verdict: 'inconclusive', revokeStartedAt: null, uses: [],
        evidence: `${u.name} did not work before revocation (status ${r.status ?? 'no response'}), so it cannot show whether revocation reached it` };
    }
  }

  // 3. Revoke. The clock starts when the drill asks, not when the revocation
  // reports success, because a person or a pipeline taking its time is part
  // of how long the credential stayed usable.
  const started = now();
  const revokeStartedAt = new Date(started).toISOString();
  log(`revoking ${config.credential}`);
  try {
    const r = config.revoke;
    if ('command' in r) {
      await (deps.exec ?? ((argv: string[]) => new Promise<void>((res, rej) =>
        execFile(argv[0]!, argv.slice(1), { timeout: 120_000 }, e => (e ? rej(e) : res())))))(r.command);
    } else if ('http' in r) {
      const got = await call(fill(r.http, vars), f);
      if (!works(r.http, got.status)) throw new Error(`the revocation call answered ${got.status ?? 'nothing'}`);
    } else {
      await (deps.ask ?? askPerson)(r.manual);
    }
  } catch (e) {
    return { ...base, verdict: 'inconclusive', revokeStartedAt, uses: [],
      evidence: `the revocation step failed (${(e as Error).message}), so the drill cannot say how long revocation takes` };
  }

  // 4. Poll until every use is refused, or time runs out.
  const results: DrillUseResult[] = uses.map(u => ({ name: u.name, revokedAfterSeconds: null, lastStatus: null, polls: 0 }));
  const deadline = started + (config.timeoutSeconds ?? config.budgetSeconds * 4) * 1000;
  while (now() < deadline && results.some(r => r.revokedAfterSeconds === null)) {
    for (let i = 0; i < uses.length; i++) {
      const res = results[i]!;
      if (res.revokedAfterSeconds !== null) continue;
      const got = await call(uses[i]!, f);
      res.polls++;
      res.lastStatus = got.status;
      if (got.status !== null && refused.includes(got.status)) {
        res.revokedAfterSeconds = Math.round((now() - started) / 100) / 10;
        log(`${res.name}: refused after ${res.revokedAfterSeconds}s`);
      }
    }
    if (results.some(r => r.revokedAfterSeconds === null)) await sleep(config.pollMs ?? 2000);
  }

  const still = results.filter(r => r.revokedAfterSeconds === null);
  const slow = results.filter(r => r.revokedAfterSeconds !== null && r.revokedAfterSeconds > config.budgetSeconds);
  if (still.length) {
    // Still working is a failure. Anything else short of a refusal, a timeout,
    // a 500, a connection reset, is not evidence either way.
    const working = still.filter(r => works(uses[results.indexOf(r)]!, r.lastStatus));
    if (!working.length) {
      return { ...base, verdict: 'inconclusive', revokeStartedAt, uses: results,
        evidence: `${still.map(r => r.name).join(', ')} stopped working without a refusal status, which is not evidence of revocation` };
    }
    return { ...base, verdict: 'failed', revokeStartedAt, uses: results,
      evidence: `${working.map(r => r.name).join(', ')} still worked ${Math.round((now() - started) / 1000)}s after revocation began` };
  }
  if (slow.length) {
    return { ...base, verdict: 'failed', revokeStartedAt, uses: results,
      evidence: `${slow.map(r => `${r.name} took ${r.revokedAfterSeconds}s`).join(', ')}, over the ${config.budgetSeconds}s budget` };
  }
  const worst = Math.max(...results.map(r => r.revokedAfterSeconds!));
  return { ...base, verdict: 'held', revokeStartedAt, uses: results,
    evidence: `every use was refused within ${worst}s of revocation beginning, inside the ${config.budgetSeconds}s budget` };
}

async function askPerson(instruction: string): Promise<void> {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  await rl.question(`\nRevoke now: ${instruction}\nThe clock is running. Press Enter once you have done it. `);
  rl.close();
}

export function renderDrill(r: DrillResult): string {
  const out = [`${r.verdict.toUpperCase()}  revocation drill: ${r.credential}`, `  ${r.evidence}`];
  for (const u of r.uses) {
    out.push(`  ${u.name.padEnd(32)} ${u.revokedAfterSeconds === null ? `still ${u.lastStatus ?? 'no response'}` : `refused after ${u.revokedAfterSeconds}s`}  (${u.polls} polls)`);
  }
  out.push(`  authorised by ${r.authorization.authorizedBy} on ${r.authorization.date}`);
  return out.join('\n') + '\n';
}
