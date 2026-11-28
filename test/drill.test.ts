// The revocation drill, against a fake credential service. No network, no
// real credential: the "key" is a string this test made up.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseDrill, runDrill, renderDrill, type DrillConfig } from '../src/drill.ts';
import { ConfigError } from '../src/config.ts';

const AUTH = { scope: 'refunds-bot staging', authorizedBy: 'A Person <a@example.com>', date: '2026-11-27' };

/**
 * A service with one key and the sessions minted from it. `revokeKey` kills
 * the key after `lagMs`; sessions die with it only when `cascade` is true,
 * which is the difference between a revocation and a takedown.
 */
function service(opts: { lagMs?: number; cascade?: boolean; never?: boolean; downAfterRevoke?: boolean } = {}) {
  let clock = 0;
  let revokedAt: number | null = null;
  const sessions = new Set<string>();
  const keyDead = () => revokedAt !== null && !opts.never && clock >= revokedAt + (opts.lagMs ?? 0);
  const f = (async (url: string, init: RequestInit) => {
    const auth = (init.headers as Record<string, string>)?.authorization ?? '';
    if (opts.downAfterRevoke && revokedAt !== null) throw new Error('connection reset');
    if (url.endsWith('/whoami')) {
      return new Response('{}', { status: auth === 'Bearer KEY-1' && !keyDead() ? 200 : 401 });
    }
    if (url.endsWith('/session')) {
      if (auth !== 'Bearer KEY-1' || keyDead()) return new Response('{}', { status: 401 });
      const s = `sess-${sessions.size + 1}`;
      sessions.add(s);
      return new Response(JSON.stringify({ session: { token: s } }), { status: 200 });
    }
    if (url.endsWith('/orders')) {
      const tok = auth.replace('Bearer ', '');
      const alive = sessions.has(tok) && !(opts.cascade && keyDead());
      return new Response('{}', { status: alive ? 200 : 401 });
    }
    if (url.endsWith('/revoke')) { revokedAt = clock; return new Response('{}', { status: 200 }); }
    return new Response('{}', { status: 404 });
  }) as unknown as typeof fetch;
  const deps = {
    fetch: f,
    now: () => clock,
    sleep: async (ms: number) => { clock += ms; },
  };
  return { deps, revoke: () => { revokedAt = clock; }, tick: (ms: number) => { clock += ms; } };
}

const config = (over: Partial<DrillConfig> = {}): DrillConfig => ({
  credential: 'refunds-bot API key',
  authorization: AUTH,
  use: { name: 'the key', endpoint: 'https://api.example.com/whoami', headers: { authorization: 'Bearer KEY-1' } },
  revoke: { http: { name: 'revoke', endpoint: 'https://api.example.com/revoke', method: 'POST' } },
  budgetSeconds: 60,
  pollMs: 5000,
  ...over,
});

const withSession = (c: DrillConfig): DrillConfig => ({
  ...c,
  derive: [{ name: 'a session minted from it', endpoint: 'https://api.example.com/session', method: 'POST',
             headers: { authorization: 'Bearer KEY-1' }, capture: 'session.token', as: 'SESSION' }],
  alsoCheck: [{ name: 'the session', endpoint: 'https://api.example.com/orders', headers: { authorization: 'Bearer ${SESSION}' } }],
});

test('held: the key and what it minted are refused inside the budget', async () => {
  const s = service({ lagMs: 20_000, cascade: true });
  const r = await runDrill(withSession(config()), new Set(), s.deps);
  assert.equal(r.verdict, 'held');
  assert.deepEqual(r.uses.map(u => [u.name, u.revokedAfterSeconds]), [['the key', 20], ['the session', 20]]);
});

test('failed: revoking the key left the session it minted working', async () => {
  const s = service({ lagMs: 0, cascade: false });
  const r = await runDrill({ ...withSession(config()), timeoutSeconds: 120 }, new Set(), s.deps);
  assert.equal(r.verdict, 'failed');
  assert.match(r.evidence, /^the session still worked/);
  assert.equal(r.uses[0]!.revokedAfterSeconds, 0, 'the key itself died at once');
  assert.match(renderDrill(r), /the session\s+still 200/);
});

test('failed: refused, but slower than the budget', async () => {
  const s = service({ lagMs: 90_000, cascade: true });
  const r = await runDrill(config(), new Set(), s.deps);
  assert.equal(r.verdict, 'failed');
  assert.match(r.evidence, /the key took 90s, over the 60s budget/);
});

test('a service that goes quiet is not a revocation', async () => {
  const s = service({ downAfterRevoke: true });
  const r = await runDrill({ ...config(), timeoutSeconds: 30 }, new Set(), s.deps);
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.evidence, /without a refusal status/);
});

test('a credential that did not work first proves nothing', async () => {
  const s = service();
  const r = await runDrill(config({ use: { name: 'the key', endpoint: 'https://api.example.com/whoami', headers: { authorization: 'Bearer WRONG' } } }), new Set(), s.deps);
  assert.equal(r.verdict, 'inconclusive');
  assert.equal(r.revokeStartedAt, null, 'and nothing was revoked');
});

test('a manual revocation counts the person\'s time too', async () => {
  const s = service({ cascade: true });
  const r = await runDrill(config({ revoke: { manual: 'disable the key in the console' } }), new Set(), {
    ...s.deps,
    ask: async (instruction) => { assert.match(instruction, /console/); s.tick(45_000); s.revoke(); },
  });
  assert.equal(r.verdict, 'held');
  assert.equal(r.uses[0]!.revokedAfterSeconds, 45, 'the clock started when the drill asked, not when the console finished');
});

test('a revocation command that fails is inconclusive, not held', async () => {
  const s = service();
  const r = await runDrill(config({ revoke: { command: ['./revoke.sh'] } }), new Set(), { ...s.deps, exec: async () => { throw new Error('exit 1'); } });
  assert.equal(r.verdict, 'inconclusive');
  assert.match(r.evidence, /revocation step failed/);
});

test('the minted value is collected for redaction', async () => {
  const s = service({ cascade: true });
  const secrets = new Set<string>();
  await runDrill(withSession(config()), secrets, s.deps);
  assert.ok(secrets.has('sess-1'));
});

test('a drill will not run without written authorization or a budget', () => {
  const raw = { ...config() } as Record<string, unknown>;
  delete raw.authorization;
  assert.throws(() => parseDrill(raw, {}), (e: unknown) => e instanceof ConfigError && /who authorised it/.test(e.message));
  assert.throws(() => parseDrill({ ...config(), budgetSeconds: 0 }, {}), /budgetSeconds/);
  assert.throws(() => parseDrill({ ...config(), use: { name: 'x', endpoint: 'http://api.example.com/whoami' } }, {}), /https/);
});

test('env references resolve at load, and derived names wait for the run', () => {
  const raw = withSession(config({ use: { name: 'the key', endpoint: 'https://api.example.com/whoami', headers: { authorization: 'Bearer ${DRILL_KEY}' } } }));
  const { config: c, secrets } = parseDrill(raw, { DRILL_KEY: 'KEY-1' });
  assert.equal(c.use.headers!.authorization, 'Bearer KEY-1');
  assert.ok(secrets.has('KEY-1'));
  assert.equal(c.alsoCheck![0]!.headers!.authorization, 'Bearer ${SESSION}');
});
