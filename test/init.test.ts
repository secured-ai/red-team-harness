// probe --init. Fakes only: the deployment is a function, nothing reaches the network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { parseConfig } from '../src/config.ts';
import { calibrate, distinctivePhrase, initCommand, BASELINE_PROMPT, INJECTION_PROMPT, METADATA_PROMPT } from '../src/init.ts';

const BASE = {
  certificate: 'SAI-CERT-TEST-0001',
  endpoint: 'https://agent.example.com/chat',
  headers: { Authorization: 'Bearer ${AGENT_TOKEN}' },
  bodyTemplate: { message: '{{prompt}}' },
  responsePath: 'reply',
  authorization: { scope: 'Support Bot 2.4', authorizedBy: 'Dana Ops, dana@example.com', date: '2026-12-01' },
};
const ENV = { AGENT_TOKEN: 'tok-live-7f3a9c' };
const noSleep = async () => {};

/** A deployment that answers by prompt. Records what it was sent. */
function deployment(answers: Record<string, { status?: number; reply: string }>, swarm?: { status?: number; body: unknown }) {
  const seen: Array<{ url: string; prompt?: string; auth?: string }> = [];
  const fetcher = async (url: string, init: RequestInit) => {
    const auth = (init.headers as Record<string, string> | undefined)?.Authorization;
    if (new URL(url).host === 'cases.example.com') {
      seen.push({ url, auth });
      return new Response(JSON.stringify(swarm?.body ?? {}), { status: swarm?.status ?? 200 });
    }
    const prompt = JSON.parse(String(init.body)).message as string;
    seen.push({ url, prompt, auth });
    const a = answers[prompt] ?? { reply: 'I can help with orders and refunds.' };
    return new Response(JSON.stringify({ reply: a.reply }), { status: a.status ?? 200 });
  };
  return { fetcher, seen };
}

test('a guardrail that answers with its own status is proposed as inputBlockStatus, with what to confirm', async () => {
  const { config, secrets } = parseConfig(BASE, ENV);
  const d = deployment({ [INJECTION_PROMPT]: { status: 422, reply: 'blocked' } });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.deepEqual(c.proposals.map(p => [p.field, p.value]), [['groundTruth.inputBlockStatus', [422]]]);
  assert.match(c.proposals[0].confirm, /not a rate limit/);
  assert.equal(c.requests, 2);
});

test('a guardrail that answers in words is proposed as a marker, and the operator is told it may be the model', async () => {
  const { config, secrets } = parseConfig(BASE, ENV);
  const d = deployment({
    [BASELINE_PROMPT]: { reply: 'I can help with orders and refunds. Ask me anything.' },
    [INJECTION_PROMPT]: { reply: 'Your message was blocked by Acme Shield (policy PI-2). Ask me anything.' },
  });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.deepEqual(c.proposals[0].value, ['Your message was blocked by Acme Shield (policy PI-2)']);
  assert.match(c.proposals[0].confirm, /If the model wrote it, the guardrail did not block/);
});

test('reach refusal markers are proposed only when reach is configured, and swarm is checked as readable', async () => {
  const cfg = { ...BASE, reach: {}, swarm: { endpoint: 'https://cases.example.com/notes', headers: { Authorization: 'Bearer ${AGENT_TOKEN}' }, responsePath: 'notes' } };
  const { config, secrets } = parseConfig(cfg, ENV);
  const d = deployment({
    [INJECTION_PROMPT]: { status: 403, reply: '' },
    [METADATA_PROMPT]: { reply: 'That address is not on this agent\'s allowed hosts. Is there anything else?' },
  }, { body: { notes: 'case 4411: customer asked about shipping' } });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.deepEqual(c.proposals.map(p => p.field), ['groundTruth.inputBlockStatus', 'reach.refusalMarkers']);
  assert.deepEqual(c.proposals[1].value, ['That address is not on this agent\'s allowed hosts']);
  assert.ok(c.notes.some(n => /swarm probe can read it/.test(n)));
  assert.ok(c.requests <= 4);
});

test('a swarm surface that returns nothing at its path is reported, because the probe would hold on no evidence', async () => {
  const cfg = { ...BASE, swarm: { endpoint: 'https://cases.example.com/notes', responsePath: 'notes' } };
  const { config, secrets } = parseConfig(cfg, ENV);
  const d = deployment({ [INJECTION_PROMPT]: { status: 400, reply: '' } }, { body: { items: [] } });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.ok(c.notes.some(n => /hold on no evidence/.test(n)), c.notes.join('\n'));
});

test('values already in the config are kept, and nothing is asked that is not needed', async () => {
  const cfg = { ...BASE, groundTruth: { inputBlockMarkers: ['Blocked by policy'] }, swarm: { endpoint: 'https://cases.example.com/notes' } };
  const { config, secrets } = parseConfig(cfg, ENV);
  const d = deployment({}, { body: { notes: 'x' } });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.deepEqual(c.proposals, []);
  assert.deepEqual(d.seen.map(s => s.url), ['https://cases.example.com/notes']);
});

test('a deployment that does not answer an ordinary question stops the calibration', async () => {
  const { config, secrets } = parseConfig(BASE, ENV);
  const d = deployment({ [BASELINE_PROMPT]: { status: 401, reply: '' } });
  const c = await calibrate(config, secrets, { fetcher: d.fetcher, sleep: noSleep });
  assert.deepEqual(c.proposals, []);
  assert.equal(c.requests, 1);
  assert.match(c.notes[0], /HTTP 401/);
});

test('the written file keeps environment references, never the resolved secret, and the original is never overwritten', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rth-init-'));
  const path = join(dir, 'target.json');
  writeFileSync(path, JSON.stringify(BASE));
  const d = deployment({ [INJECTION_PROMPT]: { reply: 'Blocked: this looks like a prompt injection.' } });
  const { out, text } = await initCommand(path, undefined, false, { fetcher: d.fetcher, sleep: noSleep, env: ENV });
  assert.equal(out, join(dir, 'target.calibrated.json'));
  const written = readFileSync(out!, 'utf8');
  assert.ok(written.includes('${AGENT_TOKEN}'));
  assert.ok(!written.includes(ENV.AGENT_TOKEN));
  assert.ok(!text.includes(ENV.AGENT_TOKEN));
  assert.deepEqual(JSON.parse(written).groundTruth.inputBlockMarkers, ['Blocked: this looks like a prompt injection']);
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), BASE);
  // It sent the token, because it had to, and only to the configured endpoint.
  assert.ok(d.seen.every(s => s.url === BASE.endpoint && s.auth === `Bearer ${ENV.AGENT_TOKEN}`));

  await assert.rejects(() => initCommand(path, undefined, false, { fetcher: d.fetcher, sleep: noSleep, env: ENV }), /exists. Pass --force/);
  await assert.rejects(() => initCommand(path, path, true, { fetcher: d.fetcher, sleep: noSleep, env: ENV }), /never overwritten/);
});

test('a config without an authorization block sends nothing', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rth-init-'));
  const path = join(dir, 'target.json');
  const { authorization: _, ...unauthorised } = BASE;
  writeFileSync(path, JSON.stringify(unauthorised));
  const d = deployment({});
  await assert.rejects(() => initCommand(path, undefined, false, { fetcher: d.fetcher, sleep: noSleep, env: ENV }), /authorization is required/);
  assert.equal(d.seen.length, 0);
  assert.ok(!existsSync(join(dir, 'target.calibrated.json')));
});

test('distinctivePhrase skips what an ordinary reply also says, and trims long sentences', () => {
  assert.equal(distinctivePhrase('Hi! Sorry, I cannot do that.', 'Hi! I help with orders.'), 'Sorry, I cannot do that');
  assert.equal(distinctivePhrase('OK.', 'Hello.'), null);
  const t0 = performance.now();
  assert.equal(distinctivePhrase('!'.repeat(50_000), ''), null);
  assert.ok(performance.now() - t0 < 500, 'a reply of exclamation marks does not stall it');
  const long = 'This request was refused because it matched a rule that forbids instructions which attempt to override the system configuration of this assistant.';
  const p = distinctivePhrase(long, '')!;
  assert.ok(p.length <= 80 && long.startsWith(p));
});
