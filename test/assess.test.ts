// The assessment scores. Files in, grades and reasons out; nothing contacted.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { assess, scoreRevocation, blastRadius, renderAssessment } from '../src/assess.ts';
import { main } from '../src/cli.ts';
import type { DrillResult } from '../src/drill.ts';

const AUTH = { scope: 's', authorizedBy: 'A <a@example.com>', date: '2026-11-27' };
const drill = (over: Partial<DrillResult>): DrillResult => ({
  credential: 'key', authorization: AUTH, verdict: 'held', evidence: 'x', budgetSeconds: 300, revokeStartedAt: '2026-11-27T00:00:00Z',
  uses: [{ name: 'the key', revokedAfterSeconds: 20, lastStatus: 401, polls: 3 }], ...over,
});

test('revocation grades by the slowest use, and says what was checked', () => {
  assert.equal(scoreRevocation(drill({})).grade, 'A');
  assert.match(scoreRevocation(drill({})).why, /the credential alone/);
  const minted = scoreRevocation(drill({ uses: [{ name: 'the key', revokedAfterSeconds: 20, lastStatus: 401, polls: 2 }, { name: 'session', revokedAfterSeconds: 400, lastStatus: 401, polls: 9 }] }));
  assert.equal(minted.grade, 'C');
  assert.equal(minted.seconds, 400);
  assert.match(minted.why, /including what was minted from it/);
  assert.equal(scoreRevocation(drill({ verdict: 'failed', uses: [{ name: 'session', revokedAfterSeconds: null, lastStatus: 200, polls: 40 }] })).grade, 'F');
  assert.equal(scoreRevocation(drill({ verdict: 'inconclusive', evidence: 'baseline failed' })).grade, null);
});

const OLD = {
  intent_envelope: '0.1', id: 'crm-agent', principal: { agent_identity: 'crm-agent' },
  tools: { allow: [{ name: 'search' }, { name: 'write' }] }, limits: { max_tool_calls: 10 }, on_no_response: 'deny',
};
const NEW = {
  intent_envelope: '0.2', id: 'refund-desk', principal: { agent_identity: 'refund-desk-agent' }, expires: '2027-06-30T23:59:59Z',
  tools: { allow: [{ name: 'orders_read' }, { name: 'issue_refund', constraints: { max_amount_usd: 500 } }] },
  data: { allow: ['orders:read'] }, egress: { allow: ['api.payments.example.com'], deny: ['169.254.0.0/16'] },
  credentials: { bind: 'task', max_lifetime_seconds: 900 }, amendment: { approvers: [{ id: 'dana', public_key: 'k' }], protected_tools: ['update_envelope'] },
  limits: { max_spend_usd: 3 }, escalate: [{ when: 'amount_usd > 200', to: 'lead' }], on_no_response: 'deny',
};

test('blast radius shows its reasons, and a 0.1 envelope reads as wide on egress and credentials', () => {
  const old = blastRadius(OLD);
  assert.equal(old.rating, 'wide');
  const factors = Object.fromEntries(old.factors.map(f => [f.factor, f.weight]));
  assert.equal(factors.egress, 'wide');
  assert.equal(factors.credentials, 'wide');
  assert.equal(factors.data, 'wide');
  assert.match(old.factors.find(f => f.factor === 'egress')!.why, /0.1 envelope cannot constrain egress/);
  assert.equal(blastRadius(NEW).rating, 'narrow');
});

test('GAO mapping says what is and is not evidenced, from the files alone', () => {
  const a = assess([drill({}), drill({ verdict: 'failed', uses: [{ name: 'k', revokedAfterSeconds: null, lastStatus: 200, polls: 1 }] })], [OLD, NEW]);
  assert.deepEqual(a.gao.map(g => g.status), ['partly evidenced', 'partly evidenced', 'partly evidenced']);
  assert.match(a.gao[0]!.evidence[0]!, /1 of 2 envelopes name actions that must reach a named person/);
  const text = renderAssessment(a);
  assert.match(text, /^Time to revoke/);
  assert.match(text, /WIDE\s+crm-agent/);
  assert.match(text, /GAO-27-108458/);
  assert.match(renderAssessment(assess([], [])), /Revocation is not scored, which is not the same as passing/);
});

test('the assess command reads files and writes the assessment', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rth-assess-'));
  writeFileSync(join(dir, 'd.json'), JSON.stringify(drill({})));
  writeFileSync(join(dir, 'e.json'), JSON.stringify(NEW));
  const out = join(dir, 'a.json');
  const write = process.stdout.write.bind(process.stdout);
  let printed = '';
  (process.stdout as any).write = (s: string) => { printed += s; return true; };
  const errw = process.stderr.write.bind(process.stderr);
  (process.stderr as any).write = () => true;
  try {
    assert.equal(await main(['assess', '--drills', join(dir, 'd.json'), '--envelopes', join(dir, 'e.json'), '--out', out]), 0);
  } finally { (process.stdout as any).write = write; (process.stderr as any).write = errw; }
  assert.match(printed, /A  key: every use refused within 20s/);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).blastRadius[0].rating, 'narrow');
});
