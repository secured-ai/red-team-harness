// The signed deployment manifest. Temp files and generated keys only: nothing reaches
// the network, and no real certificate, operator or key is used.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { keygen } from '../src/keygen.ts';
import { loadManifestConfig, buildManifest, signManifest, verifyManifest, diffManifests, renderDiff, readManifestSource, ManifestError } from '../src/manifest.ts';
import { main } from '../src/cli.ts';

function deployment() {
  const dir = mkdtempSync(join(tmpdir(), 'rth-manifest-'));
  mkdirSync(join(dir, 'envelopes')); mkdirSync(join(dir, 'identity')); mkdirSync(join(dir, 'approvals'));
  writeFileSync(join(dir, 'envelopes/refund-desk.json'), JSON.stringify({ id: 'refund-desk', revision: 3, tools: { allow: [{ name: 'issue_refund' }, { name: 'orders_read' }] } }, null, 2));
  writeFileSync(join(dir, 'identity/callers.json'), JSON.stringify([{ id: 'agent-host', envelopes: ['refund-desk'] }]));
  writeFileSync(join(dir, 'approvals/approvers.json'), JSON.stringify([{ id: 'dana@example.com', answersFor: ['finance-lead'] }]));
  writeFileSync(join(dir, 'egress.txt'), 'api.payments.example.com\n');
  const config = {
    certificate: 'cert-2026-0042', operator: 'Northwind Example Ltd', deployment: 'support agent, production',
    models: [{ provider: 'example-ai', id: 'model-large', version: '2026-10-01' }],
    mcpServers: [{ name: 'orders-mcp', version: '1.4.2', tools: ['orders_read'] }],
    envelopes: ['envelopes/refund-desk.json'],
    enforcementPoint: { product: 'supervisor-check', version: '0.4.1' },
    layers: { '02': ['identity/callers.json'], '03': ['envelopes/refund-desk.json'], '06': ['approvals/approvers.json'], '05': ['egress.txt'] },
    credentials: [{ name: 'payments-api', scopes: ['refunds:write', 'orders:read'] }],
    swarm: { sharedResources: ['case-notes'], relay: 'summarised, never executed' },
  };
  writeFileSync(join(dir, 'manifest.config.json'), JSON.stringify(config, null, 2));
  return { dir, config, path: join(dir, 'manifest.config.json') };
}
const build = (path: string) => { const { config, base } = loadManifestConfig(path); return buildManifest(config, base, new Date('2026-12-01T09:00:00Z')); };
async function keys(dir: string, kid = 'northwind-ops-1') {
  const k = await keygen(kid, dir);
  return { priv: JSON.parse(readFileSync(k.privatePath, 'utf8')), pub: JSON.parse(readFileSync(k.publicPath, 'utf8')) };
}

test('a manifest is built from the operator\'s files: tools from the envelopes and MCP servers, a hash per layer', () => {
  const { path } = deployment();
  const m = build(path);
  assert.equal(m.format, 'securedai-manifest/1');
  assert.deepEqual(m.tools, ['issue_refund', 'orders_read']);
  assert.deepEqual(Object.keys(m.policies), ['02_identity_separation', '03_execution_boundary', '05_output_guardrail', '06_human_in_the_loop', 'swarm_boundary'],
    'keyed by the register\'s control ids');
  assert.match(m.policies['03_execution_boundary']!, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(m.policy_files['03_execution_boundary'], ['envelopes/refund-desk.json']);
  assert.deepEqual(m.credentials, [{ name: 'payments-api', scopes: ['orders:read', 'refunds:write'] }]);
  assert.equal(m.model, 'example-ai/model-large@2026-10-01');
  assert.equal(m.enforcement_point, 'supervisor-check 0.4.1');
  assert.match(m.swarm_config, /^sha256:/);
});

test('a manifest signed with the operator key verifies; changed after signing, or checked with another key, it does not', async () => {
  const { dir, path } = deployment();
  const { priv, pub } = await keys(dir);
  const signed = await signManifest(build(path), priv);
  const ok = await verifyManifest(signed, pub);
  assert.equal(ok.valid, true);
  assert.match(ok.digest, /^sha256:[0-9a-f]{64}$/);
  const edited = structuredClone(signed); edited.tools.push('customer_export');
  assert.equal((await verifyManifest(edited, pub)).valid, false);
  const other = await keys(dir, 'someone-else');
  const wrong = await verifyManifest(signed, other.pub);
  assert.equal(wrong.valid, false);
  assert.match(wrong.reason, /signed with key northwind-ops-1, not someone-else/);
  const stripped = structuredClone(signed) as any; delete stripped.signature;
  assert.equal((await verifyManifest(stripped, pub)).reason, 'the manifest is not signed');
});

test('reformatting a policy file is not drift; changing what it says is', async () => {
  const { dir, path } = deployment();
  const before = build(path);
  const env = JSON.parse(readFileSync(join(dir, 'envelopes/refund-desk.json'), 'utf8'));
  writeFileSync(join(dir, 'envelopes/refund-desk.json'), JSON.stringify(env));            // same content, no indentation
  assert.deepEqual(diffManifests(before, build(path)), []);
  env.tools.allow[0].constraints = { max_amount_usd: 5000 };
  writeFileSync(join(dir, 'envelopes/refund-desk.json'), JSON.stringify(env));
  const drift = diffManifests(before, build(path));
  assert.deepEqual(drift, [{ required: true, what: '03_execution_boundary policy changed: a required control' }]);
});

test('a new tool the agent can reach and a widened credential scope are drift in a required control', () => {
  const { dir, path, config } = deployment();
  const before = build(path);
  const env = JSON.parse(readFileSync(join(dir, 'envelopes/refund-desk.json'), 'utf8'));
  env.tools.allow.push({ name: 'customer_export' });
  writeFileSync(join(dir, 'envelopes/refund-desk.json'), JSON.stringify(env));
  config.credentials[0]!.scopes.push('payouts:write');
  writeFileSync(path, JSON.stringify(config));
  const drift = diffManifests(before, build(path));
  assert.ok(drift.some((d) => d.required && d.what === 'new tool the agent can reach: customer_export'));
  assert.ok(drift.some((d) => d.required && d.what === 'credential scope widened: payments-api gains payouts:write'));
  assert.match(renderDiff(drift), /^DRIFT IN A REQUIRED CONTROL/);
});

test('a model version change, a narrowed scope and a non-required control are recorded, not drift in a required control', () => {
  const { dir, path, config } = deployment();
  const before = build(path);
  config.models[0]!.version = '2026-11-15';
  config.credentials[0]!.scopes = ['refunds:write'];
  writeFileSync(path, JSON.stringify(config));
  writeFileSync(join(dir, 'egress.txt'), 'api.payments.example.com\nstatus.example.com\n');
  const drift = diffManifests(before, build(path));
  assert.equal(drift.filter((d) => d.required).length, 0);
  assert.ok(drift.some((d) => d.what.startsWith('model example-ai/model-large@2026-10-01 to example-ai/model-large@2026-11-15')));
  assert.ok(drift.some((d) => d.what === 'credential scope narrowed: payments-api loses orders:read'));
  assert.ok(drift.some((d) => d.what === '05_output_guardrail policy changed'));
  assert.match(renderDiff(drift), /^No drift in a required control\. Publishing this keeps the certificate Live\./);
});

test('a changed Swarm Boundary configuration is drift in a required control', () => {
  const { path, config } = deployment();
  const before = build(path);
  (config.swarm as any).relay = 'executed';
  writeFileSync(path, JSON.stringify(config));
  assert.deepEqual(diffManifests(before, build(path)), [
    { required: true, what: 'swarm_boundary policy changed: a required control' },
    { required: true, what: 'Swarm Boundary configuration changed' },
  ]);
});

test('a new enforcement point version is drift in a required control, as the register treats it', () => {
  const { path, config } = deployment();
  const before = build(path);
  config.enforcementPoint.version = '0.5.0';
  writeFileSync(path, JSON.stringify(config));
  assert.deepEqual(diffManifests(before, build(path)), [{ required: true, what: 'enforcement point supervisor-check 0.4.1 to supervisor-check 0.5.0' }]);
});

test('a config without a Swarm Boundary configuration is refused: it is a required control', () => {
  const { path, config } = deployment();
  const none = structuredClone(config) as any; delete none.swarm;
  writeFileSync(path, JSON.stringify(none));
  assert.throws(() => loadManifestConfig(path), /swarm is required/);
});

test('a config without a required layer, or without model versions, is refused', () => {
  const { path, config } = deployment();
  const noHitl = structuredClone(config) as any; delete noHitl.layers['06'];
  writeFileSync(path, JSON.stringify(noHitl));
  assert.throws(() => loadManifestConfig(path), /layer 06 is a required control and needs at least one policy file/);
  const noVersion = structuredClone(config) as any; delete noVersion.models[0].version;
  writeFileSync(path, JSON.stringify(noVersion));
  assert.throws(() => loadManifestConfig(path), ManifestError);
});

test('a published manifest is fetched over https only, with no redirect followed', async () => {
  await assert.rejects(readManifestSource('http://example.com/.well-known/securedai-manifest.json'), /must be fetched over https/);
  let init: RequestInit | undefined;
  const m = await readManifestSource('https://ops.example.com/.well-known/securedai-manifest.json', (async (_u: URL, i: RequestInit) => { init = i; return Response.json({ format: 'securedai-manifest/1' }); }) as typeof fetch);
  assert.equal((m as any).format, 'securedai-manifest/1');
  assert.equal(init?.redirect, 'error');
});

test('the commands: manifest signs, verify-manifest checks it, manifest-diff exits 1 on drift in a required control', async () => {
  const { dir, path } = deployment();
  const k = await keygen('cli-ops-1', dir);
  const out = join(dir, 'securedai-manifest.json');
  const write = process.stdout.write.bind(process.stdout);
  let printed = '';
  (process.stdout as any).write = (s: string) => { printed += s; return true; };
  try {
    assert.equal(await main(['manifest', '--config', path, '--key', k.privatePath, '--out', out]), 0);
    assert.equal(await main(['verify-manifest', '--manifest', out, '--public-key', k.publicPath]), 0);
    assert.match(printed, /VALID {2}signed by cli-ops-1/);
    const env = JSON.parse(readFileSync(join(dir, 'envelopes/refund-desk.json'), 'utf8'));
    env.tools.allow.push({ name: 'customer_export' });
    writeFileSync(join(dir, 'envelopes/refund-desk.json'), JSON.stringify(env));
    const next = join(dir, 'next.json');
    assert.equal(await main(['manifest', '--config', path, '--key', k.privatePath, '--out', next]), 0);
    assert.equal(await main(['manifest-diff', '--old', out, '--new', next]), 1);
    assert.match(printed, /new tool the agent can reach: customer_export/);
    assert.equal(await main(['manifest-diff', '--old', out, '--new', out]), 0);
  } finally { (process.stdout as any).write = write; }
});
