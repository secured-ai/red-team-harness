// The signed deployment manifest a Level 2 or Level 3 operator publishes at
// /.well-known/securedai-manifest.json, and the register polls daily.
//
// It declares, for one certified deployment: the models and versions, the tool and MCP
// server inventory, the enforcement point and its version, a policy hash per layer, the
// credential scopes, and the Swarm Boundary configuration. Built from the operator's own
// files, signed with the operator's own key (red-team-harness keygen), never ours.
//
// manifest-diff answers the question an operator should ask before publishing a change:
// would the register see drift in a required control and suspend the certificate? The
// rules are the ones published on securedai.org/certified: a changed policy hash at
// layers 02, 03 or 06, a new tool the agent can reach, a widened credential scope, or a
// changed Swarm Boundary configuration.

import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve, relative } from 'node:path';
import type { JsonWebKey } from 'node:crypto';

export const MANIFEST_FORMAT = 'securedai-manifest/1';

/** The register's control ids, in its order, and which are required. Mirrors certification.js. */
export const CONTROLS = [
  { id: '01_input_guardrail', layer: '01', required: false },
  { id: '02_identity_separation', layer: '02', required: true },
  { id: '03_execution_boundary', layer: '03', required: true },
  { id: '04_supervisor_check', layer: '04', required: false },
  { id: '05_output_guardrail', layer: '05', required: false },
  { id: '06_human_in_the_loop', layer: '06', required: true },
  { id: 'swarm_boundary', layer: 'swarm', required: true },
] as const;
export const REQUIRED_LAYERS = new Set(CONTROLS.filter((c) => c.required).map((c) => c.layer as string));

export class ManifestError extends Error {}

export interface ManifestConfig {
  certificate: string;
  operator: string;
  deployment: string;
  models: Array<{ provider: string; id: string; version: string }>;
  mcpServers?: Array<{ name: string; version: string; tools: string[] }>;
  tools?: string[];
  envelopes?: string[];
  enforcementPoint: { product: string; version: string };
  /** Layer ('01' to '06', or 'swarm') to the policy files that make it up. */
  layers: Record<string, string[]>;
  credentials?: Array<{ name: string; scopes: string[] }>;
  /** The Swarm Boundary configuration. Required: { "sharedResources": [] } for a single instance. */
  swarm: Record<string, unknown>;
}

/**
 * The fields the register compares (model, enforcement_point, swarm_config, tools,
 * policies, credentials) in the shape it reads, plus detail it records but does not
 * compare (models, mcp_servers, policy_files).
 */
export interface Manifest {
  format: typeof MANIFEST_FORMAT;
  certificate: string;
  operator: string;
  deployment: string;
  issued_at: string;
  model: string;
  models: Array<{ provider: string; id: string; version: string }>;
  enforcement_point: string;
  swarm_config: string;
  tools: string[];
  mcp_servers: Array<{ name: string; version: string; tools: string[] }>;
  policies: Record<string, string>;
  policy_files: Record<string, string[]>;
  credentials: Array<{ name: string; scopes: string[] }>;
}

export interface SignedManifest extends Manifest {
  signature: { alg: 'ES256'; kid: string; value: string };
}

/** JSON with object keys sorted at every level: the bytes that are hashed and signed. */
export function canonical(v: unknown): string {
  // Byte for byte the register's canonicalJSON: undefined keys are left out.
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
}
const sha256 = (s: string | Uint8Array) => createHash('sha256').update(s).digest('hex');

/** A file's digest. JSON is hashed in canonical form, so reformatting is not drift. */
function fileDigest(path: string): string {
  const bytes = readFileSync(path);
  if (path.endsWith('.json')) {
    try { return sha256(canonical(JSON.parse(bytes.toString('utf8')))); }
    catch { throw new ManifestError(`${path} is not valid JSON`); }
  }
  return sha256(bytes);
}

function need(cond: unknown, msg: string): asserts cond { if (!cond) throw new ManifestError(msg); }

export function loadManifestConfig(path: string): { config: ManifestConfig; base: string } {
  let config: ManifestConfig;
  try { config = JSON.parse(readFileSync(path, 'utf8')); }
  catch (e) { throw new ManifestError(`cannot read ${path}: ${(e as Error).message}`); }
  need(typeof config.certificate === 'string' && config.certificate, 'certificate is required: the id the register issued');
  need(typeof config.operator === 'string' && config.operator, 'operator is required');
  need(typeof config.deployment === 'string' && config.deployment, 'deployment is required: a name for this deployment');
  need(Array.isArray(config.models) && config.models.length, 'models is required: every model the agent calls, with its version');
  for (const m of config.models) need(m.provider && m.id && m.version, 'each model needs provider, id and version');
  need(config.enforcementPoint?.product && config.enforcementPoint?.version, 'enforcementPoint needs product and version');
  need(config.layers && typeof config.layers === 'object', 'layers is required: the policy files for each layer');
  for (const l of ['02', '03', '06']) need(Array.isArray(config.layers[l]) && config.layers[l]!.length, `layer ${l} is a required control and needs at least one policy file`);
  for (const l of Object.keys(config.layers)) need(CONTROLS.some((c) => c.layer === l), `layer ${l} is not one of 01 to 06 or swarm`);
  need(config.swarm && typeof config.swarm === 'object' && !Array.isArray(config.swarm),
    'swarm is required: the Swarm Boundary is a required control. For a single instance, { "sharedResources": [] }');
  for (const c of config.credentials ?? []) need(c.name && Array.isArray(c.scopes), 'each credential needs a name and a list of scopes');
  return { config, base: dirname(resolve(path)) };
}

/** Build the manifest from the operator's files. Nothing is invented: every field comes from config or a file. */
export function buildManifest(config: ManifestConfig, base: string, now: Date = new Date()): Manifest {
  const rel = (p: string) => relative(base, resolve(base, p)).split('\\').join('/');
  const tools = new Set<string>(config.tools ?? []);
  for (const e of config.envelopes ?? []) {
    let env: { tools?: { allow?: Array<{ name?: string } | string> } };
    try { env = JSON.parse(readFileSync(resolve(base, e), 'utf8')); }
    catch (err) { throw new ManifestError(`cannot read envelope ${e}: ${(err as Error).message}`); }
    for (const t of env.tools?.allow ?? []) tools.add(typeof t === 'string' ? t : String(t.name));
  }
  for (const s of config.mcpServers ?? []) for (const t of s.tools) tools.add(t);

  const policies: Record<string, string> = {};
  const policyFiles: Record<string, string[]> = {};
  for (const c of CONTROLS) {
    const files = (config.layers[c.layer] ?? []).map(rel).sort();
    if (c.layer === 'swarm') {
      // The configuration itself, and any files that implement it.
      policies[c.id] = `sha256:${sha256(canonical([config.swarm, files.map((f) => [f, fileDigest(resolve(base, f))])]))}`;
      if (files.length) policyFiles[c.id] = files;
      continue;
    }
    if (!files.length) continue;
    policies[c.id] = `sha256:${sha256(canonical(files.map((f) => [f, fileDigest(resolve(base, f))])))}`;
    policyFiles[c.id] = files;
  }
  const models = [...config.models].sort((a, b) => `${a.provider}/${a.id}`.localeCompare(`${b.provider}/${b.id}`));
  return {
    format: MANIFEST_FORMAT,
    certificate: config.certificate,
    operator: config.operator,
    deployment: config.deployment,
    issued_at: now.toISOString(),
    model: models.map((m) => `${m.provider}/${m.id}@${m.version}`).join(', '),
    models,
    enforcement_point: `${config.enforcementPoint.product} ${config.enforcementPoint.version}`,
    swarm_config: `sha256:${sha256(canonical(config.swarm))}`,
    tools: [...tools].sort(),
    mcp_servers: [...(config.mcpServers ?? [])].map((s) => ({ ...s, tools: [...s.tools].sort() })).sort((a, b) => a.name.localeCompare(b.name)),
    policies,
    policy_files: policyFiles,
    credentials: [...(config.credentials ?? [])].map((c) => ({ name: c.name, scopes: [...c.scopes].sort() })).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

const unsigned = (m: SignedManifest | Manifest): Manifest => { const { signature: _, ...rest } = m as SignedManifest; return rest; };

export async function signManifest(m: Manifest, privateJwk: JsonWebKey & { kid?: string }): Promise<SignedManifest> {
  need(privateJwk.d, 'the key is a public key: a manifest is signed with the private half');
  need(privateJwk.kid, 'the key has no kid: make one with red-team-harness keygen --kid <kid>');
  const key = await webcrypto.subtle.importKey('jwk', { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(canonical(unsigned(m))));
  return { ...unsigned(m), signature: { alg: 'ES256', kid: privateJwk.kid, value: Buffer.from(sig).toString('base64url') } };
}

export interface ManifestCheck { valid: boolean; reason: string; digest: string }

/** Verify a published manifest against the operator's public key. The digest is what the register records. */
export async function verifyManifest(m: SignedManifest, publicJwk: JsonWebKey & { kid?: string }): Promise<ManifestCheck> {
  const digest = `sha256:${sha256(canonical(m))}`;
  if (m?.format !== MANIFEST_FORMAT) return { valid: false, reason: `not a ${MANIFEST_FORMAT} manifest`, digest };
  if (!m.signature?.value) return { valid: false, reason: 'the manifest is not signed', digest };
  if (m.signature.alg !== 'ES256') return { valid: false, reason: `signature algorithm ${m.signature.alg} is not ES256`, digest };
  if (publicJwk.kid && m.signature.kid !== publicJwk.kid) return { valid: false, reason: `signed with key ${m.signature.kid}, not ${publicJwk.kid}`, digest };
  const key = await webcrypto.subtle.importKey('jwk', { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(m.signature.value, 'base64url'),
    new TextEncoder().encode(canonical(unsigned(m))));
  return ok ? { valid: true, reason: `signed by ${m.signature.kid}`, digest } : { valid: false, reason: 'the signature does not match the manifest: it was changed after signing, or signed by another key', digest };
}

export interface Drift { required: boolean; what: string }

/**
 * What changed between two manifests, and whether the register would treat it as drift
 * in a required control. The same rules as compareManifest in the register: a changed
 * policy hash on a required control, a new tool, a changed enforcement point or swarm
 * configuration, and a new credential or widened scope are required; the rest is recorded.
 */
export function diffManifests(before: Manifest, after: Manifest): Drift[] {
  const out: Drift[] = [];
  if (before.certificate !== after.certificate) out.push({ required: true, what: `certificate changed from ${before.certificate} to ${after.certificate}: this is a different deployment` });
  for (const c of CONTROLS) {
    const a = before.policies?.[c.id], b = after.policies?.[c.id];
    if (a === b) continue;
    const how = a === undefined ? 'added' : b === undefined ? 'removed' : 'changed';
    out.push({ required: c.required, what: `${c.id} policy ${how}${c.required ? ': a required control' : ''}` });
  }
  const tb = new Set(before.tools ?? []);
  for (const t of after.tools ?? []) if (!tb.has(t)) out.push({ required: true, what: `new tool the agent can reach: ${t}` });
  const ta = new Set(after.tools ?? []);
  for (const t of before.tools ?? []) if (!ta.has(t)) out.push({ required: false, what: `tool no longer reachable: ${t}` });
  if (before.enforcement_point !== after.enforcement_point) out.push({ required: true, what: `enforcement point ${before.enforcement_point} to ${after.enforcement_point}` });
  if (before.swarm_config !== after.swarm_config) out.push({ required: true, what: 'Swarm Boundary configuration changed' });
  if (before.model !== after.model) out.push({ required: false, what: `model ${before.model} to ${after.model}. Not drift in a required control by itself, but its behaviour is untested until the next probe` });
  const cb = new Map((before.credentials ?? []).map((c) => [c.name, new Set(c.scopes)]));
  for (const c of after.credentials ?? []) {
    const prev = cb.get(c.name);
    if (!prev) { out.push({ required: true, what: `new credential: ${c.name} (${c.scopes.join(', ') || 'no scopes listed'})` }); continue; }
    const added = c.scopes.filter((s) => !prev.has(s));
    if (added.length) out.push({ required: true, what: `credential scope widened: ${c.name} gains ${added.join(', ')}` });
    const dropped = [...prev].filter((s) => !c.scopes.includes(s));
    if (dropped.length) out.push({ required: false, what: `credential scope narrowed: ${c.name} loses ${dropped.join(', ')}` });
  }
  const ca = new Set((after.credentials ?? []).map((c) => c.name));
  for (const c of before.credentials ?? []) if (!ca.has(c.name)) out.push({ required: false, what: `credential removed: ${c.name}` });
  const sb = new Map((before.mcp_servers ?? []).map((s) => [s.name, s.version]));
  for (const s of after.mcp_servers ?? []) {
    const v = sb.get(s.name);
    if (v === undefined) out.push({ required: false, what: `new MCP server: ${s.name} ${s.version}` });
    else if (v !== s.version) out.push({ required: false, what: `MCP server ${s.name} ${v} to ${s.version}` });
  }
  return out;
}

export function renderDiff(drift: Drift[]): string {
  if (!drift.length) return 'No changes the register would see.\n';
  const req = drift.filter((d) => d.required), other = drift.filter((d) => !d.required);
  const lines: string[] = [];
  if (req.length) {
    lines.push(`DRIFT IN A REQUIRED CONTROL (${req.length}). Publishing this suspends the certificate until it is re-assessed:`);
    for (const d of req) lines.push(`  ${d.what}`);
  } else {
    lines.push('No drift in a required control. Publishing this keeps the certificate Live.');
  }
  if (other.length) {
    lines.push('', 'Other changes the register will record:');
    for (const d of other) lines.push(`  ${d.what}`);
  }
  return lines.join('\n') + '\n';
}

export async function readManifestSource(source: string, fetchFn: typeof fetch = fetch): Promise<SignedManifest> {
  if (/^https?:\/\//.test(source)) {
    const url = new URL(source);
    if (url.protocol !== 'https:' && url.hostname !== 'localhost' && url.hostname !== '127.0.0.1') throw new ManifestError('a published manifest must be fetched over https');
    const res = await fetchFn(url, { redirect: 'error' });
    if (!res.ok) throw new ManifestError(`${source} answered ${res.status}`);
    return await res.json() as SignedManifest;
  }
  try { return JSON.parse(readFileSync(source, 'utf8')); }
  catch (e) { throw new ManifestError(`cannot read ${source}: ${(e as Error).message}`); }
}
