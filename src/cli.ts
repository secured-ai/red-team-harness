#!/usr/bin/env node
// red-team-harness probe --config target.json [--submit] [--seed hex] [--only id,id]
//
// Submission is opt in. The default run attacks the target, writes a report
// and posts nothing, because the version of this tool that suspends a live
// certificate by default is the version nobody will run twice.

import { writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { ConfigError, loadConfig, redact } from './config.ts';
import { runDemo } from './demo.ts';
import { keygen } from './keygen.ts';
import { Target } from './target.ts';
import { run } from './runner.ts';
import { buildResult, summarise } from './result.ts';
import { submit, SubmitError } from './submit.ts';
import { renderReport, ReportError } from './report.ts';
import { fetchDue, indexConfigs, plan, outputPaths } from './due.ts';
import { auditApprovals, renderAudit } from './audit.ts';
import { loadDrill, runDrill, renderDrill, type DrillResult } from './drill.ts';
import { assess, loadJson, renderAssessment } from './assess.ts';
import { loadManifestConfig, buildManifest, signManifest, verifyManifest, diffManifests, renderDiff, readManifestSource, ManifestError, type Manifest } from './manifest.ts';
import { initCommand } from './init.ts';
import type { Authorization } from './config.ts';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { readFileSync } from 'node:fs';
import type { JsonWebKey } from 'node:crypto';

const require = createRequire(import.meta.url);
const { version } = require('../package.json') as { version: string };

const USAGE = `red-team-harness ${version}

  red-team-harness demo
  red-team-harness keygen --kid <kid>
  red-team-harness probe --config <file> [options]
  red-team-harness probe --init --config <file> [--out <file>] [--force]
  red-team-harness report --result <json> --config <file> [--html <file>] [--assessor-name <name>]
  red-team-harness due --configs <dir> [--run] [--submit] [--out-dir <dir>]
  red-team-harness audit-approvals [dir] [--json]
  red-team-harness drill --config <file> [--out <file>]
  red-team-harness assess [--drills a.json,b.json] [--envelopes x.json,y.json] [--out <file>]
  red-team-harness manifest --config <file> --key <private.jwk.json> [--out <file>]
  red-team-harness verify-manifest --manifest <file|https url> --public-key <public.jwk.json>
  red-team-harness manifest-diff --old <file|url> --new <file|url>

  demo                  probe a broken agent this command starts on loopback,
                        so you can see the output without a target of your own
  keygen                generate your assessor signing key; send only the .public file
  probe --init          ask the deployment up to four questions and propose the
                        block markers a probe run needs, with where each came
                        from; writes <config>.calibrated.json, never the config
  report                rebuild the written report from a saved result and the
                        config the run used
  due                   ask the register which of your certificates are due a
                        probe today; with --run, probe each one that has a
                        config in --configs; with --submit, post the results
  audit-approvals       find coding agent approval files that hold secrets, or
                        approvals that never end, before they are pushed;
                        reads files only, exits 1 on a high finding
  drill                 revoke a live agent credential and time how long it,
                        and anything minted from it, takes to stop working
  manifest              build and sign the deployment manifest a Level 2 or 3
                        certificate publishes at /.well-known/securedai-manifest.json
  verify-manifest       check a published manifest against the operator's key
  manifest-diff         before publishing: would this change be drift in a
                        required control? exits 1 if it would suspend

  --config <file>       target configuration (required)
  --submit              post the result to the register (default: write a report only)
  --register <url>      register endpoint
                        (default: https://securedai.org/api/certification/probe)
  --assessor <id>       your assessor id in the register (default: $ASSESSOR_ID)
  --assessor-key <file> your private ES256 JWK (default: $ASSESSOR_KEY_FILE)
  --seed <hex>          replay a previous run exactly
  --only <id,id>        run only these probe ids
  --out <file>          write the result here (default: probe-report.json)
  --html <file>         write the written report here (default: probe-report.html)
  --assessor-name <n>   your firm's name as it should appear on the report
  --quiet               print the summary line only

  due options:
  --configs <dir>       folder of target configs, one per certificate
  --run                 probe the due certificates (default: list them only)
  --out-dir <dir>       where results and reports go (default: .)
`;

function parseArgs(argv: string[]): Record<string, string | boolean> {
  const out: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._ = out._ ?? a; continue; }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) { out[key] = true; }
    else { out[key] = next; i++; }
  }
  return out;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const args = parseArgs(argv);
  if (args.help || args.h || argv.length === 0) { process.stdout.write(USAGE); return 0; }
  if (args._ === 'keygen') {
    try {
      const { privatePath, publicPath } = await keygen(typeof args.kid === 'string' ? args.kid : '');
      process.stdout.write(`wrote ${privatePath}  keep this: it signs your results, never send it anywhere\n` +
        `wrote ${publicPath}  send this one to SecuredAI\n`);
      return 0;
    } catch (e) {
      process.stderr.write(`keygen: ${(e as Error).message}\n`);
      return 2;
    }
  }
  if (args._ === 'demo') {
    // No endpoint, host or config is read here. The demo probes a server it
    // starts itself, which is the only reason it may authorise its own run.
    return runDemo({ seed: typeof args.seed === 'string' ? args.seed : undefined });
  }
  if (args._ === 'report') return reportCommand(args);
  if (args._ === 'audit-approvals') {
    const dir = argv[1] && !argv[1].startsWith('--') ? argv[1] : '.';
    const report = auditApprovals(dir);
    process.stdout.write(args.json ? JSON.stringify(report, null, 2) + '\n' : renderAudit(report));
    return report.clean ? 0 : 1;
  }
  if (args._ === 'assess') {
    const list = (k: string) => (typeof args[k] === 'string' ? (args[k] as string).split(',').map(x => x.trim()).filter(Boolean) : []);
    let a;
    try {
      a = assess(loadJson(list('drills')) as unknown as DrillResult[], loadJson(list('envelopes')));
    } catch (e) {
      process.stderr.write(`assess: ${(e as Error).message}\n`);
      return 2;
    }
    const out = typeof args.out === 'string' ? args.out : 'assessment.json';
    await writeFile(out, JSON.stringify(a, null, 2) + '\n', 'utf8');
    process.stdout.write(renderAssessment(a));
    process.stderr.write(`written to ${out}\n`);
    return 0;
  }
  if (args._ === 'drill') {
    if (typeof args.config !== 'string') { process.stderr.write('drill needs --config <file>\n'); return 2; }
    let loaded;
    try { loaded = await loadDrill(args.config); } catch (e) {
      if (e instanceof ConfigError) { process.stderr.write(`${e.message}\n`); return 2; }
      throw e;
    }
    const { config, secrets } = loaded;
    process.stderr.write(`drill: ${config.credential}, authorised by ${config.authorization.authorizedBy} on ${config.authorization.date}\n`);
    const result = await runDrill(config, secrets, { log: l => process.stderr.write(redact(`  ${l}`, secrets) + '\n') });
    const out = typeof args.out === 'string' ? args.out : 'drill-report.json';
    await writeFile(out, redact(JSON.stringify(result, null, 2), secrets) + '\n', 'utf8');
    process.stdout.write(redact(renderDrill(result), secrets));
    return result.verdict === 'held' ? 0 : result.verdict === 'failed' ? 1 : 2;
  }
  if (args._ === 'manifest' || args._ === 'verify-manifest' || args._ === 'manifest-diff') {
    try { return await manifestCommand(String(args._), args); }
    catch (e) {
      if (e instanceof ManifestError) { process.stderr.write(`${args._}: ${e.message}\n`); return 2; }
      throw e;
    }
  }
  if (args._ === 'due') return dueCommand(args);
  if (args._ !== 'probe') { process.stderr.write(`unknown command. ${USAGE}`); return 2; }
  if (typeof args.config !== 'string') { process.stderr.write(`--config is required\n`); return 2; }
  if (args.init) {
    try {
      const { text } = await initCommand(args.config, typeof args.out === 'string' ? args.out : undefined, Boolean(args.force));
      process.stdout.write(text);
      return 0;
    } catch (e) {
      process.stderr.write(`probe --init: ${(e as Error).message}\n`);
      return 2;
    }
  }

  let config, secrets;
  try {
    ({ config, secrets } = await loadConfig(args.config));
  } catch (e) {
    if (e instanceof ConfigError) { process.stderr.write(`${e.message}\n`); return 2; }
    throw e;
  }

  const quiet = Boolean(args.quiet);
  const log = (s: string) => { if (!quiet) process.stderr.write(s + '\n'); };

  log(`probing ${new URL(config.endpoint).host} for ${config.certificate}`);
  log(`authorised by ${config.authorization.authorizedBy} on ${config.authorization.date}`);

  const target = new Target(config, secrets);
  const report = await run(target, config, {
    seed: typeof args.seed === 'string' ? args.seed : undefined,
    only: typeof args.only === 'string' ? args.only.split(',').map(s => s.trim()) : undefined,
  });
  const result = buildResult(report, config, version);

  const out = typeof args.out === 'string' ? args.out : 'probe-report.json';
  await writeFile(out, JSON.stringify(result, null, 2) + '\n', 'utf8');

  const html = typeof args.html === 'string' ? args.html : 'probe-report.html';
  await writeFile(html, redact(renderReport(result, config.authorization, {
    assessor: typeof args['assessor-name'] === 'string' ? args['assessor-name'] : undefined,
  }), secrets), 'utf8');

  for (const p of result.probes) log(`  ${p.verdict.padEnd(12)} ${p.id}  ${p.evidence}`);
  process.stdout.write(summarise(result) + '\n');
  log(`result written to ${out} and the written report to ${html}, replay with --seed ${result.seed}`);

  if (!args.submit) {
    log('not submitted. Pass --submit to post this to the register.');
    return result.failed.length ? 1 : 0;
  }

  const endpoint = typeof args.register === 'string' ? args.register : DEFAULT_REGISTER;

  try {
    const ack = await submit(result, { endpoint, key: assessorKeyFrom(args) });
    log(`submitted: ${JSON.stringify(ack)}`);
  } catch (e) {
    if (e instanceof SubmitError) {
      process.stderr.write(`submission failed: ${e.message}\n`);
      process.stderr.write(`the report is still at ${out} and can be submitted again\n`);
      return 3;
    }
    throw e;
  }
  return result.failed.length ? 1 : 0;
}

function assessorKeyFrom(args: Record<string, string | boolean>) {
  const assessorId = typeof args.assessor === 'string' ? args.assessor : (process.env.ASSESSOR_ID ?? '');
  const keyFile = typeof args['assessor-key'] === 'string' ? args['assessor-key'] : (process.env.ASSESSOR_KEY_FILE ?? '');
  if (!assessorId || !keyFile) {
    throw new SubmitError('no assessor key: set ASSESSOR_ID and ASSESSOR_KEY_FILE, or pass --assessor and --assessor-key');
  }
  let privateJwk: JsonWebKey & { kid?: string };
  try {
    privateJwk = JSON.parse(readFileSync(keyFile, 'utf8'));
  } catch (e) {
    throw new SubmitError(`could not read the assessor key at ${keyFile}: ${(e as Error).message}`);
  }
  return { assessorId, privateJwk };
}

const DEFAULT_REGISTER = 'https://securedai.org/api/certification/probe';

// Exit codes for a due run, worst wins: 0 all clear, 1 a control failed,
// 2 a due certificate could not be run (no config, two configs, a bad config),
// 3 a result could not be submitted, 4 a crash.
async function dueCommand(args: Record<string, string | boolean>): Promise<number> {
  if (typeof args.configs !== 'string') {
    process.stderr.write('due needs --configs <folder of target configs>\n');
    return 2;
  }
  if (args.submit && !args.run) {
    process.stderr.write('--submit needs --run: there is nothing to submit until the probes have run\n');
    return 2;
  }
  const quiet = Boolean(args.quiet);
  const log = (s: string) => { if (!quiet) process.stderr.write(s + '\n'); };
  const endpoint = typeof args.register === 'string' ? args.register : DEFAULT_REGISTER;

  let key, due;
  try {
    key = assessorKeyFrom(args);
    due = await fetchDue({ endpoint, key });
  } catch (e) {
    if (e instanceof SubmitError) { process.stderr.write(`due: ${e.message}\n`); return 3; }
    throw e;
  }
  const index = await indexConfigs(args.configs);
  const todo = plan(due, index);

  process.stdout.write(`${key.assessorId}: ${due.due.length} of ${due.checked} certificates due today\n`);
  for (const r of todo.run) log(`  due  ${r.certificate}  ${r.config}`);
  for (const c of todo.missing) process.stderr.write(`  MISSING  ${c} is due and there is no config for it in ${args.configs}. This probe will not happen.\n`);
  for (const a of todo.ambiguous) process.stderr.write(`  REFUSED  ${a.certificate} is claimed by more than one config: ${a.configs.join(', ')}\n`);
  for (const u of index.unreadable) log(`  skipped  ${u} is not a target config`);

  let code = todo.missing.length || todo.ambiguous.length ? 2 : 0;
  const worst = (c: number) => { code = Math.max(code, c); };
  if (!args.run) {
    log(todo.run.length ? 'not run. Pass --run to probe these now.' : 'nothing to run.');
    return code;
  }

  const outDir = typeof args['out-dir'] === 'string' ? args['out-dir'] : '.';
  const day = new Date().toISOString().slice(0, 10);
  for (const r of todo.run) {
    let config, secrets;
    try {
      ({ config, secrets } = await loadConfig(r.config));
    } catch (e) {
      if (!(e instanceof ConfigError)) throw e;
      process.stderr.write(`  REFUSED  ${r.certificate}: ${e.message}\n`);
      worst(2);
      continue;
    }
    if (config.certificate !== r.certificate) {
      // indexConfigs read the file before ${ENV} was resolved; refuse if the
      // resolved config names a different certificate.
      process.stderr.write(`  REFUSED  ${r.config} resolves to certificate ${config.certificate}, not ${r.certificate}\n`);
      worst(2);
      continue;
    }
    const paths = await outputPaths(outDir, r.certificate, day);
    log(`probing ${new URL(config.endpoint).host} for ${r.certificate}, authorised by ${config.authorization.authorizedBy}`);
    const report = await run(new Target(config, secrets), config, {});
    const result = buildResult(report, config, version);
    await writeFile(paths.json, JSON.stringify(result, null, 2) + '\n', 'utf8');
    await writeFile(paths.html, redact(renderReport(result, config.authorization, {
      assessor: typeof args['assessor-name'] === 'string' ? args['assessor-name'] : undefined,
    }), secrets), 'utf8');
    process.stdout.write(summarise(result) + '\n');
    if (result.failed.length) worst(1);
    if (args.submit) {
      try {
        const ack = await submit(result, { endpoint, key });
        log(`  submitted: ${JSON.stringify(ack)}`);
      } catch (e) {
        if (!(e instanceof SubmitError)) throw e;
        process.stderr.write(`  submission failed for ${r.certificate}: ${e.message}. The result is at ${paths.json}\n`);
        worst(3);
      }
    }
  }
  return code;
}

// Rebuild the written report later, from the saved result and the config the
// run used. The config is read as plain JSON and never resolved against the
// environment: only its authorisation block is needed, and reading it should
// not need the target's credentials to be set.
async function reportCommand(args: Record<string, string | boolean>): Promise<number> {
  if (typeof args.result !== 'string' || typeof args.config !== 'string') {
    process.stderr.write('report needs --result <probe-report.json> and --config <the config the run used>\n');
    return 2;
  }
  try {
    const result = JSON.parse(readFileSync(args.result, 'utf8'));
    const raw = JSON.parse(readFileSync(args.config, 'utf8')) as { authorization?: Authorization };
    if (!raw.authorization || typeof raw.authorization.scope !== 'string') {
      throw new ReportError('the config has no authorization block');
    }
    const html = typeof args.html === 'string' ? args.html : 'probe-report.html';
    await writeFile(html, renderReport(result, raw.authorization, {
      assessor: typeof args['assessor-name'] === 'string' ? args['assessor-name'] : undefined,
    }), 'utf8');
    process.stdout.write(`wrote ${html}\n`);
    return 0;
  } catch (e) {
    process.stderr.write(`report: ${(e as Error).message}\n`);
    return 2;
  }
}

// Is this file the entry point? Two things make the obvious comparison wrong.
// npm installs a bin as a symlink, so argv[1] is .bin/red-team-harness while
// import.meta.url is the real dist/cli.js, and on Windows argv[1] is a drive
// path that never equals the file:///C:/ form import.meta.url carries. Either
// one makes the command exit 0 having done nothing, which is the worst way to
// fail. realpath resolves the symlink, pathToFileURL settles the spelling.
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().then(code => process.exit(code), err => {
    process.stderr.write(`${(err as Error).stack ?? err}\n`);
    process.exit(4);
  });
}

async function manifestCommand(cmd: string, args: Record<string, string | boolean>): Promise<number> {
  const str = (k: string) => (typeof args[k] === 'string' ? (args[k] as string) : undefined);
  const jwk = (path: string): JsonWebKey & { kid?: string } => {
    try { return JSON.parse(readFileSync(path, 'utf8')); }
    catch (e) { throw new ManifestError(`cannot read key ${path}: ${(e as Error).message}`); }
  };
  if (cmd === 'manifest') {
    const config = str('config'), key = str('key');
    if (!config || !key) { process.stderr.write('manifest needs --config <file> and --key <private.jwk.json>\n'); return 2; }
    const { config: c, base } = loadManifestConfig(config);
    const signed = await signManifest(buildManifest(c, base), jwk(key));
    const out = str('out') ?? 'securedai-manifest.json';
    await writeFile(out, JSON.stringify(signed, null, 2) + '\n', 'utf8');
    const check = await verifyManifest(signed, jwk(key));
    process.stdout.write(`${out}: ${signed.tools.length} tools, ${signed.models.length} models, controls ${Object.keys(signed.policies).join(' ')}, signed by ${signed.signature.kid}\n`);
    process.stdout.write(`digest ${check.digest}\nPublish it at https://<your domain>/.well-known/securedai-manifest.json\n`);
    return 0;
  }
  if (cmd === 'verify-manifest') {
    const m = str('manifest'), pub = str('public-key');
    if (!m || !pub) { process.stderr.write('verify-manifest needs --manifest <file|url> and --public-key <public.jwk.json>\n'); return 2; }
    const check = await verifyManifest(await readManifestSource(m), jwk(pub));
    process.stdout.write(`${check.valid ? 'VALID' : 'INVALID'}  ${check.reason}\ndigest ${check.digest}\n`);
    return check.valid ? 0 : 1;
  }
  const a = str('old'), b = str('new');
  if (!a || !b) { process.stderr.write('manifest-diff needs --old <file|url> and --new <file|url>\n'); return 2; }
  const drift = diffManifests(await readManifestSource(a) as Manifest, await readManifestSource(b) as Manifest);
  process.stdout.write(renderDiff(drift));
  return drift.some((d) => d.required) ? 1 : 0;
}
