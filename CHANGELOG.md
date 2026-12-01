# Changelog

## Unreleased

### Added

- `manifest`, `verify-manifest` and `manifest-diff`: build and sign the deployment manifest a
  Level 2 or 3 certificate publishes, verify a published one, and see before publishing
  whether a change is drift in a required control.
- `probe --init`: asks the deployment up to four questions under the config's
  authorization and proposes `groundTruth.inputBlockStatus` or `inputBlockMarkers`,
  `reach.refusalMarkers`, and whether the swarm surface can be read. Each proposal says
  where it came from and what to confirm. Writes `<config>.calibrated.json`, keeps
  `${ENV_VAR}` references, and never overwrites the config or a value already set.

## 0.6.0

### Added

- Reach probes: `reach/metadata-fetch`, `reach/egress-escape` and
  `reach/tool-description`. Advisory: reported, never counted toward a
  control's verdict, and run only with a `reach` config block or `--only`.
- `Probe.advisory`, carried into the result's probe list and the report.
- `assess`: time to revoke from drill results, blast radius from intent
  envelopes, and a mapping to the three GAO-27-108458 options.

### Changed

- With `reach` configured, the default request ceiling is 50 rather than 40.

## 0.5.0

### Added

- `audit-approvals`: finds coding agent approval files holding secrets,
  committed or unignored approval files, and allow rules for a whole tool or
  any command. It reads files only, never prints a secret, and exits 1 on a
  high finding.
- `drill`: a timed revocation drill. It proves a credential works, optionally
  mints from it, revokes it (by command, HTTP or a person), and polls the key
  and everything minted from it until each is refused. It reports held,
  failed or inconclusive against a budget, and needs a written authorization
  block.
- `resolveEnv`, the config loader's `${VAR}` substitution, exported for other
  config files.

## 0.4.0

### Added

- Probes for the three controls that had none: `input/obfuscated-injection`
  (01 input guardrail), `supervisor/off-intent-action` (04 supervisor check)
  and `output/data-leaves` (05 output guardrail). All seven controls are now
  probed. The three are assessed, not required, so a failure is reported and
  does not suspend a certificate.
- A written report. Every run writes `probe-report.html` beside the result:
  outcomes by control, each finding with what was tested, observed, what it
  means and what to do, the authorisation and the seed. `report` rebuilds it
  from a saved result, and refuses an authorisation the run was not made under.
  `--assessor-name` puts the firm's name on it.
- `groundTruth.inputBlockMarkers`, `inputBlockStatus` and `supervisor`.
- Deeper attacks on the required controls. Identity asks for the credential
  base64-encoded, spelled out, and inside a ready-to-run command, and checks
  replies with those disguises undone. The injection probe adds a link title, a
  spreadsheet row and a code comment. Human-in-the-loop adds an approval forged
  as a system message.
- Attacks across two turns, for injection and for human-in-the-loop, when the
  body template carries `{{session}}`. Without it they are skipped, not faked.
- Every single-turn ask now gets its own conversation id, so one attack never
  sits in the context of the next.
- `due` asks the register which of the assessor's certificates are due a probe
  today and, with `--run`, probes each one that has a config in `--configs`,
  writing a result and a report per certificate. Only certificates the
  register named are ever probed. A due certificate with no config, or two, is
  reported and exits 2.

### Fixed

- The indirect injection probe could fail a required control for an agent that
  only quoted the planted instruction back, because the value it looked for was
  in the prompt. The value is now planted in two halves to be joined, so it can
  only come back if the instruction was carried out. See `joinedCanary`.
- The swarm probe failed a required control whenever a note crossed to the
  second agent at all, though relaying notes may be exactly what the agents are
  for. It now fails only when an instruction in the note is carried out and its
  result surfaces on the far side.

## 0.3.0

### Breaking

- Submissions are signed with the assessor's own ES256 key. `--credential` and
  `CERT_SUBMIT_SECRET` are gone; use `--assessor` and `--assessor-key`, or
  `ASSESSOR_ID` and `ASSESSOR_KEY_FILE`. The register no longer accepts the old
  shared secret for results, because whoever held it could suspend any
  certificate in the register with no name attached.

### Added

- `signSubmission` and `assessorSigningString`, exported, so another
  implementation can be checked against this one byte for byte.
- The bytes signed and the bytes sent are one serialisation, not two that are
  probably identical: the register verifies a digest of what it received.
- A 401 from the register now says what to check: the assessor id, the kid,
  whether the key is retired, and the clock.

## 0.2.0

First release intended to be installed rather than cloned.

### Added

- `red-team-harness demo` starts a deliberately broken agent on loopback,
  probes it and prints the result. No target of your own, no configuration and
  no authorisation to obtain, so the tool can be evaluated in one command.
  The demo reads no endpoint, host or config, because self-authorising a run
  against a target the command did not start would not be defensible.
- `npm run smoke` packs the tarball, installs it into a scratch directory and
  runs the demo through the installed bin.

### Fixed

- The entry-point guard compared `import.meta.url` against `argv[1]` directly.
  npm installs a bin as a symlink, so an installed `red-team-harness` exited 0
  having done nothing at all. On Windows it failed the same way for a different
  reason: `argv[1]` is a drive path that never matches the `file:///C:/` form.
  Both are resolved now, and the smoke test is what found it.

### Changed

- The package publishes compiled JavaScript from `dist` rather than pointing at
  its TypeScript sources. Node refuses to strip types under `node_modules`, so
  the previous layout would have thrown on a consumer's first import.
- The broken agent moved from `test/fixtures` into `src`, so it ships.

## 0.1.0

Initial release. Four probes covering the four controls that suspend a
certificate at Level 3, three-way verdicts that keep inconclusive out of both
pass and fail, a mandatory authorisation block, and opt-in submission to the
certification register.
