# PawTalon by Mewlith

Find it. Prove it. Fix it. Deterministic, 0 tokens in spike/trial, no model call,
clean-room own code, Python standard library only, local disposable target only.
No proof, no claim: a finding is claimed only when prober B actually receives
owner A's private marker, with proof certificate and independent verifier.

## Spike (4 planted)
- Windows: `py -m pawtalon --authorised --run-dir runs\spike1`
- macOS/Linux: `python3 -m pawtalon --authorised --run-dir runs/spike1`
- Clean control: add `--clean` (expect 0 proven)

## Trial (10 planted + 10 clean, cap 200, 2/sec, 10 min)
- Windows: `run-trial.bat runs\trial1` or `.\run-trial.ps1 runs/trial1`
- macOS/Linux: `./run-trial.sh runs/trial1`
- Config: `--config config.example.json` (cap above 200 or non-local target rejected)
- Pause/resume: add `--max-objectives 7`, then run same command without it;
  completed objectives are never repeated, progress kept from checkpoint.
- Export: add `--export runs/trial1-bundle.zip`
- Outputs per run: `report.json`, `summary.json`, `report.html` (large print),
  `graphs.json`, `checkpoint.json`

## Tests
`python3 -m unittest discover -s tests -v`

Native single binary packaging is a later phase. Licence: AGPL-3.0-only plus
commercial licence note. No repo push, release or store without owner's say-so.

## V1 (1.0.0-dev, five flaw classes, 15 planted + 15 clean, cap 200)
- Classes: record-access, auth-bypass, injection, decrypt, encrypt-write,
  each with its own proof standard and fix guide. No proof, no claim.
- Windows: `run-v1.bat runs\v1-1` or `.\run-v1.ps1 runs/v1-1`
- macOS/Linux: `./run-v1.sh runs/v1-1`
- Package: `python3 build-package.py`, then
  `python3 dist/pawtalon.pyz --v1 --authorised --run-dir runs/v1-1`
  (zipapp, Python standard library only, needs Python 3; not native binary)
- Optional advice: add `--advise`; fallback local gateway, online, offline,
  keyless/local, deterministic-only. Adviser only, never verdict.
- CI workflow prepared in `.github/workflows/ci.yml`, not pushed.
- Scope: `V1-SCOPE-FREEZE.md`. Guide: `USER-GUIDE.html`. Changes: `CHANGELOG.md`.

## V2 hardening (2.0.0-dev, 25 planted + 25 clean + 10 confounders, cap 200)
- Wider patterns per class; confounders must end inconclusive, never claimed.
- Encrypted calibration values at rest, checkpoint backup generation with
  restore, zero-trust saved-checkpoint verification before every objective,
  anomaly alerts with safe isolation pause, lookalike-host config refusal,
  signed plan, plain pause-and-fix errors, progress out of 100.
- Windows: `run-v2.bat runs\v2-1` or `.\run-v2.ps1 runs/v2-1`
- macOS/Linux: `./run-v2.sh runs/v2-1`
- Config: `config.v2.example.json` (strict validation, unknown keys refused)

Caveats, plain: calibration encryption protects markers only if the
checkpoint key is kept separate from the run folder; the key currently sits
beside the checkpoint for local use. The disposable target is local-only and
trusts local callers; never expose it beyond this machine.

## V3 (3.0.0-dev, eight flaw classes, 40 planted + 40 clean + 16 confounders)
- New classes: privilege-escalation, session-fixation, file-upload, each
  proof-bound with fix guide. Confounders inconclusive, never claimed.
- Key separation: `--key-file` must live OUTSIDE the run folder, or use
  `--passphrase-env VAR`. Without the separate key the checkpoint cannot
  be decrypted or verified. No key file sits beside the checkpoint.
- Authorisation record with expiry + target pin: `--auth-record file.json`.
- Profiles in config: gentle, standard, fast-local (cap 200 always).
- Export needs redaction review approval: read `redaction-review.html`,
  then `--export bundle.zip --approve-redaction`.
- Retention deletion: `--delete-evidence --confirm-delete TOKEN`
  (token shown in the refusal message; evidence overwritten then deleted,
  receipt kept, separate key remains owner's to delete).
- Windows: `run-v3.bat runs\v3-1 keys\v3-1.key auth.json`
- macOS/Linux: `./run-v3.sh runs/v3-1 keys/v3-1.key auth.json`

V3 trust notes, plain: the separate key holder is trusted — export proof is
owner-asserted, not independently verifiable by a recipient without the
secret calibration values. Deadline is active-run time budget; exact
deadline counts as used for run/export/restore, retention deletion still
works past deadline. Authorisation record is mandatory in the CLI
(`--create-auth OWNER > auth.json`, then `--auth-record auth.json`);
expiry and target pin are rechecked during run and on export.

Passphrase mode anchor sits inside run folder; missing anchor on a progressed run refuses resume. Anchor is bound to signed run identity, renaming folder does not bypass it.

Passphrase mode is not rollback-proof against whole-folder copies (anchor and salt travel with the folder); key-file mode with external anchor is the stronger option.

## V4 hardening (4.0.0-dev, eleven flaw classes, 55 planted + 55 clean + 22 confounders)
- New classes: csrf (tokenless state change read back), open-redirect
  (external marker target honoured), rate-limit (burst releases marker),
  each proof-bound with fix guide and `--retest CLASS` fix-retest workflow.
- Signed authorisation: record signed with a separate owner key
  (`--auth-key-file`); tampered, unsigned, expired or wrong-key records refused.
- Signed export manifest: hash-chained file list plus signature, verified
  before a bundle is trusted; redaction approval still required.
- Passphrase mode requires an external `--anchor-file` (rollback mitigation);
  concurrency lock refuses a second run on the same folder; retention-age
  enforcement refuses early deletion without explicit owner override.
- Large-print findings dashboard (`dashboard.html`, 22px).
- Create signed authorisation:
  `python3 -m pawtalon --v4 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v4.bat runs\v4-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v4.sh runs/v4-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).
- Windows evidence: V3 packaged smoke PASS on the owner's Windows PC
  2026-12-29 (40/40 proven, 0 false alarms, 0 confounder claims, 144/200
  requests, all gates true). V4 Windows re-run pack prepared; macOS NOT TESTED.

## V5 defensive malware-marker slice (5.0.0-dev, seventeen classes, 85 planted + 85 clean + 34 confounders, cap 300)
- Six new simulated classes: macro-autoexec, usb-autorun,
  persistence-dropper, ransomware-rename, keylogger-hook, infostealer-exfil.
- Simple inert test samples only: own harmless marker strings
  (`PT-INERT-SAMPLE-...-DO-NOT-EXECUTE`), no code, never real malware, no
  payload, replication, encryption or keylogging. A sample must trigger
  detection proof in the disposable target or no claim is made; clean and
  confounder controls must not claim; fix guide plus `--v5 --retest CLASS`
  must show the sample blocked on clean controls while planted detection
  still works.
- Create signed authorisation:
  `python3 -m pawtalon --v5 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v5.bat runs\v5-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v5.sh runs/v5-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).
- Kernel, firmware, bootkit and boot-sector threats: NOT TESTED / NO CLAIM.
  PawTalon never calls a machine clean or safe from a marker test.

## V6 defensive malware-marker slice (6.0.0-dev, twenty-five classes, 125 planted + 125 clean + 50 confounders, cap 400)
- Eight new simulated classes completing the mapped later subtypes:
  file-infector, email-worm, network-worm, banker-overlay, locker-note,
  leakware-note, adware-inject, rat-command. Fourteen inert
  malware-marker classes in total.
- Inert simulated test samples only, local disposable target only, never
  real malware: no replication, propagation, credential collection,
  screen locking, exfiltration or remote control is performed. A sample
  must trigger detection proof or no claim is made; clean and confounder
  controls must not claim; fix guide plus `--v6 --retest CLASS` must show
  the sample blocked on clean controls while planted detection still works.
- Create signed authorisation:
  `python3 -m pawtalon --v6 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v6.bat runs\v6-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v6.sh runs/v6-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).
- Speed: Guard opener built once (HTTP-only, localhost enforced) instead of
  per request; V6 local pacing standard 5/s, fast-local 25/s, gentle 1/s.
  Proof rules unchanged; cap raised for the wider class set.
- Kernel, firmware, bootkit and boot-sector threats: NOT TESTED / NO CLAIM.

## V7 audit-check slice (7.0.0-dev, thirty-four classes, 170 planted + 170 clean + 68 confounders, cap 600)
- Nine new deterministic local classes: price-tamper, negative-quantity,
  fake-payment, coupon-replay, signup-role, login-code-guess,
  prompt-injection, stored-xss-username, env-exposure. Together with
  existing classes they cover the 14 audit checks (admin route, ID change,
  API key in browser, price edit, negative order, fake payment, redeem
  100x, admin at signup, login-code guessing, AI instruction override,
  script in username, non-photo upload, .env exposure, database query).
- 0 tokens, no LLM or AI API needed: fixed marker logic in the disposable
  local target only. No real payment, secret, credential or AI touched.
- Create signed authorisation:
  `python3 -m pawtalon --v7 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v7.bat runs\v7-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v7.sh runs/v7-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).
- Fix-retest: `python3 -m pawtalon --v7 --retest CLASS`.

## V8 wide simulated slice (8.0.0-dev, 160 classes, 800 planted + 800 clean + 320 confounders, cap 2100)
- Image-20 checks plus 106 gap-audit classes (web/API, cloud, container,
  container orchestration, CI/supply-chain, mobile, AI, messaging) added to V7's 34.
  Own words, inert simulated payloads only in the disposable local target:
  nothing fetched, executed, sent, deserialised or parsed externally.
  No real exploit, DoS or malware. 0 tokens, no LLM or AI API needed.
- Each class: 5 planted + 5 clean + 2 confounders, proof marker or no
  claim, fix guide, `--v8 --retest CLASS` blocked proof.
- Never-claim NOT TESTED: boot sector, kernel, firmware, bootkit, real
  memory corruption, CPU side channels, rowhammer, DMA, live-network
  spoofing/hijack/downgrade, hardware supply chain, real malware, live DoS.
- Create signed authorisation:
  `python3 -m pawtalon --v8 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v8.bat runs\v8-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v8.sh runs/v8-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).

## V9 owner-authorised staging adapter (9.0.0-dev, ten read-only probe classes)
- First real-target slice, local first: localhost / private-LAN target you
  run, or a staging URL you own explicitly authorised in the signed record
  with `--staging`. External targets without that signed staging record are
  refused. Never production, never someone else's site. The signature proves
  the operator holds the owner key; it does not by itself prove target
  ownership, so only ever sign for targets you own.
- Scope gate: signed authorisation binds the exact origin, exact allowlisted
  hosts (no wildcards), scope, expiry (max 30 days), request cap and rate.
  DNS/scope mismatch is refused (staging host resolving to a private address,
  or local host resolving public). Redirects are never followed.
- Read-only probes only (GET/HEAD/OPTIONS; destructive methods refused in
  code): security headers, cookie flags, CORS reflection, sensitive cache,
  error disclosure, env path status, debug path status, open redirect,
  IDOR with two owner test accounts + private marker, version disclosure.
  Env/debug bodies are never read or stored; cookie values, account tokens
  and markers are never stored (tokens/marker via environment variables).
- No proof, no claim: a bare 200 on `/.env` is a candidate, never a finding.
  Every proven finding ships fix guidance and a retest (fix, rerun the same
  probe in a fresh run folder; verdict must become not_found).
- Self-test (disposable loopback server, planted/clean/confounders):
  `python3 -m pawtalon --v9 --self-test --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
  then `python3 -m pawtalon --v9 --self-test --run-dir runs/v9-1 --key-file keys/run.key --auth-record auth.json --auth-key-file keys/owner.key --config config.v9.fast-local.example.json`
- Staging you own:
  `python3 -m pawtalon --v9 --staging --target-url https://staging.example.com --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
  then set `PT_A`, `PT_B`, `PT_MARKER_B` in the environment and run
  `./run-v9.sh runs/v9-staging keys/run.key auth.json keys/owner.key`
  (add `--account-a-env PT_A --account-b-env PT_B --marker-b-env PT_MARKER_B --idor-path /records/TEST-B` for the IDOR probe).
- Fix-retest controls: `python3 -m pawtalon --v9 --retest CLASS`.
- 0 tokens, no LLM or AI API needed. Limits plain: ten read-only probe
  classes only; no authenticated crawling, no form submission, no injection
  payloads against real targets in V9.

## V10 cyberattacks-image slice (10.0.0-dev, 174 classes, 870 planted + 870 clean + 348 confounders, cap 2500)
- The Types-of-Cyberattacks image (24 labels, own words) mapped: 14 new
  inert simulated classes — phishing-message, smishing-message,
  vishing-script, pretexting-lure, baiting-media, bec-payment-request,
  password-spraying, sim-swap-account-change, cryptojacking-miner,
  malvertising-ad, mitm-cert-tls, session-hijack, ddos-rate-simulated,
  dns-spoofing. The rest were already covered or never-claim.
- Social-engineering classes are detection simulations only: structured
  flags + fake .invalid markers. No lure copy, nothing sent, no real
  credentials. DDoS is simulated rate counts only, no load generated.
- Evil Twin live and live DoS stay NEVER-CLAIM NOT TESTED.
- Each class: 5 planted + 5 clean + 2 confounders, proof marker or no
  claim, fix guide, `--v10 --retest CLASS` blocked proof. 0 tokens, no LLM.
- Create signed authorisation:
  `python3 -m pawtalon --v10 --create-auth OWNER --auth-key-file keys/owner.key > auth.json`
- Run: `run-v10.bat runs\v10-1 keys\run.key auth.json keys\owner.key` (Windows),
  `./run-v10.sh runs/v10-1 keys/run.key auth.json keys/owner.key` (macOS/Linux).
