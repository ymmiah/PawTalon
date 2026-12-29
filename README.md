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

Native single binary packaging is a later phase. Licence: AGPL-3.0-only (see LICENSE) plus commercial licence (see LICENSE-COMMERCIAL.md).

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
- CI: `.github/workflows/ci.yml` (Windows, macOS, Linux).
- Guide: `USER-GUIDE.html`. Changes: `CHANGELOG.md`.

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
