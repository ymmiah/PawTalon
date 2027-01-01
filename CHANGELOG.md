# Changelog

## 2.0.0-dev — 29 December 2026
- V2 hardening: 5 planted + 5 clean + 2 confounder objectives per class
  (60 total); inconclusive confounder evidence is never claimed.
- Encrypted calibration at rest, checkpoint backup generation/restore,
  zero-trust verification per objective, anomaly alerts/isolation,
  lookalike-host refusal, signed plan, plain errors, progress /100,
  measured performance, canonical V2 export.

## 1.0.0-dev — 28 December 2026
- Five flaw classes with proof standards and fix guides: record-access,
  auth-bypass, injection, decrypt, encrypt-write. 3 planted + 3 clean each.
- Provider-failure fallback chain with checkpoint around every model call,
  combined token cap, payload secret refusal, deterministic-only finish.
- Single-file package build, per-OS run scripts, CI workflow prepared
  locally (not pushed), V1 config example, large-print user guide.
- Three clean-reset V1 runs, packaged Linux smoke with pause/resume.

## Trial — 28 December 2026
- 10 planted + 10 clean record-access patterns, three clean-reset runs,
  10/10 proven, 0/10 false alarms each, config, HTML/JSON, export, scripts.

## Spike — 28 December 2026
- 4 planted record-access flaws proven 4/4, clean control 0, checkpoint
  resume, scope gate, guard, evidence chain, proof engine, verifier.

## 3.0.0-dev V3
- Eight flaw classes (added privilege-escalation, session-fixation,
  file-upload), 40/40/16 objectives, confounders inconclusive.
- Key separation (external key file or owner passphrase), exact-deadline
  boundary refusal, authorisation expiry + target pinning, budget
  profiles, redaction review approval before export, retention deletion.

## 4.0.0-dev V4 — 29 December 2026
- Eleven flaw classes (added csrf, open-redirect, rate-limit), 55/55/22
  objectives, 192/200 requests, confounders inconclusive, never claimed.
- Signed authorisation (owner key), signed export manifest with verifier,
  external anchor required for passphrase mode, concurrency lock,
  retention-age enforcement, corrupt-checkpoint fuzz hardening,
  target trust-boundary hardening, large-print dashboard, fix-retest command.
- V3 Windows smoke PASS recorded (owner PC, 40/40, 0 false alarms).

## 5.0.0-dev V5 — 29 December 2026
- Seventeen classes (added macro-autoexec, usb-autorun, persistence-dropper,
  ransomware-rename, keylogger-hook, infostealer-exfil), 85/85/34 objectives,
  288/300 requests, confounders inconclusive, never claimed.
- Inert simulated test samples only; never real malware. Detection proof or
  no claim; containment fix plus retest sample blocked.
- Guard request-cap ceiling raised 200 to 300 for V5 profiles; earlier modes
  keep their 200 caps.

## 6.0.0-dev V6 — 30 December 2026
- Twenty-five classes (added file-infector, email-worm, network-worm,
  banker-overlay, locker-note, leakware-note, adware-inject, rat-command),
  125/125/50 objectives, 384/400 requests, confounders inconclusive.
- Fourteen inert malware-marker classes; never real malware. Remaining
  mapped subtypes are the four never-claim layers (boot sector, kernel,
  firmware, bootkit): NOT TESTED / NO CLAIM.
- Guard request-cap ceiling raised 300 to 400 for V6 profiles.
- Speed: Guard HTTP opener cached (was rebuilding SSL context per request);
  V6 pacing standard 5/s, fast-local 25/s, gentle unchanged 1/s.

## 7.0.0-dev V7 — 30 December 2026
- Thirty-four classes (added price-tamper, negative-quantity, fake-payment,
  coupon-replay, signup-role, login-code-guess, prompt-injection,
  stored-xss-username, env-exposure), 170/170/68 objectives, 564/600 requests.
- Covers the 14 audit checks with existing classes; deterministic local
  logic, 0 tokens, no LLM/AI API needed, disposable target only.
- Guard request-cap ceiling raised 400 to 600 for V7 profiles.

## 8.0.0-dev V8 — 31 December 2026
- 160 classes (V7 34 + image-20 + 106 gap-audit simulated classes across
  web/API/cloud/container/container orchestration/CI/supply-chain/mobile/AI/messaging),
  800/800/320 objectives, 2076/2100 requests, 0 tokens, no LLM.
- Inert simulated payloads only; nothing fetched/executed/sent/deserialised
  for real. Never-claim register in code (NEVER_CLAIM): NOT TESTED.
- Guard request-cap ceiling raised 600 to 2100 for V8 profiles.

## 9.0.0-dev V9 — 31 December 2026
- Owner-authorised staging adapter, local first: signed scope gate binding
  exact origin + allowlisted hosts + expiry + request cap + rate; external
  targets refused without explicit signed staging authorisation; DNS/scope
  mismatch refused; redirects never followed.
- Ten read-only probe classes (headers, cookie flags, CORS, sensitive cache,
  error disclosure, env/debug path status with body never read, open
  redirect, two-account IDOR marker, version disclosure), GET/HEAD/OPTIONS
  only, destructive methods refused in code, secrets/tokens/markers never
  stored. Status-only evidence is a candidate, never a finding.
- Disposable loopback self-test: 50 planted + 50 clean + 20 confounders,
  132/150 requests, checkpoint pause/resume, fix-retest per class.
  0 tokens, no LLM.

## 10.0.0-dev V10 — 1 January 2027
- 174 classes: +14 from the Types-of-Cyberattacks image (social-engineering
  detection simulated, password spraying, SIM-swap change, inert
  cryptojacking/malvertising markers, MITM cert/TLS, session hijack,
  DNS spoofing, DDoS simulated rate only). 870/870 proven, 0 false alarms,
  0/348 confounder claims, 2244/2500 requests on Linux + packaged smoke.
- Shared Guard cap ceiling raised 2100 -> 2500 (earlier profiles unchanged).
- Never-claim register now 19 (added real-phishing-campaign,
  real-sim-swap-carrier, live-evil-twin).

## V10 CI fix — 1 January 2027 (run 53157238767)
- Guard cap ceiling is per-version again: shared default back to 2100
  (2101 raises, as the older regression test expects); V10 opts into 2500
  explicitly at its two Guard call sites, ceiling still enforced there.
- V10 profile deadlines scale with workload (pacing floor + 250ms/objective
  compute allowance, ~6x the 41ms/objective measured on Linux): gentle
  900->1300, standard 600->750, fast-local 300->600. Fixes Windows
  "guard: time budget reached".
- Checkpoint previous generation now rotates by atomic rename instead of a
  full copy write+fsync per save (V2 timed save and V10 checkpoint):
  identical prev bytes, half the write/fsync cycles per save. Fixes the
  Windows V2 checkpoint_write_ms_avg 72.43ms failure against the unchanged
  50ms threshold (Linux median 1.39ms before, 1.25ms after, 5 runs each).
- Full suite 16/16 modules PASS; packaged V10 smoke 870/870, 0/0,
  2244/2500, all gates true.
