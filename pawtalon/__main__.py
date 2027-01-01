import argparse, json, sys
from .core import run_spike
from .trial import run_trial, load_config, export_run
from .v1 import run_v1, load_v1_config, VERSION
from .v2 import run_v2, load_v2_config, PawtalonError, export_v2, VERSION as V2_VERSION
from .v3 import run_v3, load_v3_config, export_v3, delete_evidence, load_authorisation, make_authorisation, restore_v3, target_pin, VERSION as V3_VERSION
from .v4 import (run_v4, load_v4_config, export_v4, delete_evidence_v4, restore_v4,
                 retest_v4, load_owner_key, make_authorisation as make_auth_v4,
                 load_authorisation as load_auth_v4, target_pin as target_pin_v4,
                 VERSION as V4_VERSION)
from .v5 import (run_v5, load_v5_config, export_v5, delete_evidence_v5, restore_v5,
                 retest_v5, load_owner_key as load_owner_key5,
                 make_authorisation as make_auth_v5,
                 load_authorisation as load_auth_v5, target_pin as target_pin_v5,
                 VERSION as V5_VERSION)
from .v6 import (run_v6, load_v6_config, export_v6, delete_evidence_v6, restore_v6,
                 retest_v6, load_owner_key as load_owner_key6,
                 make_authorisation as make_auth_v6,
                 load_authorisation as load_auth_v6, target_pin as target_pin_v6,
                 VERSION as V6_VERSION)
from .v7 import (run_v7, load_v7_config, export_v7, delete_evidence_v7, restore_v7,
                 retest_v7, load_owner_key as load_owner_key7,
                 make_authorisation as make_auth_v7,
                 load_authorisation as load_auth_v7, target_pin as target_pin_v7,
                 VERSION as V7_VERSION)
from .v8 import (run_v8, load_v8_config, export_v8, delete_evidence_v8, restore_v8,
                 retest_v8, load_owner_key as load_owner_key8,
                 make_authorisation as make_auth_v8,
                 load_authorisation as load_auth_v8, target_pin as target_pin_v8,
                 VERSION as V8_VERSION)
from .v9 import (run_v9_selftest, run_v9_staging, load_v9_config, retest_v9,
                 make_authorisation as make_auth_v9,
                 load_authorisation as load_auth_v9, VERSION as V9_VERSION)
from .v10 import (run_v10, load_v10_config, export_v10, delete_evidence_v10, restore_v10,
                 retest_v10, load_owner_key as load_owner_key10,
                 make_authorisation as make_auth_v10,
                 load_authorisation as load_auth_v10, target_pin as target_pin_v10,
                 VERSION as V10_VERSION)

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="pawtalon",
        description="PawTalon by Mewlith. Find it. Prove it. Fix it. "
                    "Local disposable target only. No proof, no claim.")
    p.add_argument("--version", action="store_true", help="show version and exit")
    p.add_argument("--run-dir", default="runs/spike1",
                   help="run folder; checkpoint inside it resumes progress")
    p.add_argument("--clean", action="store_true", help="clean target, expect 0 proven")
    p.add_argument("--authorised", action="store_true",
                   help="confirm this is your authorised disposable local target")
    p.add_argument("--trial", action="store_true", help="trial: 10 planted + 10 clean")
    p.add_argument("--v1", action="store_true", help="V1: five flaw classes")
    p.add_argument("--v2", action="store_true",
                   help="V2 hardening: wider patterns, confounders, encrypted "
                        "calibration, anomaly alerts")
    p.add_argument("--progress", action="store_true",
                   help="print progress out of 100 to stderr while running")
    p.add_argument("--advise", action="store_true",
                   help="optional model advice via fallback chain (deterministic if none)")
    p.add_argument("--config", default=None, help="JSON config file")
    p.add_argument("--max-objectives", type=int, default=None,
                   help="pause when N objectives done in total (absolute count, checkpoint resume)")
    p.add_argument("--export", default=None, help="export run folder to zip")
    p.add_argument("--anomaly-limit", type=int, default=1,
                   help="V2: pause and isolate after this many anomalies")
    p.add_argument("--acknowledge-anomaly", action="store_true",
                   help="V2: resume after reviewing anomaly alerts")
    p.add_argument("--v3", action="store_true",
                   help="V3: eight classes, key separation, authorisation expiry/pinning")
    p.add_argument("--key-file", default=None,
                   help="V3: key file OUTSIDE run folder (created on first run)")
    p.add_argument("--passphrase-env", default=None,
                   help="V3: environment variable holding owner passphrase")
    p.add_argument("--auth-record", default=None,
                   help="V3: authorisation record JSON with expiry and target pin")
    p.add_argument("--approve-redaction", action="store_true",
                   help="V3: owner approved redaction review, allow export")
    p.add_argument("--delete-evidence", action="store_true",
                   help="V3: retention deletion of run evidence (needs confirm)")
    p.add_argument("--confirm-delete", default=None,
                   help="V3: deletion confirm token from owner record")
    p.add_argument("--create-auth", default=None, metavar="OWNER",
                   help="V3: print authorisation record JSON for OWNER")
    p.add_argument("--auth-days", type=float, default=7,
                   help="V3: authorisation validity days for --create-auth")
    p.add_argument("--restore", action="store_true",
                   help="V3: restore previous checkpoint generation")
    p.add_argument("--v4", action="store_true", help="V4: eleven classes, signed authorisation, signed export")
    p.add_argument("--v5", action="store_true", help="V5: seventeen classes incl. inert simulated malware-sample detection, signed authorisation")
    p.add_argument("--v6", action="store_true", help="V6: twenty-five classes, fourteen inert malware-marker classes, signed authorisation")
    p.add_argument("--v7", action="store_true", help="V7: thirty-four classes incl. nine audit classes, signed authorisation")
    p.add_argument("--v8", action="store_true", help="V8: 160 classes incl. image-20 and gap-audit simulated classes, signed authorisation, 0 tokens no LLM")
    p.add_argument("--v9", action="store_true", help="V9: owner-authorised staging adapter, read-only probes, signed scope gate, 0 tokens no LLM")
    p.add_argument("--v10", action="store_true", help="V10: 174 classes incl. cyberattacks-image simulated classes, signed authorisation, 0 tokens no LLM")
    p.add_argument("--self-test", action="store_true", help="V9: disposable loopback self-test server (planted/clean/confounders)")
    p.add_argument("--target-url", default=None, help="V9: bare origin you own, e.g. https://staging.example.com or http://127.0.0.1:8080")
    p.add_argument("--allow-host", action="append", default=None, help="V9: extra exact allowlisted host (repeatable, no wildcards)")
    p.add_argument("--staging", action="store_true", help="V9: explicitly authorise an external staging URL you own (never production)")
    p.add_argument("--max-requests", type=int, default=150, help="V9: signed request cap for --create-auth")
    p.add_argument("--rate", type=float, default=None, help="V9: signed requests/sec cap for --create-auth")
    p.add_argument("--account-a-env", default=None, help="V9: env var holding test account A token (never stored)")
    p.add_argument("--account-b-env", default=None, help="V9: env var holding test account B token (never stored)")
    p.add_argument("--marker-b-env", default=None, help="V9: env var holding B private marker (never stored)")
    p.add_argument("--idor-path", default=None, help="V9: fixed relative path of B marker record, e.g. /records/TEST-B")
    p.add_argument("--auth-key-file", default=None, help="V4: owner signing key file outside run folder")
    p.add_argument("--anchor-file", default=None, help="V4: external anchor file (required with passphrase)")
    p.add_argument("--retest", default=None, metavar="CLASS", help="V4: fix-retest one class on clean controls")
    p.add_argument("--early-delete-override", action="store_true", help="V4: owner early retention deletion override")
    p.add_argument("--show-delete-token", action="store_true",
                   help="V3: print deletion confirm token for run folder")
    a = p.parse_args(argv)
    if sum(bool(x) for x in (a.trial, a.v1, a.v2, a.v3, a.v4, a.v5, a.v6, a.v7, a.v8, a.v9, a.v10)) > 1 or (a.clean and (a.trial or a.v1 or a.v2 or a.v3 or a.v4 or a.v5 or a.v6 or a.v7 or a.v8 or a.v9 or a.v10)) \
            or (a.advise and (a.v2 or a.v3 or a.v4 or a.v5 or a.v6 or a.v7 or a.v8 or a.v9 or a.v10)):
        p.error("choose one mode only: spike, --trial, --v1, --v2, --v3, --v4, --v5, --v6, --v7, --v8, --v9 or --v10")
    if a.max_objectives is not None and a.max_objectives < 0:
        p.error("--max-objectives must be zero or more")
    if a.anomaly_limit < 1:
        p.error("--anomaly-limit must be at least 1")
    if not a.v2 and (a.anomaly_limit != 1 or a.acknowledge_anomaly):
        p.error("--anomaly-limit/--acknowledge-anomaly are V2 only")
    if not (a.v3 or a.v4 or a.v5 or a.v6 or a.v7 or a.v8 or a.v9 or a.v10) and (a.key_file or a.passphrase_env or a.auth_record
                     or a.approve_redaction or a.delete_evidence or a.confirm_delete or a.create_auth or a.restore or a.show_delete_token or a.auth_key_file or a.anchor_file or a.retest or a.early_delete_override):
        p.error("key/auth/redaction/deletion options are V3/V4/V5/V6/V7/V8/V9/V10 only")
    if not a.v9 and (a.self_test or a.target_url or a.allow_host or a.staging
                     or a.account_a_env or a.account_b_env or a.marker_b_env
                     or a.idor_path or a.rate is not None or a.max_requests != 150):
        p.error("self-test/target-url/allow-host/staging/account/marker/idor options are V9 only")
    if a.v9 and (a.export or a.delete_evidence or a.restore or a.show_delete_token
                 or a.approve_redaction or a.anchor_file or a.passphrase_env
                 or a.early_delete_override or a.confirm_delete or a.authorised):
        p.error("V9 supports --create-auth, run and --retest only; no export/delete/restore")
    if a.v3 and (a.auth_key_file or a.anchor_file or a.retest or a.early_delete_override):
        p.error("--auth-key-file/--anchor-file/--retest/--early-delete-override are V4/V5/V6/V7/V8 only")
    _actions = [bool(a.retest), bool(a.create_auth), a.restore, a.delete_evidence,
                bool(a.export), a.show_delete_token]
    if sum(_actions) > 1:
        p.error("choose one action only: --retest, --create-auth, --restore, --delete-evidence, --export or --show-delete-token")
    if a.version and (sum(_actions) > 0 or a.v10 or a.v9 or a.v8 or a.v7 or a.v6 or a.v5 or a.v4 or a.v3 or a.v2 or a.v1 or a.trial
                      or a.clean or a.config or a.key_file or a.passphrase_env
                      or a.auth_record or a.auth_key_file or a.max_objectives is not None):
        p.error("--version cannot be combined with other options")
    if a.retest and (a.anchor_file or a.progress or a.auth_days != 7 or a.passphrase_env):
        p.error("--retest takes only --v4/--v5/--v6/--v7/--v8/--v9/--v10, --retest CLASS and optional --config")
    if a.show_delete_token and (a.key_file or a.auth_record or a.auth_key_file
                                or a.config or a.max_objectives is not None or a.passphrase_env):
        p.error("--show-delete-token takes only the mode and --run-dir")
    if a.create_auth and not a.v9 and (a.auth_record or a.passphrase_env
                          or a.max_objectives is not None or a.progress):
        p.error("--create-auth does not take auth-record/passphrase/max-objectives/progress")
    if a.restore and (a.auth_record or a.auth_key_file):
        p.error("--restore does not take authorisation options; run key only")
    if a.retest and (a.max_objectives is not None or a.key_file or a.auth_record or a.auth_key_file):
        p.error("--retest does not take run/key/auth options")
    if not a.delete_evidence and a.confirm_delete:
        p.error("--confirm-delete needs --delete-evidence")
    if not a.export and a.approve_redaction:
        p.error("--approve-redaction needs --export")
    if not a.delete_evidence and a.early_delete_override:
        p.error("--early-delete-override needs --delete-evidence")
    if a.retest is not None and not a.retest.strip():
        p.error("--retest needs a class name")
    if (a.v4 or a.v5 or a.v6 or a.v7 or a.v8 or a.v9 or a.v10) and a.authorised:
        p.error("--authorised is not used with --v4/--v5/--v6/--v7/--v8/--v9/--v10; signed authorisation is required")
    import math as _math
    if not _math.isfinite(a.auth_days) or not (0 < a.auth_days <= 90):
        p.error("--auth-days must be more than 0 and at most 90")
    if a.version:
        print(f"PawTalon {V10_VERSION} (V9 {V9_VERSION}, V8 {V8_VERSION}, V7 {V7_VERSION}, V6 {V6_VERSION}, V5 {V5_VERSION}, V4 {V4_VERSION}, V3 {V3_VERSION}, V2 {V2_VERSION}, V1 {VERSION})"); return 0
    auth = "owner-authorised disposable local target" if a.authorised else None
    last = [-1]
    def progress(pct, done, total):
        if a.progress and pct // 10 != last[0] // 10:
            last[0] = pct
            print(f"Progress {pct}/100 ({done}/{total} objectives)",
                  file=sys.stderr)
    passphrase = None
    if a.passphrase_env:
        import os as _os
        passphrase = _os.environ.get(a.passphrase_env)
        if not passphrase:
            p.error(f"environment variable {a.passphrase_env} is empty")
    # V5 shares V4 signed-auth CLI shape; select implementations once
    _run, _load_cfg, _export, _delete, _restore, _retest = (
        (run_v10, load_v10_config, export_v10, delete_evidence_v10, restore_v10, retest_v10)
        if a.v10 else
        (run_v8, load_v8_config, export_v8, delete_evidence_v8, restore_v8, retest_v8)
        if a.v8 else
        (run_v7, load_v7_config, export_v7, delete_evidence_v7, restore_v7, retest_v7)
        if a.v7 else
        (run_v6, load_v6_config, export_v6, delete_evidence_v6, restore_v6, retest_v6)
        if a.v6 else
        (run_v5, load_v5_config, export_v5, delete_evidence_v5, restore_v5, retest_v5)
        if a.v5 else (run_v4, load_v4_config, export_v4, delete_evidence_v4, restore_v4, retest_v4))
    _load_owner = load_owner_key10 if a.v10 else load_owner_key8 if a.v8 else load_owner_key7 if a.v7 else load_owner_key6 if a.v6 else load_owner_key5 if a.v5 else load_owner_key
    _make_auth = make_auth_v10 if a.v10 else make_auth_v8 if a.v8 else make_auth_v7 if a.v7 else make_auth_v6 if a.v6 else make_auth_v5 if a.v5 else make_auth_v4
    _load_auth = load_auth_v10 if a.v10 else load_auth_v8 if a.v8 else load_auth_v7 if a.v7 else load_auth_v6 if a.v6 else load_auth_v5 if a.v5 else load_auth_v4
    _pin = target_pin_v10 if a.v10 else target_pin_v8 if a.v8 else target_pin_v7 if a.v7 else target_pin_v6 if a.v6 else target_pin_v5 if a.v5 else target_pin_v4
    if a.v5 or a.v6 or a.v7 or a.v8 or a.v10: a.v4 = True
    try:
        if a.v9 and a.retest:
            if a.target_url or a.staging or a.allow_host or a.account_a_env or a.account_b_env or a.marker_b_env or a.idor_path or a.self_test:
                p.error("--v9 --retest takes only CLASS and optional --config")
            print(json.dumps(retest_v9(a.retest, config=load_v9_config(a.config) if a.config else None), indent=2)); return 0
        if a.v9 and a.create_auth:
            import time as _t
            if not a.create_auth.strip():
                p.error("--create-auth needs a non-blank owner name")
            if a.config:
                load_v9_config(a.config)
            target = a.target_url or ("http://127.0.0.1" if a.self_test else None)
            if not target:
                p.error("V9 --create-auth needs --target-url you own, or --self-test")
            allow = list(a.allow_host or [])
            if a.self_test and "allowlisted.example.invalid" not in allow:
                allow.append("allowlisted.example.invalid")
            rate = a.rate if a.rate is not None else (100.0 if a.self_test else 5.0)
            owner_key = load_owner_key8(a.auth_key_file, create=True)
            print(json.dumps(make_auth_v9(a.create_auth, _t.time() + a.auth_days * 86400,
                                          owner_key, target, allow_hosts=allow,
                                          staging=a.staging, self_test=a.self_test,
                                          max_requests=a.max_requests,
                                          rate_per_sec=rate), indent=2))
            return 0
        if a.v9:
            if not a.auth_record or not a.auth_key_file:
                p.error("--v9 run requires --auth-record and --auth-key-file (signed scope gate); create with --v9 --self-test --create-auth OWNER --auth-key-file keys/owner.key > auth.json")
            owner_key = load_owner_key8(a.auth_key_file)
            record = load_auth_v9(a.auth_record, owner_key)
            if a.target_url and a.target_url.rstrip("/") != record["target_origin"]:
                p.error("--target-url does not match the signed authorisation target; re-authorise")
            cfg9 = load_v9_config(a.config) if a.config else None
            if a.self_test:
                r = run_v9_selftest(a.run_dir, auth_record=record, owner_key=owner_key,
                                    config=cfg9, max_objectives=a.max_objectives,
                                    progress=progress, key_file=a.key_file,
                                    owner_key_file=a.auth_key_file, auth_path=a.auth_record)
            else:
                import os as _os9
                def _env(name):
                    if not name: return None
                    val = _os9.environ.get(name)
                    if not val: p.error(f"environment variable {name} is empty")
                    return val
                r = run_v9_staging(a.run_dir, auth_record=record, owner_key=owner_key,
                                   config=cfg9, max_objectives=a.max_objectives,
                                   progress=progress, key_file=a.key_file,
                                   owner_key_file=a.auth_key_file, auth_path=a.auth_record,
                                   account_a_token=_env(a.account_a_env),
                                   account_b_token=_env(a.account_b_env),
                                   marker_b=_env(a.marker_b_env),
                                   idor_path=a.idor_path)
            print(json.dumps(r, indent=2))
            return 3 if r.get("status") == "complete-gates-failed" else 0
        if a.v4 and a.retest:
            print(json.dumps(_retest(a.retest, config=_load_cfg(a.config)), indent=2)); return 0
        if a.v4 and a.create_auth:
            import time as _t
            if not a.create_auth.strip():
                p.error("--create-auth needs a non-blank owner name")
            if a.config:
                _load_cfg(a.config)
            _check_sep = __import__("pawtalon.v10" if a.v10 else "pawtalon.v8" if a.v8 else "pawtalon.v7" if a.v7 else "pawtalon.v6" if a.v6 else "pawtalon.v5" if a.v5 else "pawtalon.v4", fromlist=["_check_key_separation"])._check_key_separation
            _check_sep(a.run_dir, a.key_file, a.auth_key_file, a.anchor_file, None)
            owner_key = _load_owner(a.auth_key_file, create=True)
            if a.key_file:
                import os as _os2
                if _os2.path.exists(a.key_file) and open(a.key_file, "rb").read() == owner_key:
                    p.error("--key-file contains the same key bytes as --auth-key-file; use separate keys")
            print(json.dumps(_make_auth(a.create_auth, _t.time() + a.auth_days * 86400, owner_key), indent=2))
            return 0
        if a.v4 and a.show_delete_token:
            from .core import h as _h
            import os as _os
            print(_h({"pin": _pin(), "run": _os.path.basename(_os.path.realpath(a.run_dir))})[:12]); return 0
        if a.v4 and a.restore:
            print(_restore(a.run_dir, key_file=a.key_file, passphrase=passphrase, anchor_file=a.anchor_file, config=_load_cfg(a.config))); return 0
        if a.v4 and a.delete_evidence:
            r = _delete(a.run_dir, confirm=a.confirm_delete, key_file=a.key_file, passphrase=passphrase, anchor_file=a.anchor_file, config=_load_cfg(a.config), early_override=a.early_delete_override, auth_record=((lambda pairs: (_ for _ in ()).throw(ValueError("duplicate authorisation key")) if len(pairs) != len({k for k, v in pairs}) else dict(pairs))(json.load(open(a.auth_record), object_pairs_hook=lambda p: p)) if a.auth_record and a.auth_key_file else None), owner_key=_load_owner(a.auth_key_file) if a.auth_key_file else None, owner_key_file=a.auth_key_file, auth_path=a.auth_record)
            print(json.dumps(r, indent=2)); return 0
        if a.v4:
            if not a.auth_record or not a.auth_key_file:
                p.error("--v4/--v5/--v6/--v7/--v8/--v10 run requires --auth-record and --auth-key-file (signed authorisation); create with --v10 --create-auth OWNER --auth-key-file keys/owner.key > auth.json")
            owner_key = _load_owner(a.auth_key_file)
            record = _load_auth(a.auth_record, owner_key)
            r = _run(a.run_dir, auth_record=record, owner_key=owner_key, max_objectives=a.max_objectives, config=_load_cfg(a.config), progress=progress, key_file=a.key_file, passphrase=passphrase, anchor_file=a.anchor_file, owner_key_file=a.auth_key_file, auth_path=a.auth_record)
        elif a.v3 and a.create_auth:
            import time as _t
            print(json.dumps(make_authorisation(
                a.create_auth, _t.time() + a.auth_days * 86400), indent=2))
            return 0
        if a.v3 and a.show_delete_token:
            from .core import h as _h
            import os as _os
            print(_h({"pin": target_pin(),
                      "run": _os.path.basename(_os.path.realpath(a.run_dir))})[:12])
            return 0
        if a.v3 and a.restore:
            print(restore_v3(a.run_dir, key_file=a.key_file,
                             passphrase=passphrase,
                             config=load_v3_config(a.config)))
            return 0
        if a.v3 and a.delete_evidence:
            r = delete_evidence(a.run_dir, confirm=a.confirm_delete,
                                key_file=a.key_file, passphrase=passphrase,
                                config=load_v3_config(a.config))
            print(json.dumps(r, indent=2)); return 0
        if a.v3:
            if not a.auth_record:
                p.error("--v3 run requires --auth-record (expiry + target pin); "
                        "create one with --create-auth OWNER > auth.json")
            record = load_authorisation(a.auth_record)
            r = run_v3(a.run_dir, authorisation=auth, auth_record=record,
                       max_objectives=a.max_objectives,
                       config=load_v3_config(a.config), progress=progress,
                       key_file=a.key_file, passphrase=passphrase)
        elif a.v2:
            r = run_v2(a.run_dir, authorisation=auth,
                       max_objectives=a.max_objectives,
                       config=load_v2_config(a.config), progress=progress,
                       anomaly_limit=a.anomaly_limit,
                       acknowledge_anomaly=a.acknowledge_anomaly)
        elif a.v1:
            r = run_v1(a.run_dir, authorisation=auth, max_objectives=a.max_objectives,
                       config=load_v1_config(a.config), advise=a.advise)
        elif a.trial:
            r = run_trial(a.run_dir, authorisation=auth, max_objectives=a.max_objectives,
                          config=load_config(a.config))
        elif not a.v4:
            r = run_spike(a.run_dir, flawed=not a.clean, authorisation=auth)
        if a.export and r.get("status") not in ("complete", "complete-gates-failed"):
            print("Paused safely: export needs a complete run. Fix: resume "
                  "the run to completion, then export.", file=sys.stderr)
            return 2
        if a.export:
            r = dict(r); r["export"] = (_export(a.run_dir, a.export, key_file=a.key_file, passphrase=passphrase, anchor_file=a.anchor_file, config=_load_cfg(a.config), approve_redaction=a.approve_redaction, auth_record=_load_auth(a.auth_record, _load_owner(a.auth_key_file)) if a.auth_record and a.auth_key_file else None, owner_key=_load_owner(a.auth_key_file) if a.auth_key_file else None, owner_key_file=a.auth_key_file, auth_path=a.auth_record, config_path=a.config) if a.v4 else export_v3(a.run_dir, a.export, key_file=a.key_file, passphrase=passphrase, config=load_v3_config(a.config), approve_redaction=a.approve_redaction, auth_record=load_authorisation(a.auth_record) if a.auth_record else None) if a.v3 else export_v2(a.run_dir, a.export) if a.v2 else export_run(a.run_dir, a.export))
    except PawtalonError as e:
        print(f"Paused safely: {e}", file=sys.stderr)
        return 2
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as e:
        print(f"Paused safely: {e}. Fix the problem and run the same command "
              f"again; progress is kept in the checkpoint.", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2))
    if r.get("status") == "paused-anomaly":
        print("Isolated after anomaly: review alerts, then resume with "
              "--acknowledge-anomaly.", file=sys.stderr)
        return 4
    if r.get("status") == "complete-gates-failed":
        print("Gates failed: see report. No pass claimed.", file=sys.stderr)
        return 3
    return 0

if __name__ == "__main__":
    sys.exit(main())
