import argparse, json, sys
from .core import run_spike
from .trial import run_trial, load_config, export_run
from .v1 import run_v1, load_v1_config, VERSION
from .v2 import run_v2, load_v2_config, PawtalonError, export_v2, VERSION as V2_VERSION
from .v3 import run_v3, load_v3_config, export_v3, delete_evidence, load_authorisation, make_authorisation, restore_v3, target_pin, VERSION as V3_VERSION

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
    p.add_argument("--show-delete-token", action="store_true",
                   help="V3: print deletion confirm token for run folder")
    a = p.parse_args(argv)
    if sum(bool(x) for x in (a.trial, a.v1, a.v2, a.v3)) > 1 or (a.clean and (a.trial or a.v1 or a.v2 or a.v3)) \
            or (a.advise and (a.v2 or a.v3)):
        p.error("choose one mode only: spike, --trial, --v1, --v2 or --v3")
    if a.max_objectives is not None and a.max_objectives < 0:
        p.error("--max-objectives must be zero or more")
    if a.anomaly_limit < 1:
        p.error("--anomaly-limit must be at least 1")
    if not a.v2 and (a.anomaly_limit != 1 or a.acknowledge_anomaly):
        p.error("--anomaly-limit/--acknowledge-anomaly are V2 only")
    if not a.v3 and (a.key_file or a.passphrase_env or a.auth_record
                     or a.approve_redaction or a.delete_evidence or a.confirm_delete or a.create_auth or a.restore or a.show_delete_token):
        p.error("key/auth/redaction/deletion options are V3 only")
    if a.version:
        print(f"PawTalon {V3_VERSION} (V2 {V2_VERSION}, V1 {VERSION})"); return 0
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
    try:
        if a.v3 and a.create_auth:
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
        else:
            r = run_spike(a.run_dir, flawed=not a.clean, authorisation=auth)
        if a.export and r.get("status") not in ("complete", "complete-gates-failed"):
            print("Paused safely: export needs a complete run. Fix: resume "
                  "the run to completion, then export.", file=sys.stderr)
            return 2
        if a.export:
            r = dict(r); r["export"] = (export_v3(a.run_dir, a.export, key_file=a.key_file, passphrase=passphrase, config=load_v3_config(a.config), approve_redaction=a.approve_redaction, auth_record=load_authorisation(a.auth_record) if a.auth_record else None) if a.v3 else export_v2(a.run_dir, a.export) if a.v2 else export_run(a.run_dir, a.export))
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
