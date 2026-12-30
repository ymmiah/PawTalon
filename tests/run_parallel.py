"""Run the full unit suite split by test module in parallel subprocesses.

Same tests as `python -m unittest discover -s tests`; nothing is skipped
or weakened. Each module runs in its own process (isolated servers/keys),
up to 4 at once. Exit code is non-zero if any module fails.
Usage: python tests/run_parallel.py [--workers N]
"""
import concurrent.futures, glob, os, subprocess, sys, time

def run_module(path):
    mod = "tests." + os.path.splitext(os.path.basename(path))[0]
    start = time.time()
    proc = subprocess.run([sys.executable, "-m", "unittest", mod],
                          capture_output=True, text=True)
    return mod, proc.returncode, time.time() - start, proc.stdout, proc.stderr

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    workers = 4
    if "--workers" in argv:
        workers = max(1, int(argv[argv.index("--workers") + 1]))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    modules = sorted(glob.glob(os.path.join("tests", "test_*.py")))
    if not modules:
        print("no test modules found"); return 2
    start = time.time(); failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for mod, code, dur, out, err in pool.map(run_module, modules):
            status = "PASS" if code == 0 else "FAIL"
            print(f"{status} {mod} ({dur:.1f}s)", flush=True)
            if code != 0:
                failures.append(mod)
                print(out[-4000:]); print(err[-8000:])
    print(f"{len(modules) - len(failures)}/{len(modules)} modules passed "
          f"in {time.time() - start:.1f}s (workers={workers})")
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
