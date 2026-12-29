"""Build single-file zipapp distributable. Python standard library only.
Needs a Python 3 interpreter on target machine; not a native binary."""
import os, shutil, zipapp, hashlib, json
src = "build-staging"
shutil.rmtree(src, ignore_errors=True); os.makedirs(src)
shutil.copytree("pawtalon", os.path.join(src, "pawtalon"),
                ignore=shutil.ignore_patterns("__pycache__"))
open(os.path.join(src, "__main__.py"), "w").write(
    "import sys\nfrom pawtalon.__main__ import main\nsys.exit(main())\n")
os.makedirs("dist", exist_ok=True)
out = "dist/pawtalon.pyz"
if os.path.exists(out): os.remove(out)
zipapp.create_archive(src, out, interpreter="/usr/bin/env python3", compressed=True)
shutil.rmtree(src)
data = open(out, "rb").read()
print(json.dumps({"file": out, "bytes": len(data),
                  "sha256": hashlib.sha256(data).hexdigest()}))
