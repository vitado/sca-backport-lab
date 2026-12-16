"""Experiment helper (not product code): scan the dependency files of a tree the way the backport's own scan does, and assemble result.json.

  scan TREE CACHE_DIR OUT.json   export the dependency files (tracked + *.lockfile) as ownscan does, trivy fs, normalize
  assemble ...                   see main()
Run with ``python -P`` and PYTHONPATH=<engine>/src."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sca.backport.files import is_dep
from sca.backport.ownscan import REPOSITORIES, found, trivy_runner


def export(tree: Path, dest: Path) -> int:
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=tree, capture_output=True, check=True).stdout.decode().split("\0")
    paths = {p for p in tracked if p}
    for root, dirs, files in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git"]
        paths |= {os.path.relpath(os.path.join(root, f), tree).replace(os.sep, "/") for f in files if f.endswith(".lockfile")}
    n = 0
    for p in sorted(paths):
        src = tree / p
        if src.is_symlink() or not src.is_file() or not is_dep(p):
            continue
        (dest / p).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest / p)
        n += 1
    for pom in dest.rglob("pom.xml"):
        pom.write_text(REPOSITORIES.sub("", pom.read_text("utf-8", "replace")), "utf-8", newline="")
    return n


def scan(tree: Path, cache: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        files = export(tree, Path(tmp))
        start = time.time()
        native = trivy_runner(cache)(Path(tmp))
        seconds = round(time.time() - start, 1)
    rows = [{"id": f.id, "pkg": f.pkg, "installed": f.version, "fixed": f.fixed, "severity": f.severity} for f in found(native)]
    return {"seconds": seconds, "exported_files": files, "count": len(rows), "findings": rows}


def main() -> None:
    if sys.argv[1] == "scan":
        Path(sys.argv[4]).write_text(json.dumps(scan(Path(sys.argv[2]), Path(sys.argv[3])), indent=1))
    else:  # assemble OUT.json  (everything else from the environment and files in $EXP)
        exp = Path(os.environ["EXP"])
        gen = json.loads((exp / "generator.json").read_text())
        log = (exp / "generator.log").read_text("utf-8", "replace").splitlines() if (exp / "generator.log").exists() else []
        gen["tail"] = log[-40:] if not gen.get("ok") else []
        text = "\n".join(log)
        gen["private_packages"] = (not gen.get("ok")) and "maven.pkg.github.com" in text
        without, with_ = json.loads((exp / "without.json").read_text()), json.loads((exp / "with.json").read_text())
        result = {
            "id": os.environ["ID"], "repo": os.environ["REPO"], "ref": os.environ["REF"], "sha": os.environ["SHA"],
            "generator": gen,
            "trivy_with_locks": {k: with_[k] for k in ("seconds", "exported_files", "count", "findings")},
            "trivy_without_locks": {k: without[k] for k in ("seconds", "exported_files", "count")},
        }
        Path(sys.argv[2]).write_text(json.dumps(result, indent=1))


main()
