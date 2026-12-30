"""旁路与证据的五个负控（新建临时副本，禁止递归清理）。

python -I -B -X utf8 test_negative_evidence.py LAB_DIR
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
lab = Path(sys.argv[1]).resolve(strict=True) if len(sys.argv) > 1 else HERE
SOURCES = ("round_observer.py", "finance_checks.py", "fixtures.py",
           "fixtures_v2.py", "run_lab.py", "negative_controls.py",
           "verify_patch.py", "check_replays.py", "replays.json",
           "check_decisions.py", "decision_points.json", "shadow_adapter.py",
           "shadow_evidence.py", "test_shadow.py")
root = lab / "_evidence_negative" / ("run_" + str(os.getpid()))
rows = []


def _copy(name):
    target = root / name
    if target.exists():
        raise SystemExit(1)
    target.mkdir(parents=True)
    for source in SOURCES:
        shutil.copy2(str(lab / source), str(target / source))
    return target


def _run(cwd, args):
    command = [sys.executable, "-I", "-B", "-X", "utf8"] + args
    done = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True)
    return done.returncode


def _record(name, ok, detail):
    rows.append({"control": name, "ok": bool(ok), "detail": detail})


def control_unwritable():
    copy = _copy("unwritable_output")
    blocked = copy / "blocked"
    blocked.write_text("not a directory", "utf8")
    code = _run(copy, ["test_shadow.py", str(copy), str(blocked / "out")])
    return code != 0, {"exit": code}


def control_missing_point():
    copy = _copy("missing_decision_point")
    path = copy / "decision_points.json"
    points = json.loads(path.read_text("utf8"))
    points.pop()
    path.write_text(json.dumps(points, indent=2), "utf8")
    code = _run(copy, ["test_shadow.py", str(copy), str(copy / "_out")])
    return code != 0, {"exit": code}


def control_empty_replays():
    copy = _copy("empty_replays")
    (copy / "replays.json").write_text("{}", "utf8")
    code = _run(copy, ["test_shadow.py", str(copy), str(copy / "_out")])
    return code != 0, {"exit": code}


def control_conflict_injected():
    copy = _copy("conflict_injected")
    path = copy / "shadow_evidence.py"
    source = path.read_text("utf8")
    needle = '"total": result.get("total"),'
    if source.count(needle) != 1:
        return False, {"exit": None, "reason": "PATCH_TARGET_NOT_FOUND"}
    path.write_text(source.replace(needle, '"total": "CONFLICT",'), "utf8")
    code = _run(copy, ["test_shadow.py", str(copy), str(copy / "_out")])
    return code != 0, {"exit": code}


def control_existing_output():
    copy = _copy("existing_output")
    occupied = copy / "_out_occupied"
    occupied.mkdir()
    sentinel = occupied / "keep.txt"
    sentinel.write_bytes(b"unchanged-bytes")
    before = hashlib.sha256(sentinel.read_bytes()).hexdigest()
    code = _run(copy, ["test_shadow.py", str(copy), str(occupied)])
    after = hashlib.sha256(sentinel.read_bytes()).hexdigest()
    listing = sorted(item.name for item in occupied.iterdir())
    ok = code != 0 and before == after and listing == ["keep.txt"]
    return ok, {"exit": code, "unchanged": before == after, "files": listing}


CONTROLS = (("UNWRITABLE_OUTPUT", control_unwritable),
            ("MISSING_DECISION_POINT", control_missing_point),
            ("EMPTY_REPLAYS", control_empty_replays),
            ("CONFLICT_INJECTED", control_conflict_injected),
            ("EXISTING_OUTPUT_DIR", control_existing_output))

for name, control in CONTROLS:
    try:
        ok, detail = control()
    except Exception as exc:
        ok, detail = False, {"exception": type(exc).__name__}
    _record(name, ok, detail)

bad = sum(1 for row in rows if not row["ok"])
for row in rows:
    print("CONTROL %-24s %s %s" % (row["control"],
                                   "PASS" if row["ok"] else "FAIL",
                                   json.dumps(row["detail"], sort_keys=True)))
print("CONTROLS=%d FAILED=%d" % (len(rows), bad))
print("EXIT=%d" % (0 if bad == 0 else 1))
raise SystemExit(0 if bad == 0 else 1)
