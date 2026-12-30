r"""FA v2 离线原型 r2 的负控（项目外，Windows 离线）。

运行方式::

    D:\Anaconda\python.exe -I -B negative_controls.py

约定
----
- 先跑一次干净回归，要求退出码 0、全部 CORRECT、无未解释兼容差异。
- 再逐个跑负控：每次只注入一类故障，独立运行目录，互不重叠；
  要求主入口实际返回非零退出码，且出现预期失败证据。
- 负控只在测试进程内注入，不修改样例数据、不修改已有断言、
  不把故意失败混入正常回归。
"""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
if LAB_DIR not in sys.path:
    sys.path.insert(0, LAB_DIR)

import run_lab  # noqa: E402

STAMP = run_lab._utc_stamp()


def _dir(name):
    return "nc_%s_%s" % (STAMP, name.lower())


def _codes(result):
    summary = result["summary"]
    tokens = set(summary.get("detail_failures") or [])
    tokens |= set(summary.get("manifest_errors") or [])
    tokens |= set((summary.get("registry") or {}).get("failures") or [])
    tokens |= set(summary.get("outcome_counts") or {})
    for row in result["cases"]:
        tokens |= set(row["failures"])
        tokens.add(row["outcome"])
    for failures in result["boundary"].values():
        tokens |= set(failures)
    return tokens


def _outcomes(result):
    return result["summary"]["outcome_counts"]


def _read_receipt(out_dir):
    import json
    with open(out_dir + "\\receipt.json", "r", encoding="utf-8") as handle:
        return json.load(handle)


def _read_results_summary(out_dir):
    import json
    with open(out_dir + "\\results.json", "r", encoding="utf-8") as handle:
        return json.load(handle)["summary"]


def _clean_control():
    code = run_lab.main(["--out", _dir("clean"), "--quiet"])
    result = dict(run_lab.LAST_RESULT)
    summary = result["summary"]
    failures = []
    if code != 0:
        failures.append("CLEAN_EXIT:%d" % code)
    try:
        receipt = _read_receipt(result["out_dir"])
        pending = _read_results_summary(result["out_dir"])
    except (OSError, ValueError, KeyError):
        failures.append("CLEAN_RECEIPT_MISSING")
    else:
        if receipt.get("status") != "PASS" or receipt.get("exit_code") != 0:
            failures.append("CLEAN_RECEIPT_STATUS")
        if receipt.get("manifest_status") != "VERIFIED":
            failures.append("CLEAN_RECEIPT_MANIFEST")
        if pending.get("manifest_status") != "PENDING_VERIFICATION" \
                or "manifest_failures" in pending:
            failures.append("CLEAN_RESULTS_NOT_PENDING")
    if _outcomes(result).get("CORRECT") != summary["cases"]:
        failures.append("CLEAN_NOT_ALL_CORRECT")
    if summary["compat"]["unexplained"]:
        failures.append("CLEAN_COMPAT_UNEXPLAINED")
    if summary["boundary_failures"] or summary["manifest_failures"]:
        failures.append("CLEAN_BOUNDARY_OR_MANIFEST")
    return {"name": "CLEAN_REGRESSION", "expected_exit": 0, "exit": code,
            "evidence": [], "failures": failures}


def _control(name, faults, expected_exit, expected_tokens):
    code = run_lab.main(["--out", _dir(name), "--quiet"], faults)
    result = dict(run_lab.LAST_RESULT)
    tokens = _codes(result)
    failures = []
    if code != expected_exit:
        failures.append("EXIT:%d!=%d" % (code, expected_exit))
    if code == 0:
        failures.append("ZERO_EXIT")
    missing = [token for token in expected_tokens
               if not any(token in item for item in tokens)]
    for token in missing:
        failures.append("EVIDENCE_MISSING:" + token)
    return {"name": name, "expected_exit": expected_exit, "exit": code,
            "evidence": sorted(tokens), "failures": failures}


CONTROLS = (
    ("METHOD_ONLY_WRONG",
     {"finance_expect": {"F1": ("PASS", "MATCH", "MISMATCH")}},
     run_lab.EXIT_CASES, ("METHOD", "FAIL")),
    ("MISBLOCK",
     {"finance_expect": {"F16": ("PASS", "MATCH", "MATCH")}},
     run_lab.EXIT_CASES, ("MISBLOCK",)),
    ("MISSED",
     {"finance_expect": {"F1": ("CONFLICT", "MISMATCH", "MISMATCH")}},
     run_lab.EXIT_CASES, ("MISSED",)),
    ("UNEXPECTED_UNKNOWN",
     {"finance_expect": {"F5": ("PASS", "MATCH", "MATCH")}},
     run_lab.EXIT_CASES, ("UNEXPECTED_UNKNOWN",)),
    ("BOUNDARY_FAIL",
     {"boundary": "hand_asset"},
     run_lab.EXIT_BOUNDARY, ("INJECTED_FAILURE",)),
    ("OUTPUT_BYTES_CHANGED",
     {"bytes": True},
     run_lab.EXIT_MANIFEST, ("MANIFEST_HASH_MISMATCH",)),
    ("DETAIL_DUPLICATE",
     {"duplicate_detail": "F1"},
     run_lab.EXIT_CASES, ("DETAIL_DUPLICATE",)),
    ("DETAIL_MISSING",
     {"drop_detail": "Q1"},
     run_lab.EXIT_CASES, ("DETAIL_MISSING",)),
    ("CASE_DROPPED_ALL",
     {"drop_case": "F1"},
     run_lab.EXIT_CASES, ("REGISTRY_MISSING",)),
    ("DECLARED_SOURCE_MISSING",
     {"missing_source": "finance_checks.py"},
     run_lab.EXIT_MANIFEST, ("MANIFEST_DECLARED_SOURCE_MISSING",)),
)


def main():
    if run_lab.IMPORT_FAILURES:
        print("E_IMPORT")
        return run_lab.EXIT_DEPENDENCY
    rows = [_clean_control()]
    for name, faults, expected_exit, tokens in CONTROLS:
        rows.append(_control(name, faults, expected_exit, tokens))
    bad = 0
    for row in rows:
        status = "PASS" if not row["failures"] else "FAIL"
        if row["failures"]:
            bad += 1
        print("CONTROL %-22s %-4s exit=%-2d expected=%d %s"
              % (row["name"], status, row["exit"], row["expected_exit"],
                 ",".join(row["failures"])))
    print("CONTROLS=%d FAILED=%d" % (len(rows), bad))
    print("EXIT=%d" % (0 if bad == 0 else 1))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
