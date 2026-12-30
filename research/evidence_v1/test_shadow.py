"""旁路适配器与金融证据离线测试。
python -I -B -X utf8 test_shadow.py LAB_DIR [OUT_DIR]

- 输出只允许落在本目录下的独占新子目录；越界、指向文件、已存在且非空一律拒绝。
- 用例名册独立登记，不从输入倒推；少跑、重复、多跑都非零退出。
"""

import json
import os
import sys
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
lab = Path(sys.argv[1]).resolve(strict=True) if len(sys.argv) > 1 else HERE
default_out = lab / "_evidence_out" / ("run_" + str(os.getpid()))
out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else default_out
sys.path.insert(0, str(lab))

import shadow_adapter as sa
import shadow_evidence as se

EXIT_OUTPUT = 8

# 独立登记：本名单是唯一真值来源，不从 decision_points/replays 倒推。
REGISTRY = (
    "disabled_returns_none",
    "enable_strict",
    "before_request_finish_2", "before_request_finish_spare_2",
    "before_request_new_success_2", "before_request_new_success_3",
    "before_request_revoked_2", "before_request_revoked_3",
    "before_request_budget_skip_2", "before_request_budget_skip_3",
    "before_request_runtime_repair_2", "before_request_runtime_repair_3",
    "before_request_structure_repair_2", "before_request_structure_repair_3",
    "before_request_structure_repair_4",
    "before_request_checks_only_2", "before_request_checks_only_3",
    "labels_not_inputs",
    "final_backend_fatal", "final_finish", "final_finish_spare",
    "final_new_success", "final_revoked", "final_budget_skip",
    "final_runtime_repair", "final_structure_repair",
    "final_readback_failure", "final_checks_only",
    "bad_phase", "bad_report", "bad_budget", "final_with_budget",
    "import_failure", "verify_failure",
    "final_missing_status", "final_unknown_status", "final_ready_status",
    "final_boolean_count", "final_extra_request",
    "finance_evidence",
    "evidence_asset_f1", "evidence_portfolio_q1",
    "evidence_q2_member_diff", "evidence_q3_member_diff",
    "evidence_q14_unit_cross", "evidence_q18_contract",
    "evidence_variant_unit_swap", "evidence_variant_wrong_direction",
    "evidence_variant_missing_key",
    "evidence_fingerprints", "evidence_export_identity",
    "registry_manifest",
)
REGISTRY_COUNT = 52

checks = []


def record(name, fn):
    try:
        ok, seen = fn()
        checks.append({"case": name, "ok": bool(ok), "seen": seen})
    except Exception as exc:
        checks.append({"case": name, "ok": False,
                       "seen": "EXC_" + type(exc).__name__})


def _json(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True)


def _prepare_out(path, base):
    """输出必须位于本目录下的独占新子目录。"""
    if path is None:
        return None, "E_OUTPUT_ARG"
    try:
        inside = os.path.commonpath([str(base), str(path)]) == str(base)
    except ValueError:
        inside = False
    if not inside or path == base:
        return None, "E_OUTPUT_OUTSIDE"
    if path.exists():
        if not path.is_dir():
            return None, "E_OUTPUT_NOT_DIR"
        try:
            if any(path.iterdir()):
                return None, "E_OUTPUT_EXISTS"
        except OSError:
            return None, "E_OUTPUT_UNREADABLE"
    return path, None


# ---------------------------------------------------------------------------
# 1. 关闭态与严格开关
# ---------------------------------------------------------------------------
def disabled_case():
    before = {name for name in sys.modules if name.endswith("round_observer")}
    value = sa.observe_snapshot({"rounds": []}, phase="FINAL", enabled=False)
    after = {name for name in sys.modules if name.endswith("round_observer")}
    ok = value is None and after == before and sa._MODULES == {}
    return ok, {"none": value is None, "loaded": sorted(after - before)}


def enable_strict_case():
    report = json.loads((lab / "replays.json").read_text("utf8"))["finish"]
    values = [sa.observe_snapshot(report, phase="FINAL", enabled=flag)
              for flag in ("false", 0, 1, None, [], {})]
    ok = all(value is None for value in values)
    return ok, {"none": [value is None for value in values]}


record("disabled_returns_none", disabled_case)
record("enable_strict", enable_strict_case)

points = json.loads((lab / "decision_points.json").read_text("utf8"))
replays = json.loads((lab / "replays.json").read_text("utf8"))

import round_observer as obs  # noqa: E402
import fixtures as fx        # noqa: E402
import fixtures_v2 as v      # noqa: E402

ALLOWED = ({sa.SCHEMA, "BEFORE_REQUEST", "FINAL", "UNOBSERVED"}
           | set(sa.ERROR_CODES) | set(obs.ADVISORY_ACTIONS)
           | set(obs.CHAIN_ISSUES))
ALLOWED_KEYS = {"schema", "phase", "action", "feasible", "drives_action",
                "candidate", "controller_accepted", "validated",
                "accepted_with_validation", "sealed", "issues", "error"}


def _scan(node, bad):
    if isinstance(node, dict):
        for key, item in node.items():
            if key not in ALLOWED_KEYS:
                bad.append("KEY:" + str(key))
            _scan(item, bad)
    elif isinstance(node, list):
        for item in node:
            _scan(item, bad)
    elif isinstance(node, str) and node not in ALLOWED:
        bad.append(node)


def _clean(snapshot):
    raw = _json(snapshot)
    bad = []
    _scan(snapshot, bad)
    return (not bad and "VER_" not in raw and "\\" not in raw
            and ":/" not in raw and "C:" not in raw), bad


snapshots = {}
finals = {}


# ---------------------------------------------------------------------------
# 2. 15 个 BEFORE_REQUEST 快照
# ---------------------------------------------------------------------------
def make_before_request(point):
    def check():
        args = deepcopy(point)
        snapshot = sa.observe_snapshot(args["report"], phase="BEFORE_REQUEST",
                                       budget=args["budget"], enabled=True)
        again = sa.observe_snapshot(point["report"], phase="BEFORE_REQUEST",
                                    budget=point["budget"], enabled=True)
        direct = obs.observe_rounds(deepcopy(point["report"]),
                                    budget=deepcopy(point["budget"]))
        advice = obs.suggest_next_step(direct)
        clean, bad = _clean(snapshot)
        ok = (args == point and snapshot["error"] is None
              and snapshot["phase"] == "BEFORE_REQUEST"
              and snapshot["action"] == advice["action"]
              and snapshot["feasible"] == (advice["feasible"] is True)
              and snapshot["drives_action"] is False
              and snapshot["sealed"] is None
              and snapshot["candidate"] == direct["candidate"]["value"]
              and snapshot["controller_accepted"]
              == direct["acceptance"]["controller_accepted"]
              and snapshot["validated"] == direct["structure"]["validated"]
              and snapshot["accepted_with_validation"]
              == direct["accepted_with_validation"]["value"]
              and json.dumps(again, sort_keys=True)
              == json.dumps(snapshot, sort_keys=True) and clean)
        snapshots[point["scenario"] + "_" + str(point["next_request"])] = snapshot
        return ok, {"action": snapshot["action"],
                    "feasible": snapshot["feasible"], "scan": bad}
    return check


for point in points:
    record("before_request_" + point["scenario"] + "_" + str(point["next_request"]),
           make_before_request(point))


def label_case():
    base = points[0]
    first = sa.observe_snapshot(base["report"], phase="BEFORE_REQUEST",
                                budget=base["budget"], enabled=True)
    altered = dict(base, scenario="OTHER", next_request=99,
                   controller_pending=False)
    second = sa.observe_snapshot(altered["report"], phase="BEFORE_REQUEST",
                                 budget=altered["budget"], enabled=True)
    return (json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True),
            {"same": True})


record("labels_not_inputs", label_case)


# ---------------------------------------------------------------------------
# 3. 10 条终态 FINAL
# ---------------------------------------------------------------------------
def make_final(name, report):
    def check():
        before = deepcopy(report)
        snapshot = sa.observe_snapshot(report, phase="FINAL", enabled=True)
        again = sa.observe_snapshot(report, phase="FINAL", enabled=True)
        direct = obs.observe_rounds(deepcopy(report))
        clean, bad = _clean(snapshot)
        expect = report.get("status") == "STRUCTURE_VALIDATED"
        value = snapshot["accepted_with_validation"]
        ok = (report == before and snapshot["error"] is None
              and snapshot["phase"] == "FINAL"
              and snapshot["action"] == "NO_ACTION_TERMINAL"
              and snapshot["feasible"] is False
              and snapshot["drives_action"] is False
              and snapshot["sealed"] is None
              and value == direct["accepted_with_validation"]["value"]
              and (value is True) == expect
              and json.dumps(again, sort_keys=True)
              == json.dumps(snapshot, sort_keys=True) and clean)
        finals[name] = snapshot
        return ok, {"accepted_with_validation": value, "scan": bad}
    return check


for name, report in replays.items():
    record("final_" + name, make_final(name, report))


# ---------------------------------------------------------------------------
# 4. 输入无效与异常不外泄
# ---------------------------------------------------------------------------
def error_case(code, call):
    def check():
        snapshot = call()
        raw = _json(snapshot)
        ok = (snapshot["error"] == code and snapshot["feasible"] is False
              and snapshot["drives_action"] is False
              and snapshot["sealed"] is None and snapshot["candidate"] is None
              and snapshot["accepted_with_validation"] is None
              and "SECRET_MARKER" not in raw and "Traceback" not in raw
              and "RuntimeError" not in raw)
        return ok, {"error": snapshot["error"]}
    return check


record("bad_phase", error_case(
    "E_PHASE", lambda: sa.observe_snapshot({"rounds": []}, phase="SIDEWAYS",
                                           enabled=True)))
record("bad_report", error_case(
    "E_REPORT", lambda: sa.observe_snapshot(
        None, phase="BEFORE_REQUEST",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 0},
        enabled=True)))
record("bad_budget", error_case(
    "E_BUDGET", lambda: sa.observe_snapshot(
        {"rounds": []}, phase="BEFORE_REQUEST", budget=None, enabled=True)))
record("final_with_budget", error_case(
    "E_PHASE_BUDGET", lambda: sa.observe_snapshot(
        {"rounds": []}, phase="FINAL",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 0},
        enabled=True)))


def import_failure():
    original = sa._load

    def _boom(name):
        raise RuntimeError("SECRET_MARKER import")

    sa._load = _boom
    try:
        return sa.observe_snapshot({"rounds": []}, phase="FINAL", enabled=True)
    finally:
        sa._load = original


class _BoomModule(object):
    ADVISORY_ACTIONS = frozenset()
    CHAIN_ISSUES = frozenset()

    @staticmethod
    def observe_rounds(*args, **kwargs):
        raise RuntimeError("SECRET_MARKER observe")


def verify_failure():
    marker = object()
    original = sa._MODULES.get("round_observer", marker)
    sa._MODULES["round_observer"] = _BoomModule()
    try:
        return sa.observe_snapshot({"rounds": []}, phase="FINAL", enabled=True)
    finally:
        if original is marker:
            sa._MODULES.pop("round_observer", None)
        else:
            sa._MODULES["round_observer"] = original


record("import_failure", error_case("E_IMPORT", import_failure))
record("verify_failure", error_case("E_INTERNAL", verify_failure))


# ---------------------------------------------------------------------------
# 5. FINAL 确认条件收紧
# ---------------------------------------------------------------------------
def final_variant(mutate, expect_error):
    def check():
        report = deepcopy(replays["finish"])
        mutate(report)
        snapshot = sa.observe_snapshot(report, phase="FINAL", enabled=True)
        ok = (snapshot["error"] == expect_error
              and snapshot["accepted_with_validation"] is None
              and snapshot["validated"] is not True
              and snapshot["feasible"] is False
              and snapshot["drives_action"] is False)
        return ok, {"error": snapshot["error"]}
    return check


def _drop_status(report):
    report.pop("status")


record("final_missing_status", final_variant(_drop_status, "E_FINAL_STATUS"))
record("final_unknown_status", final_variant(
    lambda report: report.update(status="UNLISTED_X"), "E_FINAL_STATUS"))
record("final_ready_status", final_variant(
    lambda report: report.update(status="READY_FOR_VALIDATION"),
    "E_FINAL_STATUS"))
record("final_boolean_count", final_variant(
    lambda report: report.update(model_calls=True), "E_FINAL_COUNT"))
record("final_extra_request", final_variant(
    lambda report: report.update(model_calls=replays["finish"]["model_calls"] + 1),
    "E_FINAL_COUNT"))


# ---------------------------------------------------------------------------
# 6. 金融证据
# ---------------------------------------------------------------------------
def _case(cases, case_id):
    return next(case for case in cases if case.get("id") == case_id)


def _portfolio(case_id, mutate=None):
    case = _case(v.NEW_PORTFOLIO_CASES, case_id)
    convention = deepcopy(case["convention"])
    membership = deepcopy(case["membership"])
    returns = deepcopy(case["returns"])
    reported = deepcopy(case["reported"])
    if mutate is not None:
        mutate(convention, membership, returns, reported)
    return se.portfolio_evidence(convention, membership, returns, reported)


def evidence_flags(item):
    return (item["synthetic"] is True and item["sealed"] is None
            and item["release_allowed"] is False
            and item["sources"].get("executor_observed") == "NOT_AVAILABLE"
            and item["sources"].get("reported") == "MODEL_SELF_REPORT"
            and item["sources"].get("recomputed")
            == "INDEPENDENT_TABLE_RECOMPUTE"
            and isinstance(item["input_fingerprint"].get("digest"), str)
            and len(item["input_fingerprint"]["digest"]) == 64
            and all(len(digest) == 64 for digest in
                    item["code_fingerprint"]["modules"].values() if digest))


bundle = se.build_evidence()


def finance_evidence_case():
    asset, portfolio = bundle["asset_return_rate"], bundle["portfolio_month"]
    ok = (set(bundle) == {"asset_return_rate", "portfolio_month"}
          and evidence_flags(asset) and evidence_flags(portfolio)
          and asset["null_flags"]["table"] is None
          and len(portfolio["null_flags"]["months"])
          == len(portfolio["months"]))
    return ok, {"asset_total": asset["total"],
                "portfolio_total": portfolio["total"]}


record("finance_evidence", finance_evidence_case)


def evidence_asset_case():
    item = bundle["asset_return_rate"]
    recomputed_value = item["recomputed"].get("value")
    ok = (item["total"] == "PASS" and item["numeric"] == "MATCH"
          and item["method"] == "MATCH"
          and recomputed_value == "8.571429"
          and item["recomputed"].get("denominator") == "14000.000000"
          and {"company": "C01", "year": 2024,
               "fields": ["net_profit", "total_assets"]} in item["row_keys"]
          and item["formula"]["denominator_basis"] == "PERIOD_END"
          and item["period"]["as_of"] == "2024-12-31"
          and item["evidence"].get("profit") == "1200.000000"
          and item["evidence"].get("assets_end") == "14000.000000"
          and evidence_flags(item))
    return ok, {"total": item["total"], "value": recomputed_value}


record("evidence_asset_f1", evidence_asset_case)


def evidence_portfolio_case():
    item = bundle["portfolio_month"]
    months = item["months"]
    deltas = [month.get("delta") for month in months]
    ok = (item["total"] == "PASS" and item["numeric"] == "MATCH"
          and item["method"] == "MATCH"
          and deltas == ["1.000000", "1.000000"]
          and [month.get("zero_b") for month in months] == [0, 1]
          and [month.get("contract") for month in months] == [None, None]
          and item["null_flags"]["table"] == "NOT_APPLICABLE"
          and evidence_flags(item))
    return ok, {"total": item["total"], "deltas": deltas}


record("evidence_portfolio_q1", evidence_portfolio_case)


def _member_diff_ok(case_id):
    item = _portfolio(case_id)
    located = [diff for month in item["months"]
               for diff in month["member_diff"]
               if diff["only_reported"] or diff["only_recomputed"]]
    ok = (item["total"] == "CONFLICT" and item["method"] == "MISMATCH"
          and bool(located)
          and all(diff.get("month") and diff.get("field")
                  and diff["sources"].get("recomputed")
                  == "INDEPENDENT_TABLE_RECOMPUTE" for diff in located))
    seen = [{"month": diff["month"], "field": diff["field"],
             "only_reported": diff["only_reported"],
             "only_recomputed": diff["only_recomputed"]} for diff in located]
    return ok, {"total": item["total"], "located": seen}


record("evidence_q2_member_diff", lambda: _member_diff_ok("Q2"))
record("evidence_q3_member_diff", lambda: _member_diff_ok("Q3"))


def evidence_q14_case():
    item = _portfolio("Q14")
    months = item["months"]
    last = months[-1]
    ok = (item["total"] == "PASS" and item["numeric"] == "MATCH"
          and item["method"] == "MATCH"
          and last.get("reported_delta") == "0.01"
          and last.get("reported_delta_unit") == "DECIMAL"
          and last.get("normalized_delta") == "1.000000"
          and last.get("normalized_delta_unit") == "PERCENT"
          and last.get("recomputed_delta") == "1.000000"
          and last.get("delta") == "1.000000")
    return ok, {"total": item["total"],
                "reported_delta": last.get("reported_delta"),
                "unit": last.get("reported_delta_unit")}


record("evidence_q14_unit_cross", evidence_q14_case)


def evidence_q18_case():
    item = _portfolio("Q18")
    months = item["months"]
    ok = (item["total"] == "UNKNOWN" and item["numeric"] == "UNKNOWN"
          and item["method"] == "MATCH"
          and item["null_flags"]["table"] == "CONTRACT_CONFORMING_NULL"
          and months[1].get("contract") == "CONTRACT_CONFORMING_NULL"
          and "NULL_DELTA_EMPTY_GROUP" in item["reasons"])
    return ok, {"total": item["total"], "table": item["null_flags"]["table"]}


record("evidence_q18_contract", evidence_q18_case)


def _unit_swap(convention, membership, returns, reported):
    for row in reported:
        row["ratio_unit"] = "DECIMAL"
        for field in ("mean_a", "mean_b", "delta"):
            if isinstance(row.get(field), str):
                row[field] = str(Decimal(row[field]) / 100)


def evidence_unit_swap_case():
    item = _portfolio("Q1", _unit_swap)
    last = item["months"][-1]
    ok = (item["total"] == "PASS" and item["numeric"] == "MATCH"
          and item["method"] == "MATCH"
          and last.get("reported_delta") == "0.010000"
          and last.get("reported_delta_unit") == "DECIMAL"
          and last.get("normalized_delta") == "1.000000")
    return ok, {"total": item["total"],
                "reported_delta": last.get("reported_delta")}


record("evidence_variant_unit_swap", evidence_unit_swap_case)


def evidence_wrong_direction_case():
    item = _portfolio("Q9")
    ok = (item["total"] == "CONFLICT" and item["method"] == "MISMATCH"
          and "DELTA_DIRECTION_MISMATCH" in item["reasons"])
    return ok, {"total": item["total"], "reasons": item["reasons"]}


record("evidence_variant_wrong_direction", evidence_wrong_direction_case)


def _drop_delta(convention, membership, returns, reported):
    reported[0].pop("delta", None)


def evidence_missing_key_case():
    item = _portfolio("Q1", _drop_delta)
    first = item["months"][0]
    ok = (item["total"] == "UNKNOWN"
          and "REPORTED_VALUE_MISSING" in item["reasons"]
          and "reported_delta" not in first
          and "normalized_delta" not in first
          and "recomputed_delta" not in first
          and first.get("delta") == "1.000000")
    return ok, {"total": item["total"], "month_pending": item["reasons"]}


record("evidence_variant_missing_key", evidence_missing_key_case)


def evidence_fingerprint_case():
    first = se.build_evidence()
    second = se.build_evidence()
    same = (_json(first) == _json(second))
    asset_case = _case(fx.ASSET_CASES, "F1")
    altered = se.asset_evidence(asset_case["convention"], asset_case["table"],
                                dict(asset_case["reported"], value="8.000000"))
    differs = (altered["input_fingerprint"]["digest"]
               != first["asset_return_rate"]["input_fingerprint"]["digest"])
    ok = (same and differs
          and evidence_flags(first["asset_return_rate"])
          and evidence_flags(first["portfolio_month"]))
    return ok, {"stable": same, "input_sensitive": differs}


record("evidence_fingerprints", evidence_fingerprint_case)


# ---------------------------------------------------------------------------
# 7. 输出（独占新子目录）与导出一致性
# ---------------------------------------------------------------------------
def _emit(summary):
    print(json.dumps(summary, ensure_ascii=True, indent=2))


out_dir, out_error = _prepare_out(out, lab)
if out_error is not None:
    _emit({"cases": len(checks), "failed": 1, "output_error": out_error,
           "checks": checks})
    raise SystemExit(EXIT_OUTPUT)
try:
    out_dir.mkdir(parents=True, exist_ok=False)
except OSError:
    _emit({"cases": len(checks), "failed": 1, "output_error": "E_OUTPUT_WRITE",
           "checks": checks})
    raise SystemExit(EXIT_OUTPUT)

try:
    for name, payload in (("shadow_before_request.json", snapshots),
                          ("shadow_final.json", finals),
                          ("finance_evidence.json", bundle)):
        (out_dir / name).write_text(
            json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True),
            "utf8")
except OSError:
    _emit({"cases": len(checks), "failed": 1, "output_error": "E_OUTPUT_WRITE",
           "checks": checks})
    raise SystemExit(EXIT_OUTPUT)


def export_identity_case():
    """导出文件与经过验证的同一对象逐字一致。"""
    path = out_dir / "finance_evidence.json"
    try:
        reloaded = json.loads(path.read_text("utf8"))
    except (OSError, ValueError):
        return False, {"reload": "FAILED"}
    ok = (reloaded == bundle
          and json.dumps(reloaded, sort_keys=True)
          == json.dumps(bundle, sort_keys=True))
    return ok, {"same_object": reloaded == bundle}


record("evidence_export_identity", export_identity_case)


# ---------------------------------------------------------------------------
# 8. 名册核对：独立登记、数量固定、不重不漏
# ---------------------------------------------------------------------------
def manifest_case():
    ids = [item["case"] for item in checks] + ["registry_manifest"]
    ok = (len(REGISTRY) == REGISTRY_COUNT
          and len(ids) == len(set(ids))
          and sorted(ids) == sorted(REGISTRY))
    missing = sorted(set(REGISTRY) - set(ids))
    extra = sorted(set(ids) - set(REGISTRY))
    return ok, {"count": len(REGISTRY), "missing": missing, "extra": extra}


record("registry_manifest", manifest_case)

failed = sum(1 for item in checks if not item["ok"])
summary = {"cases": len(checks), "failed": failed, "checks": checks}
try:
    (out_dir / "shadow_test_summary.json").write_text(
        json.dumps(summary, ensure_ascii=True, indent=2, sort_keys=True), "utf8")
except OSError:
    _emit({"cases": len(checks), "failed": 1, "output_error": "E_OUTPUT_WRITE",
           "checks": checks})
    raise SystemExit(EXIT_OUTPUT)

_emit(summary)
raise SystemExit(int(failed != 0))
