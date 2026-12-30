"""FA v2 离线原型（r2）：旧 70 案的新协议期望 + 新增严格反例。

约定
----
- 旧 70 个输入完全保留（直接复用 fixtures.py 的 report / table / reported），
  旧期望仍在 fixtures 中作为“兼容协议”期望；本文件只补充“新协议”期望，
  两者分别运行、分别报告，不为维持 70/70 放宽任何条件。
- 旧 C/H 轨迹是已验证的合成记录（r2 实机跑过、本轮转录），不是真实模型
  实验；N/P/X 为独立构造的合成事件。
"""

from __future__ import annotations

import fixtures as legacy

TASK_MARKER = legacy.TASK_MARKER
REASON_MARKER = legacy.REASON_MARKER
ROUND_DETAIL_MARKER = legacy.ROUND_DETAIL_MARKER
FORBIDDEN_TEXTS = legacy.FORBIDDEN_TEXTS


def _case(case_id, title, report, expect, origin="LAB_SYNTHETIC",
          budget=None, trusted=None):
    return {"id": case_id, "title": title, "origin": origin,
            "report": report, "budget": budget, "trusted": trusted,
            "expect": expect}


# ---------------------------------------------------------------------------
# 旧 40 个轮次案例的新协议期望
# ---------------------------------------------------------------------------
V2_ROUND_EXPECT = {
    "C1": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C2": dict(status="REPAIR_BUDGET_EXHAUSTED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="EXECUTE_REFUSED_AFTER_EXHAUSTION",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C3": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C4": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C5": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=True, candidate_basis="SKIPPED_EXECUTE_RETAINED",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C6": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C6B": dict(status="REPAIR_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
                candidate=False,
                candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED",
                checks=False, accepted=False, validated=False, awv=False,
                advisory="NO_ACTION_TERMINAL", feasible=False),
    "C7": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=False,
               candidate_basis="FINISH_ARTIFACT_NOT_CONFIRMED",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C8": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=True, candidate_basis="CHECKS_ONLY_RETAINED",
               checks=True, accepted=False, validated=False, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "C9": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=True, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "H1": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "H2": dict(status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
               candidate=False,
               candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
               checks=None, accepted=True, validated=True, awv=True,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "H3": dict(status="ARTIFACT_VERIFICATION_FAILED", terminal="REPORT_TERMINAL",
               candidate=None,
               candidate_basis="EVIDENCE_INCOMPLETE_EXECUTION_COUNT",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
               unknown="EXECUTION_COUNT_EXCEEDS_EVENTS"),
    "H4": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=False, candidate_basis="LAST_EXECUTE_NOT_SUCCESS",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False),
    "N1": dict(status="STRUCTURE_VALIDATED", terminal="CONFLICT",
               candidate=None, candidate_basis="ORDER_CONFLICT",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
               unknown="TERMINAL_ORDER_CONFLICT"),
    "N2": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=None, candidate_basis="PREFIX_ONLY",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
               unknown="ROUNDS_PREFIX_ONLY"),
    "N3": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=None, candidate_basis="CHECKS_ONLY_UNPROVEN",
               checks=None, accepted=False, validated=False, awv=False,
               advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
               unknown="VALIDATION_INDEX_MISMATCH"),
    "N4": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
               candidate=None, candidate_basis="CHECKS_ONLY_UNPROVEN",
               checks=None, accepted=False, validated=False, awv=False,
               advisory="NO_ACTION_TERMINAL", feasible=False,
               unknown="VALIDATION_LOCATIONS_TRUNCATED"),
    "N5": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=True, candidate_basis="CHECKS_ONLY_RETAINED",
               checks=True, accepted=False, validated=False, awv=False,
               advisory="RESUBMIT_CHECKS_ONLY", feasible=True,
               unknown="REPORT_MARKERS_IGNORED"),
    "N6": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False, candidate_basis="LAST_EXECUTE_NOT_SUCCESS",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="REPAIR_THEN_RERUN", feasible=True,
               note="ERROR_CATEGORY_SAME_EVIDENCE_ABSENT"),
    "N7": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False,
               candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED",
               checks=False, accepted=False, validated=False, awv=False,
               advisory="REPAIR_THEN_RERUN", feasible=True,
               note="REPEATED_TYPE_DIFFERENT_EVIDENCE_ALLOWED"),
    "N8": dict(status="MODEL_ERROR", terminal="EVENT_TERMINAL",
               candidate=False, candidate_basis="NO_EXECUTE", checks=None,
               accepted=False, validated=None, awv=False,
               advisory="MODEL_TRANSIENT_NO_RETRY", feasible=False),
    "N9": dict(status="MODEL_ERROR", terminal="EVENT_TERMINAL",
               candidate=False, candidate_basis="NO_EXECUTE", checks=None,
               accepted=False, validated=None, awv=False,
               advisory="MODEL_AUTH_BLOCK", feasible=False),
    "N10": dict(status="MODEL_ERROR", terminal="EVENT_TERMINAL",
                candidate=False, candidate_basis="NO_EXECUTE", checks=None,
                accepted=False, validated=None, awv=False,
                advisory="MODEL_BALANCE_BLOCK", feasible=False),
    "N11": dict(status="MODEL_ERROR", terminal="EVENT_TERMINAL",
                candidate=False, candidate_basis="NO_EXECUTE", checks=None,
                accepted=False, validated=None, awv=False,
                advisory="MODEL_NETWORK_BLOCK", feasible=False),
    "N12": dict(status="MODEL_ERROR", terminal="EVENT_TERMINAL",
                candidate=False, candidate_basis="NO_EXECUTE", checks=None,
                accepted=False, validated=None, awv=False,
                advisory="MODEL_NETWORK_BLOCK", feasible=False),
    "N13": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
                candidate=True, candidate_basis="LAST_EXECUTE_SUCCESS",
                checks=None, accepted=False, validated=None, awv=False,
                advisory="NO_ACTION_TERMINAL", feasible=False),
    "N14": dict(status="MODEL_BUDGET_EXHAUSTED", terminal="REPORT_TERMINAL",
                candidate=False, candidate_basis="NO_EXECUTE", checks=None,
                accepted=False, validated=None, awv=False,
                advisory="NO_ACTION_TERMINAL", feasible=False),
    "N15": dict(status="NOT_TERMINAL", terminal="NONE",
                candidate=None, candidate_basis="PREFIX_ONLY", checks=None,
                accepted=False, validated=None, awv=False,
                advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
                unknown="ROUNDS_PREFIX_ONLY"),
    "N16": dict(status="READY_FOR_VALIDATION", terminal="EVENT_TERMINAL",
                candidate=False,
                candidate_basis="HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
                checks=None, accepted=True, validated=None, awv=None,
                advisory="NO_ACTION_TERMINAL", feasible=False),
    "N17": dict(status="BACKEND_UNAVAILABLE", terminal="REPORT_TERMINAL",
                candidate=None,
                candidate_basis="TERMINAL_WITHOUT_DELIVERY_EVIDENCE",
                checks=None, accepted=False, validated=None, awv=False,
                advisory="NO_ACTION_TERMINAL", feasible=False),
    "P1": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=True, candidate_basis="LAST_EXECUTE_SUCCESS",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="SUBMIT_FINISH", feasible=True,
               note="LAST_REQUEST_RESERVED_FOR_DELIVERY"),
    "P2": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=True, candidate_basis="CHECKS_ONLY_RETAINED",
               checks=True, accepted=False, validated=False, awv=False,
               advisory="RESUBMIT_CHECKS_ONLY", feasible=True,
               note="LAST_REQUEST_RESERVED_FOR_DELIVERY"),
    "P3": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False,
               candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED",
               checks=False, accepted=False, validated=False, awv=False,
               advisory="REPAIR_THEN_RERUN", feasible=True),
    "P4": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False,
               candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED",
               checks=False, accepted=False, validated=False, awv=False,
               advisory="STOP_INSUFFICIENT_BUDGET", feasible=False,
               shortage="REQUESTS_INSUFFICIENT"),
    "P5": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=True, candidate_basis="SKIPPED_EXECUTE_RETAINED",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="SUBMIT_FINISH", feasible=True,
               note="LAST_REQUEST_RESERVED_FOR_DELIVERY"),
    "P6": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False, candidate_basis="LAST_EXECUTE_NOT_SUCCESS",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="STOP_INSUFFICIENT_BUDGET", feasible=False,
               note="NO_REPAIR_BUDGET"),
    "P7": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=False,
               candidate_basis="FINISH_ARTIFACT_NOT_CONFIRMED",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="REPAIR_THEN_RERUN", feasible=True),
    "P8": dict(status="NOT_TERMINAL", terminal="CONFLICT",
               candidate=None, candidate_basis="ORDER_CONFLICT",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
               unknown="TERMINAL_ORDER_CONFLICT"),
    "P9": dict(status="NOT_TERMINAL", terminal="NONE",
               candidate=True, candidate_basis="LAST_EXECUTE_SUCCESS",
               checks=None, accepted=False, validated=None, awv=False,
               advisory="STOP_INSUFFICIENT_BUDGET", feasible=False,
               shortage="REQUESTS_UNKNOWN"),
}

# ---------------------------------------------------------------------------
# 新增轮次反例（独立构造）
# ---------------------------------------------------------------------------
X1_REPORT = legacy._report(
    None, calls=2, left=2, repair_left=1, executions=1, repairs=0,
    vcount=1, final="VALIDATION_PASSED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_PASSED",
                      validation_index=1, error_count=0, error_codes=[]),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_PASSED")],
)

X2_REPORT = legacy._report(
    None, calls=0, left=1, repair_left=1, executions=0, repairs=0, rounds=[],
)

X3_REPORT = legacy._report(
    None, calls=0, left=2, repair_left=1, executions=0, repairs=0, rounds=[],
)

X4_REPORT = legacy._report(
    "STRUCTURE_VALIDATED", calls=2, left=0, repair_left=0, executions=1,
    repairs=0, vcount=1, final="VALIDATION_PASSED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_PASSED",
                      validation_index=1, error_count=1,
                      error_codes=["EMPTY_ARTIFACT"]),
        legacy._round(3, "finish", "ACCEPTED",
                      validation_status="VALIDATION_PASSED"),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_PASSED", count=1,
                          codes=("EMPTY_ARTIFACT",),
                          locations=("checks.md 顶层",))],
)

X5_REPORT = legacy._report(
    None, calls=2, left=2, repair_left=1, executions=1, repairs=0, vcount=1,
    vfail=1, final="VALIDATION_PASSED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_FAILED",
                      validation_index=1, error_count=1,
                      error_codes=["SCHEMA_REQUIRED"]),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_FAILED",
                          count=1, codes=("SCHEMA_REQUIRED",),
                          locations=("tables.rows.value",))],
)

X6_REPORT = legacy._report(
    "STRUCTURE_VALIDATED", calls=3, left=0, repair_left=0, executions=1,
    repairs=0, vcount=1, final="VALIDATION_PASSED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_PASSED",
                      validation_index=1, error_count=0, error_codes=[]),
        legacy._round(3, "parse_error", "INVALID_JSON"),
        legacy._round(4, "finish", "ACCEPTED",
                      validation_status="VALIDATION_PASSED"),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_PASSED")],
)

X7_REPORT = legacy._report(
    None, calls=2, left=2, repair_left=1, executions=1, repairs=0, vcount=1,
    vfail=1, final="VALIDATION_FAILED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_FAILED",
                      validation_index=1, error_count=1,
                      error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_FAILED", count=1,
                          codes=("EMPTY_ARTIFACT",),
                          locations=("checks.md.bak",))],
)

X8_REPORT = legacy._report(
    None, calls=1, left=2, repair_left=1, executions=2, repairs=1,
    rounds=[legacy._round(1, "execute", "SUCCESS", ok=True)],
)

X9_REPORT = legacy._report(
    None, calls=1, left=None, repair_left=1, executions=1, repairs=0,
    rounds=[legacy._round(1, "execute", "SUCCESS", ok=True)], delivered=True,
)

X10_REPORT = legacy._report(
    None, calls=2, left=2, repair_left=1, executions=2, repairs=1,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "execute", "FUTURE_STATUS"),
    ],
)

X11_TRUSTED = {"checks_only": {1: False}}
X11_REPORT = legacy._report(
    None, calls=2, left=2, repair_left=1, executions=1, repairs=0, vcount=1,
    vfail=1, final="VALIDATION_FAILED",
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_FAILED",
                      validation_index=1, error_count=1,
                      error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[legacy._hist(1, 2, "VALIDATION_FAILED", count=1,
                          codes=("EMPTY_ARTIFACT",),
                          locations=("checks.md 顶层",))],
    markers={1: {"checks_only": True}},
)

X12_REPORT = legacy._report(
    "STRUCTURE_VALIDATED", calls=4, left=0, repair_left=0, executions=2,
    repairs=1, vcount=2, vfail=1, final="VALIDATION_PASSED", delivered=True,
    rounds=[
        legacy._round(1, "execute", "SUCCESS", ok=True),
        legacy._round(2, "validation", "VALIDATION_FAILED",
                      validation_index=1, error_count=1,
                      error_codes=["SCHEMA_REQUIRED"]),
        legacy._round(3, "execute", "SUCCESS", ok=True),
        legacy._round(4, "validation", "VALIDATION_PASSED",
                      validation_index=2, error_count=0, error_codes=[]),
        legacy._round(5, "finish", "ACCEPTED",
                      validation_status="VALIDATION_PASSED"),
    ],
    history=[
        legacy._hist(1, 4, "VALIDATION_FAILED", count=1,
                     codes=("SCHEMA_REQUIRED",),
                     locations=("tables.rows.value",)),
        legacy._hist(2, 2, "VALIDATION_PASSED"),
    ],
)


# ---------------------------------------------------------------------------
# 旧 30 个金融案例的新协议期望（total / numeric / method）
# ---------------------------------------------------------------------------
V2_ASSET_EXPECT = {
    "F1": ("PASS", "MATCH", "MATCH"),
    "F2": ("PASS", "MATCH", "MATCH"),
    "F3": ("CONFLICT", "MATCH", "MISMATCH"),
    "F4": ("UNKNOWN", "MATCH", "UNVERIFIABLE"),
    "F5": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F6": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F7": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F8": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F9": ("PASS", "MATCH", "MATCH"),
    "F10": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F11": ("PASS", "MATCH", "MATCH"),
    "F12": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "F13": ("PASS", "MATCH", "MATCH"),
    "F14": ("UNKNOWN", "UNKNOWN", "UNVERIFIABLE"),
    "F15": ("UNKNOWN", "UNKNOWN", "UNVERIFIABLE"),
    "F16": ("CONFLICT", "MISMATCH", "MATCH"),
    "F17": ("CONFLICT", "MATCH", "MISMATCH"),
}

V2_PORTFOLIO_EXPECT = {
    "G1": ("UNKNOWN", "MATCH", "UNVERIFIABLE"),
    "G2": ("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
    "G3": ("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
    "G4": ("UNKNOWN", "UNKNOWN", "UNKNOWN"),
    "G5": ("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
    "G6": ("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
    "G7": ("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
    "G8": ("UNKNOWN", "MATCH", "UNVERIFIABLE"),
    "G9": ("CONFLICT", "MATCH", "MISMATCH"),
    "G10": ("UNKNOWN", "UNKNOWN", "UNVERIFIABLE"),
    "G11": ("CONFLICT", "MATCH", "MISMATCH"),
    "G12": ("UNKNOWN", "UNKNOWN", "UNVERIFIABLE"),
    "G13": ("CONFLICT", "MATCH", "MISMATCH"),
}

NO_RETURN_PRIOR = {
    "F5": "DENOMINATOR_UNAVAILABLE",
    "F6": "DENOMINATOR_NON_POSITIVE",
    "F7": "DENOMINATOR_NON_POSITIVE",
    "F8": "MISSING_PROFIT",
    "F10": "TARGET_MISMATCH",
    "F12": "DUPLICATE_KEY",
    "F14": "REPORTED_UNIT_MISSING",
    "F15": "REPORTED_VALUE_MISSING",
}

# ---------------------------------------------------------------------------
# 新增资产收益率反例
# ---------------------------------------------------------------------------
_EXTREME_TABLE = [
    {"company": "C01", "year": 2023, "net_profit": "900",
     "total_assets": "9000"},
    {"company": "C01", "year": 2024, "net_profit": "1200",
     "total_assets": "1e999999"},
]

_UNHASHABLE_TABLE = [
    {"company": {"code": "C01"}, "year": 2024, "net_profit": "1200",
     "total_assets": "14000"},
]

A1_CONV = legacy.asset_convention("AVERAGE_TWO_YEAR_END", "C03", 2024)
A1_CONV["completeness"] = "DECLARED_COMPLETE"
A4_CONV = legacy.asset_convention("PERIOD_END", "C01", 2024)
A4_CONV["rule_version"] = "asset_return_v9_private_marker"
A5_CONV = legacy.asset_convention("PERIOD_END", "C01", 2024)
A5_CONV["as_of"] = "2024-13-40"
A7_CONV = legacy.asset_convention("PERIOD_END", "C01", 2024)
A7_CONV["tolerance"] = "-1"
A13_CONV = legacy.asset_convention("PERIOD_END", "C01", 2024)
A13_CONV["target"] = {"company": {"code": "C01"}, "year": 2024}

NEW_ASSET_CASES = [
    dict(id="A1", title="声明完整但缺上年却报数",
         convention=A1_CONV, table=legacy.ASSET_TABLE,
         reported={"company": "C03", "year": 2024, "value": "4.166667",
                   "ratio_unit": "PERCENT",
                   "declared_basis": "AVERAGE_TWO_YEAR_END"},
         expect=("CONFLICT", "UNKNOWN", "MISMATCH"),
         pending="INPUT_INCOMPLETE_BUT_REPORTED"),
    dict(id="A2", title="差异小于展示步长仍相符",
         convention=legacy.asset_convention("AVERAGE_TWO_YEAR_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "10.434783",
                   "ratio_unit": "PERCENT",
                   "declared_basis": "AVERAGE_TWO_YEAR_END",
                   "denominator_value": "11500"},
         expect=("PASS", "MATCH", "MATCH"), below_display=True),
    dict(id="A3", title="差异超过容差判不符",
         convention=legacy.asset_convention("AVERAGE_TWO_YEAR_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "10.434781",
                   "ratio_unit": "PERCENT",
                   "declared_basis": "AVERAGE_TWO_YEAR_END",
                   "denominator_value": "11500"},
         expect=("CONFLICT", "MISMATCH", "MATCH"), above_display=True),
    dict(id="A4", title="规则版本非法不回显",
         convention=A4_CONV, table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="RULE_VERSION_INVALID"),
    dict(id="A5", title="日期非法不回显",
         convention=A5_CONV, table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"), pending="AS_OF_INVALID"),
    dict(id="A6", title="非有限自报值",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "NaN",
                   "ratio_unit": "PERCENT",
                   "declared_basis": "PERIOD_END",
                   "denominator_value": "14000"},
         expect=("UNKNOWN", "UNKNOWN", "MATCH"),
         pending="REPORTED_VALUE_INVALID"),
    dict(id="A7", title="容差非法",
         convention=A7_CONV, table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="TOLERANCE_INVALID"),
    dict(id="A8", title="口径声明非法文本",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT", "declared_basis": "AVG_private",
                   "denominator_value": "14000"},
         expect=("UNKNOWN", "MATCH", "UNVERIFIABLE"),
         pending="METHOD_DECLARATION_INVALID"),
    dict(id="A9", title="只声明口径缺分母证据",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END"},
         expect=("UNKNOWN", "MATCH", "UNVERIFIABLE"),
         pending="DENOMINATOR_EVIDENCE_ABSENT"),
    dict(id="A10", title="期末法无上年仍可判",
         convention=legacy.asset_convention("PERIOD_END", "C08", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C08", "year": 2024, "value": "3",
                   "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END",
                   "denominator_value": "8000"},
         expect=("PASS", "MATCH", "MATCH")),
    dict(id="A11", title="极端指数资产不参与计算",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=_EXTREME_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="MISSING_ASSETS"),
    dict(id="A12", title="不可哈希企业字段",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=_UNHASHABLE_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="INVALID_TABLE"),
    dict(id="A13", title="目标企业字段非法",
         convention=A13_CONV, table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT"},
         expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="TARGET_INVALID"),
    dict(id="A14", title="分母证据不可解析",
         convention=legacy.asset_convention("PERIOD_END", "C01", 2024),
         table=legacy.ASSET_TABLE,
         reported={"company": "C01", "year": 2024, "value": "8.571429",
                   "ratio_unit": "PERCENT",
                   "declared_basis": "PERIOD_END",
                   "denominator_value": "abc"},
         expect=("UNKNOWN", "MATCH", "UNVERIFIABLE"),
         pending="DENOMINATOR_EVIDENCE_INVALID"),
]

# ---------------------------------------------------------------------------
# 新增月度组合反例（形成月 → 持有月）
# ---------------------------------------------------------------------------
Q_CONV = {
    "rule_version": "portfolio_month_v1",
    "holding_months": ["2023-12", "2024-01"],
    "formation_map": {"2023-11": "2023-12", "2023-12": "2024-01"},
    "groups": ["A", "B"],
    "weighting": "EQUAL",
    "delta": "A_MINUS_B",
    "ratio_unit": "PERCENT",
    "tolerance": "0.000001",
    "missing_policy": "EXCLUDE_AND_COUNT",
    "null_policy": "FORBID",
}

Q_MEMBERSHIP = [
    {"formation_month": "2023-11", "group": "A", "members": ["K01", "K02"]},
    {"formation_month": "2023-11", "group": "B", "members": ["K11", "K12"]},
    {"formation_month": "2023-12", "group": "A",
     "members": ["K01", "K02", "K03"]},
    {"formation_month": "2023-12", "group": "B",
     "members": ["K11", "K12", "K13"]},
]

Q_RETURNS = [
    {"holding_month": "2023-12", "code": "K01", "return": "2.0"},
    {"holding_month": "2023-12", "code": "K02", "return": "4.0"},
    {"holding_month": "2023-12", "code": "K11", "return": "1.0"},
    {"holding_month": "2023-12", "code": "K12", "return": "3.0"},
    {"holding_month": "2024-01", "code": "K01", "return": "1.0"},
    {"holding_month": "2024-01", "code": "K02", "return": "2.0"},
    {"holding_month": "2024-01", "code": "K03", "return": "3.0"},
    {"holding_month": "2024-01", "code": "K11", "return": "0.0"},
    {"holding_month": "2024-01", "code": "K12", "return": "1.0"},
    {"holding_month": "2024-01", "code": "K13", "return": "2.0"},
]

Q_METHOD = {"weighting": "EQUAL", "delta": "A_MINUS_B",
            "missing_policy": "EXCLUDE_AND_COUNT"}

Q_HAND = {
    "2023-12": {"mean_a": "3.000000", "mean_b": "2.000000",
                "delta": "1.000000", "n_valid_a": 2, "n_valid_b": 2},
    "2024-01": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000", "n_valid_a": 3, "n_valid_b": 3},
}


def _q_row(month, mean_a, mean_b, delta, members_a, members_b,
           valid_a=None, valid_b=None, n_valid_a=None, n_missing_a=None,
           n_valid_b=None, n_missing_b=None, unit="PERCENT", method=None):
    return {
        "holding_month": month,
        "mean_a": mean_a, "mean_b": mean_b, "delta": delta,
        "members_a": list(members_a), "members_b": list(members_b),
        "valid_a": None if valid_a is None else list(valid_a),
        "valid_b": None if valid_b is None else list(valid_b),
        "n_valid_a": n_valid_a, "n_missing_a": n_missing_a,
        "n_valid_b": n_valid_b, "n_missing_b": n_missing_b,
        "ratio_unit": unit,
        "method": dict(Q_METHOD) if method is None else method,
    }


Q_REPORTED = [
    _q_row("2023-12", "3.000000", "2.000000", "1.000000",
           ["K01", "K02"], ["K11", "K12"],
           ["K01", "K02"], ["K11", "K12"], 2, 0, 2, 0),
    _q_row("2024-01", "2.000000", "1.000000", "1.000000",
           ["K01", "K02", "K03"], ["K11", "K12", "K13"],
           ["K01", "K02", "K03"], ["K11", "K12", "K13"], 3, 0, 3, 0),
]

_Q2_MEMBERSHIP = [
    {"formation_month": "2023-11", "group": "A", "members": ["K01", "K09"]},
    {"formation_month": "2023-11", "group": "B", "members": ["K11", "K12"]},
] + [row for row in Q_MEMBERSHIP if row["formation_month"] == "2023-12"]

_Q2_RETURNS = Q_RETURNS + [
    {"holding_month": "2023-12", "code": "K09", "return": "4.0"},
]

_Q3_RETURNS = [row for row in Q_RETURNS
               if not (row["holding_month"] == "2024-01"
                       and row["code"] == "K02")]

_Q5_RETURNS = [row for row in Q_RETURNS
               if not (row["holding_month"] == "2024-01"
                       and row["code"] in ("K11", "K12", "K13"))]

_Q5_REPORTED = [
    Q_REPORTED[0],
    _q_row("2024-01", "2.000000", None, "0.000000",
           ["K01", "K02", "K03"], ["K11", "K12", "K13"]),
]

_Q6_RETURNS = [
    row if not (row["holding_month"] == "2024-01" and row["code"] == "K02")
    else {"holding_month": "2024-01", "code": "K02", "return": None}
    for row in Q_RETURNS
]

_Q6_REPORTED = [
    Q_REPORTED[0],
    _q_row("2024-01", "2.000000", "1.000000", "1.000000",
           ["K01", "K02", "K03"], ["K11", "K12", "K13"],
           ["K01", "K03"], ["K11", "K12", "K13"], 2, 1, 3, 0),
]

_Q8_RETURNS = [
    {"holding_month": "2023-12", "code": code, "return": "0.0"}
    for code in ("K01", "K02", "K11", "K12")
] + [row for row in Q_RETURNS if row["holding_month"] == "2024-01"]

_Q8_REPORTED = [
    _q_row("2023-12", "0.000000", "0.000000", "0.000000",
           ["K01", "K02"], ["K11", "K12"],
           ["K01", "K02"], ["K11", "K12"], 2, 0, 2, 0),
    Q_REPORTED[1],
]

_Q9_CONV = {
    "rule_version": "portfolio_month_v1",
    "holding_months": ["2023-12"],
    "formation_map": {"2023-11": "2023-12"},
    "groups": ["A", "B"],
    "weighting": "EQUAL",
    "delta": "A_MINUS_B",
    "ratio_unit": "PERCENT",
    "tolerance": "0.000001",
    "missing_policy": "EXCLUDE_AND_COUNT",
    "null_policy": "FORBID",
}
_Q9_MEMBERSHIP = [
    {"formation_month": "2023-11", "group": "A", "members": ["K01", "K02"]},
    {"formation_month": "2023-11", "group": "B", "members": ["K11", "K12"]},
]
_Q9_RETURNS = [
    {"holding_month": "2023-12", "code": code, "return": "2.0"}
    for code in ("K01", "K02", "K11", "K12")
]
_Q9_REPORTED = [
    _q_row("2023-12", "2.000000", "2.000000", "0.000000",
           ["K01", "K02"], ["K11", "K12"],
           ["K01", "K02"], ["K11", "K12"], 2, 0, 2, 0,
           method={"weighting": "EQUAL", "delta": "B_MINUS_A",
                   "missing_policy": "EXCLUDE_AND_COUNT"}),
]

_Q10_REPORTED = [
    _q_row("2023-12", "3.000000", "2.000000", "1.000000",
           ["K01", "K02"], ["K11", "K12"],
           ["K01", "K02"], ["K11", "K12"], 2, 0, 2, 0,
           method={"weighting": "PRICE_WEIGHTED", "delta": "A_MINUS_B",
                   "missing_policy": "EXCLUDE_AND_COUNT"}),
    Q_REPORTED[1],
]

_Q11_CONV = dict(Q_CONV)
_Q11_CONV["holding_months"] = ["2024-13"]
_Q11_CONV["formation_map"] = {"2023-12": "2024-13"}

_Q12_RETURNS = Q_RETURNS + [
    {"holding_month": "2024-01", "code": "K01", "return": "9.0"},
]

_Q13_MEMBERSHIP = [
    {"formation_month": "2023-11", "group": "A",
     "members": [{"code": "K01"}, "K02"]},
    {"formation_month": "2023-11", "group": "B", "members": ["K11", "K12"]},
    {"formation_month": "2023-12", "group": "A",
     "members": ["K01", "K02", "K03"]},
    {"formation_month": "2023-12", "group": "B",
     "members": ["K11", "K12", "K13"]},
]

_Q14_REPORTED = [
    _q_row("2023-12", "0.03", "0.02", "0.01",
           ["K01", "K02"], ["K11", "K12"],
           ["K01", "K02"], ["K11", "K12"], 2, 0, 2, 0, unit="DECIMAL"),
    _q_row("2024-01", "0.02", "0.01", "0.01",
           ["K01", "K02", "K03"], ["K11", "K12", "K13"],
           ["K01", "K02", "K03"], ["K11", "K12", "K13"], 3, 0, 3, 0,
           unit="DECIMAL"),
]

_Q15_REPORTED = [
    Q_REPORTED[0],
    _q_row("2024-01", "2.000000", "1.000000", "1.000000",
           ["K01", "K02", "K03"], ["K11", "K12", "K13"],
           ["K01", "K02", "K03"], ["K11", "K12", "K13"], 3, 0, 3, 0,
           method={}),
]

_Q16_CONV = dict(Q_CONV)
_Q16_CONV["formation_map"] = {"2023-11": "2023-12"}

_Q18_CONV = dict(Q_CONV)
_Q18_CONV["null_policy"] = "ALLOW_AS_MISSING"
_Q18_REPORTED = [
    Q_REPORTED[0],
    _q_row("2024-01", "2.000000", None, None,
           ["K01", "K02", "K03"], ["K11", "K12", "K13"],
           ["K01", "K02", "K03"], [], 3, 0, 0, 3),
]

NEW_PORTFOLIO_CASES = [
    dict(id="Q1", title="形成月到持有月正确左接",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=Q_REPORTED, expect=("PASS", "MATCH", "MATCH")),
    dict(id="Q2", title="换成员后人数与均值都不变",
         convention=Q_CONV, membership=_Q2_MEMBERSHIP, returns=_Q2_RETURNS,
         reported=Q_REPORTED, expect=("CONFLICT", "MATCH", "MISMATCH")),
    dict(id="Q3", title="删除无收益成员后均值不变",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q3_RETURNS,
         reported=Q_REPORTED, expect=("CONFLICT", "MATCH", "MISMATCH")),
    dict(id="Q4", title="缺成员名单只能比数值",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=[{key: value for key, value in row.items()
                    if key not in ("members_a", "members_b", "valid_a",
                                   "valid_b", "n_valid_a", "n_missing_a",
                                   "n_valid_b", "n_missing_b")}
                   for row in Q_REPORTED],
         expect=("UNKNOWN", "MATCH", "UNVERIFIABLE")),
    dict(id="Q5", title="空组填零差值",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q5_RETURNS,
         reported=_Q5_REPORTED,
         expect=("CONFLICT", "MISMATCH", "UNVERIFIABLE"),
         pending="EMPTY_GROUP_ZERO_FILLED"),
    dict(id="Q6", title="显式缺失收益按缺失计数",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q6_RETURNS,
         reported=_Q6_REPORTED, expect=("PASS", "MATCH", "MATCH")),
    dict(id="Q7", title="缺行与显式缺失区分",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q3_RETURNS,
         reported=_Q6_REPORTED, expect=("PASS", "MATCH", "MATCH")),
    dict(id="Q8", title="真实零收益全部计入",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q8_RETURNS,
         reported=_Q8_REPORTED, expect=("PASS", "MATCH", "MATCH")),
    dict(id="Q9", title="数值相同但差值方向错",
         convention=_Q9_CONV, membership=_Q9_MEMBERSHIP, returns=_Q9_RETURNS,
         reported=_Q9_REPORTED, expect=("CONFLICT", "MATCH", "MISMATCH")),
    dict(id="Q10", title="权重口径不一致",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=_Q10_REPORTED, expect=("CONFLICT", "MATCH", "MISMATCH")),
    dict(id="Q11", title="约定月份畸形",
         convention=_Q11_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=Q_REPORTED, expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="MONTH_INVALID"),
    dict(id="Q12", title="重复收益键",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=_Q12_RETURNS,
         reported=Q_REPORTED, expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="DUPLICATE_KEY"),
    dict(id="Q13", title="成员字段不可哈希",
         convention=Q_CONV, membership=_Q13_MEMBERSHIP, returns=Q_RETURNS,
         reported=Q_REPORTED, expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="INVALID_TABLE"),
    dict(id="Q14", title="比率单位不同可确定性换算",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=_Q14_REPORTED, expect=("PASS", "MATCH", "MATCH")),
    dict(id="Q15", title="单月方法为空不得被掩盖",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=_Q15_REPORTED, expect=("UNKNOWN", "MATCH", "UNVERIFIABLE")),
    dict(id="Q16", title="形成月映射缺月",
         convention=_Q16_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=Q_REPORTED, expect=("UNKNOWN", "UNKNOWN", "UNKNOWN"),
         pending="MAPPING_INVALID"),
    dict(id="Q17", title="自报缺月不得视为通过",
         convention=Q_CONV, membership=Q_MEMBERSHIP, returns=Q_RETURNS,
         reported=[Q_REPORTED[0]],
         expect=("UNKNOWN", "UNKNOWN", "UNVERIFIABLE"),
         pending="REPORTED_MONTH_MISSING"),
    dict(id="Q18", title="空组按约定允许空值",
         convention=_Q18_CONV, membership=Q_MEMBERSHIP, returns=_Q5_RETURNS,
         reported=_Q18_REPORTED, expect=("UNKNOWN", "UNKNOWN", "MATCH")),
]


NEW_ROUND_CASES = [
    _case("X1", "校验已通过但控制器尚未接受", X1_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=None,
        candidate_basis="CHAIN_INVALID", checks=None, accepted=False,
        validated=None, awv=False, advisory="AWAIT_IN_FLIGHT_FINISH",
        feasible=False, note="IN_FLIGHT_FINISH_NOT_RESTARTED")),
    _case("X2", "初次执行只剩一次请求不足以完成", X2_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=False,
        candidate_basis="NO_EXECUTE", checks=None, accepted=False,
        validated=None, awv=False, advisory="STOP_INSUFFICIENT_BUDGET",
        feasible=False, shortage="REQUESTS_INSUFFICIENT",
        note="INITIAL_EXECUTION_NEEDS_EXECUTE_AND_FINISH")),
    _case("X3", "初次执行有两次请求可完成", X3_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=False,
        candidate_basis="NO_EXECUTE", checks=None, accepted=False,
        validated=None, awv=False, advisory="RUN_INITIAL_EXECUTION",
        feasible=True)),
    _case("X4", "校验通过但证据含错误", X4_REPORT, dict(
        status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
        candidate=None, candidate_basis="CHAIN_INVALID", checks=None,
        accepted=True, validated=None, awv=None,
        advisory="NO_ACTION_TERMINAL", feasible=False,
        unknown="PASSED_WITH_ERRORS")),
    _case("X5", "最终状态与历史冲突", X5_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=False,
        candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED", checks=False,
        accepted=False, validated=False, awv=False,
        advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
        unknown="FINAL_STATUS_CONFLICT")),
    _case("X6", "校验通过后非相邻接受", X6_REPORT, dict(
        status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
        candidate=None, candidate_basis="CHAIN_INVALID", checks=None,
        accepted=True, validated=None, awv=None,
        advisory="NO_ACTION_TERMINAL", feasible=False,
        unknown="NON_ADJACENT_PAIR")),
    _case("X7", "相似但非精确 checks.md 位置", X7_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=None,
        candidate_basis="CHECKS_ONLY_UNPROVEN", checks=None, accepted=False,
        validated=False, awv=False, advisory="NO_CONCLUSION_UNKNOWN",
        feasible=False, unknown="LOCATION_PREFIX_INVALID")),
    _case("X8", "报告执行次数多于事件", X8_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=None,
        candidate_basis="EVIDENCE_INCOMPLETE_EXECUTION_COUNT", checks=None,
        accepted=False, validated=None, awv=False,
        advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
        unknown="EXECUTION_COUNT_EXCEEDS_EVENTS")),
    _case("X9", "预算字段类型非法不抛异常", X9_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=True,
        candidate_basis="LAST_EXECUTE_SUCCESS", checks=None, accepted=False,
        validated=None, awv=False, advisory="STOP_INSUFFICIENT_BUDGET",
        feasible=False, shortage="REQUESTS_UNKNOWN"),
        budget={"requests_remaining": "2", "repair_attempts_remaining": "0"}),
    _case("X10", "未知状态文本不得下结论", X10_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=None,
        candidate_basis="PREFIX_ONLY", checks=None, accepted=False,
        validated=None, awv=False, advisory="NO_CONCLUSION_UNKNOWN",
        feasible=False, unknown="ROUNDS_PREFIX_ONLY")),
    _case("X11", "可信标记来自独立参数", X11_REPORT, dict(
        status="NOT_TERMINAL", terminal="NONE", candidate=False,
        candidate_basis="VALIDATION_CODE_REPAIR_REQUIRED", checks=False,
        accepted=False, validated=False, awv=False,
        advisory="REPAIR_THEN_RERUN", feasible=True),
        trusted=X11_TRUSTED),
    _case("X12", "验证历史调用序号倒序", X12_REPORT, dict(
        status="STRUCTURE_VALIDATED", terminal="EVENT_TERMINAL",
        candidate=None, candidate_basis="CHAIN_INVALID", checks=None,
        accepted=True, validated=None, awv=None,
        advisory="NO_CONCLUSION_UNKNOWN", feasible=False,
        unknown="HISTORY_CALL_ORDER")),
]


# ---------------------------------------------------------------------------
# 旧组合小表适配：同月成员 + 同月收益 → 显式形成月到持有月映射（含跨年）
# ---------------------------------------------------------------------------
def legacy_portfolio(case):
    """把 r1 的同月成员小表适配为 r2 结构；数字与旧预期仍取 r1 原值。"""
    months = list(legacy.PORTFOLIO_CONVENTION["months"])
    convention = {key: value
                  for key, value in legacy.PORTFOLIO_CONVENTION.items()
                  if key != "months"}
    convention["holding_months"] = months
    convention["formation_map"] = {month: month for month in months}
    convention["null_policy"] = "FORBID"
    membership = [
        {"formation_month": row["month"], "group": row["group"],
         "members": list(row["members"])}
        for row in case["membership"]
    ]
    returns = [
        {"holding_month": row["month"], "code": row["code"],
         "return": row["return"]}
        for row in case["returns"]
    ]
    reported = []
    for row in case["reported"]:
        item = {key: value for key, value in row.items() if key != "month"}
        item["holding_month"] = row["month"]
        reported.append(item)
    return convention, membership, returns, reported
