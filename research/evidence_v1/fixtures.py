"""FA v2 离线原型的合成样例与手算真值（仅测试侧使用）。

A 部分：轮次样例
----------------
C*/H* 的 rounds、validation_history 与各项计数，转录自平级
``Task8_round_diagnostics_r2/run_diagnostics.py`` 中已实机验证过的
``case_c*/case_h*`` 的 expect 块（origin=R2_SYNTHETIC_EXPECTATION）。
本原型不重跑旧运行器、不复制其清理流程，只把这些已记录的事实当成
脱敏事件输入，用于“接入前后不改变终态/执行/模型/修复计数”的逐案核对。

N*/P* 为本轮新增反例与中间快照（origin=LAB_SYNTHETIC）：
- 终止后续行、重复/错序轮次、验证索引与历史不一致；
- 仅 checks 证据被存储上限截断（不得断言“只需补说明”）；
- 可信控制层标记覆盖推断；
- 重复同类错误（证据相同 / 证据不同）；
- empty_response、authentication_error、insufficient_balance、
  connection_error、timeout、OUTPUT_TRUNCATED、NO_DECISION_TEXT；
- 候选保留但预算耗尽、候选失效、合法二次执行、二次回读失败；
- 前缀快照用于建议函数的预算拆算（请求额度 vs 执行修复额度）。

B 部分：金融小表
----------------
全部为公开合成数字，手算真值集中在 HAND_* 常量里，核验实现
（finance_checks.py）不读取这些常量。
"""

from __future__ import annotations

TASK_MARKER = "TASKID_MARKER"
REASON_MARKER = "RAW_REPLY_MARKER \\ /path/to/secret"
ROUND_DETAIL_MARKER = "ROUND_DETAIL_MARKER"

FORBIDDEN_TEXTS = [
    "RAW_REPLY_MARKER", TASK_MARKER, ROUND_DETAIL_MARKER, "/path",
]

R2_FIXTURE_FILE = "Task8_round_diagnostics_r2/run_diagnostics.py"


# ---------------------------------------------------------------------------
# A 部分：报告构造
# ---------------------------------------------------------------------------
def _round(index, action, status, **extra):
    entry = {"index": index, "action": action, "status": status}
    entry.update(extra)
    entry["detail"] = ROUND_DETAIL_MARKER
    return entry


def _hist(index, call, status, count=0, codes=(), locations=(),
          truncated=False, complete=True):
    return {
        "validation_index": index,
        "attempt_id": "ATTEMPT",
        "model_call": call,
        "status": status,
        "error_count": count,
        "warning_count": 0,
        "errors_truncated": truncated,
        "warnings_truncated": False,
        "error_enumeration_complete": complete,
        "error_codes": list(codes),
        "locations": list(locations),
        "repair_triggered": False,
        "elapsed_ms": 1,
    }


def _report(status, *, calls, left, repair_left, executions, repairs,
            rounds, history=(), vcount=0, vfail=0, final="NOT_RUN",
            review=(), delivered=False, markers=None):
    report = {
        "task_id": TASK_MARKER,
        "run_id": 1,
        "status": status,
        "reason": REASON_MARKER,
        "model_calls": calls,
        "model_calls_remaining": left,
        "repair_attempts_remaining": repair_left,
        "tool_calls": 0,
        "tool_call_counts": {},
        "execution_count": executions,
        "repair_count": repairs,
        "decision_parse_failures": 0,
        "truncated_responses": 0,
        "elapsed_seconds": 0.0,
        "latest_valid_attempt_id": "ATTEMPT" if delivered else None,
        "rounds": list(rounds),
        "model_requests": [],
        "usage": {},
        "validation_count": vcount,
        "validation_failure_count": vfail,
        "validation_repair_count": 0,
        "validation_history": list(history),
        "final_validation_status": final,
        "needs_review": list(review),
    }
    if markers is not None:
        report["control_markers"] = markers
    return report


_CHECK_ONLY_FAIL = dict(
    count=1, codes=("EMPTY_ARTIFACT",), locations=("checks.md 顶层",),
)
_STRUCTURAL_FAIL = dict(
    count=1, codes=("SCHEMA_REQUIRED",), locations=("tables.rows.value",),
)


def _case(case_id, title, report, expect, origin="R2_SYNTHETIC_EXPECTATION",
          budget=None):
    return {
        "id": case_id,
        "title": title,
        "origin": origin,
        "report": report,
        "budget": budget,
        "expect": expect,
    }


C1_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(3, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 2, "VALIDATION_PASSED")],
)

C2_REPORT = _report(
    "REPAIR_BUDGET_EXHAUSTED", calls=4, left=2, repair_left=0,
    executions=2, repairs=1, delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "execute", "RUNTIME_ERROR", ok=False),
        _round(3, "finish", "REJECTED_NO_VALID_ARTIFACT"),
        _round(4, "execute", "REPAIR_BUDGET_EXHAUSTED", ok=False),
    ],
)

C3_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=3, left=1, repair_left=0,
    executions=1, repairs=0, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "parse_error", "INVALID_JSON"),
        _round(3, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(4, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 3, "VALIDATION_PASSED")],
)

C4_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=5, left=0, repair_left=0,
    executions=4, repairs=3, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "RUNTIME_ERROR", ok=False),
        _round(2, "execute", "RUNTIME_ERROR", ok=False),
        _round(3, "execute", "RUNTIME_ERROR", ok=False),
        _round(4, "execute", "SUCCESS", ok=True),
        _round(5, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(6, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 5, "VALIDATION_PASSED")],
)

C5_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "execute", "SKIPPED_REPAIR_BUDGET_EXHAUSTED", ok=False),
    ],
)

C6_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=4, left=0, repair_left=0,
    executions=2, repairs=1, vcount=2, vfail=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["SCHEMA_REQUIRED"]),
        _round(3, "execute", "SUCCESS", ok=True),
        _round(4, "validation", "VALIDATION_PASSED", validation_index=2,
               error_count=0, error_codes=[]),
        _round(5, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_STRUCTURAL_FAIL),
             _hist(2, 4, "VALIDATION_PASSED")],
)

C6B_REPORT = _report(
    "REPAIR_BUDGET_EXHAUSTED", calls=2, left=1, repair_left=0,
    executions=1, repairs=0, vcount=1, vfail=1, final="VALIDATION_FAILED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["SCHEMA_REQUIRED"]),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_STRUCTURAL_FAIL)],
)

C7_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "finish", "REJECTED_ARTIFACT_NOT_CONFIRMED"),
    ],
)

C8_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, vcount=1, vfail=1, final="VALIDATION_FAILED",
    delivered=True,
    review=["CHECKS_ITEM_NOT_FOUND"],
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_CHECK_ONLY_FAIL)],
)

C9_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=3, left=0, repair_left=0,
    executions=1, repairs=0, vcount=2, vfail=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["EMPTY_ARTIFACT"]),
        _round(3, "validation", "VALIDATION_PASSED", validation_index=2,
               error_count=0, error_codes=[]),
        _round(4, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_CHECK_ONLY_FAIL),
             _hist(2, 3, "VALIDATION_PASSED")],
)

H1_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(3, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 2, "VALIDATION_PASSED")],
)

H2_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=3, left=1, repair_left=0,
    executions=2, repairs=1, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "execute", "SUCCESS", ok=True),
        _round(3, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(4, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
    ],
    history=[_hist(1, 3, "VALIDATION_PASSED")],
)

H3_REPORT = _report(
    "ARTIFACT_VERIFICATION_FAILED", calls=1, left=0, repair_left=0,
    executions=1, repairs=0,
    rounds=[],
)

H4_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=1, left=0, repair_left=0,
    executions=1, repairs=0,
    rounds=[_round(1, "execute", "RUNTIME_ERROR", ok=False)],
)

ROUND_CASES = [
    _case("C1", "成功执行后直接 finish", C1_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": True,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C2", "成功后重执行失败并耗尽修复", C2_REPORT, {
        "status": "REPAIR_BUDGET_EXHAUSTED", "candidate": False,
        "candidate_basis": "EXECUTE_REFUSED_AFTER_EXHAUSTION",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 2, "repairs": 1,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C3", "finish 解析错误后再合法 finish", C3_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": True,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C4", "三次失败后第四次成功", C4_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": True,
        "requests": "CONSISTENT", "executions": 4, "repairs": 3,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C5", "预算用尽仍有待提交产物", C5_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": True,
        "candidate_basis": "SKIPPED_EXECUTE_RETAINED",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C6", "非 checks 结构失败后重执行", C6_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": False, "submitted": True,
        "requests": "CONSISTENT", "executions": 2, "repairs": 1,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C6B", "结构失败且修复预算为 0", C6B_REPORT, {
        "status": "REPAIR_BUDGET_EXHAUSTED", "candidate": False,
        "candidate_basis": "VALIDATION_CODE_REPAIR_REQUIRED",
        "checks_only": False, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C7", "二次回读为空候选撤销", C7_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": False,
        "candidate_basis": "FINISH_ARTIFACT_NOT_CONFIRMED",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C8", "仅 checks 失败候选保留", C8_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": True,
        "candidate_basis": "CHECKS_ONLY_RETAINED",
        "checks_only": True, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("C9", "仅 checks 失败后再次 finish 成功", C9_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": True, "submitted": True,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("H1", "零修复仍可 finish", H1_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": True,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("H2", "有修复额度时重执行", H2_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": True,
        "requests": "CONSISTENT", "executions": 2, "repairs": 1,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("H3", "首次回读未确认", H3_REPORT, {
        "status": "ARTIFACT_VERIFICATION_FAILED", "candidate": False,
        "candidate_basis": "NO_EXECUTE",
        "checks_only": None, "submitted": False,
        "requests": "REQUESTS_PARTIAL", "executions": 0, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
    _case("H4", "运行失败后预算耗尽", H4_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": False,
        "candidate_basis": "LAST_EXECUTE_NOT_SUCCESS",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }),
]

# ---------------------------------------------------------------------------
# A 部分：新增反例与中间快照
# ---------------------------------------------------------------------------
N1_REPORT = _report(
    "STRUCTURE_VALIDATED", calls=3, left=0, repair_left=0,
    executions=2, repairs=1, vcount=1, final="VALIDATION_PASSED",
    delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_PASSED", validation_index=1,
               error_count=0, error_codes=[]),
        _round(3, "finish", "ACCEPTED", validation_status="VALIDATION_PASSED"),
        _round(4, "execute", "SUCCESS", ok=True),
    ],
    history=[_hist(1, 2, "VALIDATION_PASSED")],
)

N2_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=1,
    executions=1, repairs=0,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(1, "execute", "SUCCESS", ok=True),
    ],
)

N3_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=1,
    executions=1, repairs=0, vcount=1, vfail=1, final="VALIDATION_FAILED",
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=2,
               error_count=1, error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_CHECK_ONLY_FAIL)],
)

N4_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=1,
    executions=1, repairs=0, vcount=1, vfail=1, final="VALIDATION_FAILED",
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=4, error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", count=4,
                   codes=("EMPTY_ARTIFACT",),
                   locations=("checks.md 顶层", "checks.md 顶层",
                              "checks.md 顶层"))],
)

N5_REPORT = _report(
    None, calls=2, left=1, repair_left=1, executions=1, repairs=0,
    vcount=1, vfail=1, final="VALIDATION_FAILED",
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["EMPTY_ARTIFACT"]),
    ],
    history=[_hist(1, 2, "VALIDATION_FAILED", **_CHECK_ONLY_FAIL)],
    markers={1: {"checks_only": False}},
)

N6_REPORT = _report(
    None, calls=2, left=1, repair_left=1, executions=2, repairs=1,
    rounds=[
        _round(1, "execute", "RUNTIME_ERROR", ok=False),
        _round(2, "execute", "RUNTIME_ERROR", ok=False),
    ],
)

N7_REPORT = _report(
    None, calls=4, left=2, repair_left=1, executions=2, repairs=1,
    vcount=2, vfail=2, final="VALIDATION_FAILED",
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
               error_count=1, error_codes=["SCHEMA_REQUIRED"]),
        _round(3, "execute", "SUCCESS", ok=True),
        _round(4, "validation", "VALIDATION_FAILED", validation_index=2,
               error_count=1, error_codes=["ROW_COUNT_MISMATCH"]),
    ],
    history=[
        _hist(1, 2, "VALIDATION_FAILED", count=1,
              codes=("SCHEMA_REQUIRED",), locations=("tables.rows.value",)),
        _hist(2, 4, "VALIDATION_FAILED", count=1,
              codes=("ROW_COUNT_MISMATCH",), locations=("tables.rows",)),
    ],
)

N8_REPORT = _report(
    "MODEL_ERROR", calls=1, left=0, repair_left=0, executions=0, repairs=0,
    rounds=[_round(1, "model", "empty_response")],
)

N9_REPORT = _report(
    "MODEL_ERROR", calls=1, left=0, repair_left=0, executions=0, repairs=0,
    rounds=[_round(1, "model", "authentication_error")],
)

N10_REPORT = _report(
    "MODEL_ERROR", calls=1, left=0, repair_left=0, executions=0, repairs=0,
    rounds=[_round(1, "model", "insufficient_balance")],
)

N11_REPORT = _report(
    "MODEL_ERROR", calls=1, left=0, repair_left=0, executions=0, repairs=0,
    rounds=[_round(1, "model", "timeout")],
)

N12_REPORT = _report(
    "MODEL_ERROR", calls=1, left=0, repair_left=0, executions=0, repairs=0,
    rounds=[_round(1, "model", "connection_error")],
)

N13_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, delivered=True,
    rounds=[
        _round(1, "model", "OUTPUT_TRUNCATED"),
        _round(2, "execute", "SUCCESS", ok=True),
    ],
)

N14_REPORT = _report(
    "MODEL_BUDGET_EXHAUSTED", calls=1, left=0, repair_left=0,
    executions=0, repairs=0,
    rounds=[_round(1, "invalid_output", "NO_DECISION_TEXT")],
)

N15_REPORT = _report(
    None, calls=2, left=0, repair_left=1, executions=2, repairs=1,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "execute", "SOMETHING_NEW"),
    ],
)

N16_REPORT = _report(
    "READY_FOR_VALIDATION", calls=2, left=0, repair_left=0,
    executions=1, repairs=0, delivered=True,
    rounds=[
        _round(1, "execute", "SUCCESS", ok=True),
        _round(2, "finish", "ACCEPTED"),
    ],
)

N17_REPORT = _report(
    "BACKEND_UNAVAILABLE", calls=1, left=0, repair_left=0,
    executions=1, repairs=0, delivered=True,
    rounds=[_round(1, "execute", "SUCCESS", ok=True)],
)

LAB_CASES = [
    _case("N1", "终止后仍有后续行", N1_REPORT, {
        "status": "STRUCTURE_VALIDATED", "candidate": None,
        "candidate_basis": "ORDER_CONFLICT", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 2, "repairs": 1,
        "advisory": "NO_CONCLUSION_UNKNOWN", "feasible": False,
        "unknown": "TERMINAL_ORDER_CONFLICT",
    }, origin="LAB_SYNTHETIC"),
    _case("N2", "重复轮次序号只保留前缀", N2_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": None,
        "candidate_basis": "PREFIX_ONLY", "checks_only": None,
        "submitted": False, "requests": "REQUESTS_PARTIAL",
        "executions": 1, "repairs": 0,
        "advisory": "NO_CONCLUSION_UNKNOWN", "feasible": False,
        "unknown": "ROUNDS_PREFIX_ONLY",
    }, origin="LAB_SYNTHETIC"),
    _case("N3", "验证索引与历史不一致", N3_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": None,
        "candidate_basis": "CHECKS_ONLY_UNPROVEN", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
        "unknown": "VALIDATION_INDEX_MISMATCH",
    }, origin="LAB_SYNTHETIC"),
    _case("N4", "错误数超过位置存储上限", N4_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": None,
        "candidate_basis": "CHECKS_ONLY_UNPROVEN", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
        "unknown": "VALIDATION_LOCATIONS_TRUNCATED",
    }, origin="LAB_SYNTHETIC"),
    _case("N5", "控制层标记覆盖推断", N5_REPORT, {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "VALIDATION_CODE_REPAIR_REQUIRED",
        "checks_only": False, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "REPAIR_THEN_RERUN", "feasible": True,
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 2, "repair_attempts_remaining": 1}),
    _case("N6", "同类错误证据相同", N6_REPORT, {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "LAST_EXECUTE_NOT_SUCCESS", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 2, "repairs": 1,
        "advisory": "DIAGNOSE_REPEATED_ERROR", "feasible": True,
        "note": "REPEATED_FAILURE_SAME_EVIDENCE",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 3, "repair_attempts_remaining": 1}),
    _case("N7", "同类错误证据不同仍允许修复", N7_REPORT, {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "VALIDATION_CODE_REPAIR_REQUIRED",
        "checks_only": False, "submitted": False,
        "requests": "CONSISTENT", "executions": 2, "repairs": 1,
        "advisory": "REPAIR_THEN_RERUN", "feasible": True,
        "note": "REPEATED_TYPE_DIFFERENT_EVIDENCE_ALLOWED",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 2, "repair_attempts_remaining": 1}),
    _case("N8", "空响应单独归因", N8_REPORT, {
        "status": "MODEL_ERROR", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "MODEL_TRANSIENT_NO_RETRY", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N9", "鉴权失败单独归因", N9_REPORT, {
        "status": "MODEL_ERROR", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "MODEL_AUTH_BLOCK", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N10", "余额不足单独归因", N10_REPORT, {
        "status": "MODEL_ERROR", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "MODEL_BALANCE_BLOCK", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N11", "超时单独归因", N11_REPORT, {
        "status": "MODEL_ERROR", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "MODEL_NETWORK_BLOCK", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N12", "连接异常单独归因", N12_REPORT, {
        "status": "MODEL_ERROR", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "MODEL_NETWORK_BLOCK", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N13", "截断后成功但预算耗尽", N13_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": True,
        "candidate_basis": "LAST_EXECUTE_SUCCESS", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N14", "无决策文本后预算耗尽", N14_REPORT, {
        "status": "MODEL_BUDGET_EXHAUSTED", "candidate": False,
        "candidate_basis": "NO_EXECUTE", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 0, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N15", "未知状态文本只保留前缀", N15_REPORT, {
        "status": "NOT_TERMINAL", "candidate": None,
        "candidate_basis": "PREFIX_ONLY", "checks_only": None,
        "submitted": False, "requests": "REQUESTS_PARTIAL",
        "executions": 1, "repairs": 0,
        "advisory": "NO_CONCLUSION_UNKNOWN", "feasible": False,
        "unknown": "ROUNDS_PREFIX_ONLY",
    }, origin="LAB_SYNTHETIC"),
    _case("N16", "无验证证据不得标记提交", N16_REPORT, {
        "status": "READY_FOR_VALIDATION", "candidate": False,
        "candidate_basis": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
    _case("N17", "终止且候选不得交付", N17_REPORT, {
        "status": "BACKEND_UNAVAILABLE", "candidate": None,
        "candidate_basis": "TERMINAL_WITHOUT_DELIVERY_EVIDENCE",
        "checks_only": None, "submitted": False,
        "requests": "CONSISTENT", "executions": 1, "repairs": 0,
        "advisory": "NO_ACTION_TERMINAL", "feasible": False,
    }, origin="LAB_SYNTHETIC"),
]

PREFIX_CASES = [
    _case("P1", "成功待提交，最后一次请求", _report(
        None, calls=1, left=1, repair_left=0, executions=1, repairs=0,
        rounds=[_round(1, "execute", "SUCCESS", ok=True)], delivered=True,
    ), {
        "status": "NOT_TERMINAL", "candidate": True,
        "candidate_basis": "LAST_EXECUTE_SUCCESS", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "SUBMIT_FINISH", "feasible": True,
        "note": "LAST_REQUEST_RESERVED_FOR_DELIVERY",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 0}),
    _case("P2", "仅 checks 缺口可用最后一次请求", _report(
        None, calls=2, left=1, repair_left=0, executions=1, repairs=0,
        vcount=1, vfail=1, final="VALIDATION_FAILED", delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
                   error_count=1, error_codes=["EMPTY_ARTIFACT"]),
        ],
        history=[_hist(1, 2, "VALIDATION_FAILED", **_CHECK_ONLY_FAIL)],
    ), {
        "status": "NOT_TERMINAL", "candidate": True,
        "candidate_basis": "CHECKS_ONLY_RETAINED", "checks_only": True,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "RESUBMIT_CHECKS_ONLY", "feasible": True,
        "note": "LAST_REQUEST_RESERVED_FOR_DELIVERY",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 0}),
    _case("P3", "结构修复需执行与提交各一次", _report(
        None, calls=2, left=2, repair_left=1, executions=1, repairs=0,
        vcount=1, vfail=1, final="VALIDATION_FAILED", delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
                   error_count=1, error_codes=["SCHEMA_REQUIRED"]),
        ],
        history=[_hist(1, 2, "VALIDATION_FAILED", **_STRUCTURAL_FAIL)],
    ), {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "VALIDATION_CODE_REPAIR_REQUIRED",
        "checks_only": False, "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "REPAIR_THEN_RERUN", "feasible": True,
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 2, "repair_attempts_remaining": 1}),
    _case("P4", "只剩一次请求不足以结构修复", _report(
        None, calls=2, left=1, repair_left=1, executions=1, repairs=0,
        vcount=1, vfail=1, final="VALIDATION_FAILED", delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "validation", "VALIDATION_FAILED", validation_index=1,
                   error_count=1, error_codes=["SCHEMA_REQUIRED"]),
        ],
        history=[_hist(1, 2, "VALIDATION_FAILED", **_STRUCTURAL_FAIL)],
    ), {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "VALIDATION_CODE_REPAIR_REQUIRED",
        "checks_only": False, "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "STOP_INSUFFICIENT_BUDGET", "feasible": False,
        "shortage": "REQUESTS_INSUFFICIENT",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 1}),
    _case("P5", "预算拦截未执行不撤销候选", _report(
        None, calls=2, left=1, repair_left=0, executions=1, repairs=0,
        delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "execute", "SKIPPED_REPAIR_BUDGET_EXHAUSTED", ok=False),
        ],
    ), {
        "status": "NOT_TERMINAL", "candidate": True,
        "candidate_basis": "SKIPPED_EXECUTE_RETAINED", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "SUBMIT_FINISH", "feasible": True,
        "note": "LAST_REQUEST_RESERVED_FOR_DELIVERY",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 0}),
    _case("P6", "候选因失败执行撤销且无修复额度", _report(
        None, calls=2, left=2, repair_left=0, executions=2, repairs=1,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "execute", "RUNTIME_ERROR", ok=False),
        ], delivered=True,
    ), {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "LAST_EXECUTE_NOT_SUCCESS", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 2, "repairs": 1,
        "advisory": "STOP_INSUFFICIENT_BUDGET", "feasible": False,
        "note": "NO_REPAIR_BUDGET",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 2, "repair_attempts_remaining": 0}),
    _case("P7", "二次回读失败后可重执行", _report(
        None, calls=2, left=3, repair_left=1, executions=1, repairs=0,
        delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "finish", "REJECTED_ARTIFACT_NOT_CONFIRMED"),
        ],
    ), {
        "status": "NOT_TERMINAL", "candidate": False,
        "candidate_basis": "FINISH_ARTIFACT_NOT_CONFIRMED",
        "checks_only": None, "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "REPAIR_THEN_RERUN", "feasible": True,
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 3, "repair_attempts_remaining": 1}),
    _case("P8", "终止后继续动作不得下结论", _report(
        None, calls=3, left=1, repair_left=1, executions=2, repairs=1,
        vcount=1, final="VALIDATION_PASSED", delivered=True,
        rounds=[
            _round(1, "execute", "SUCCESS", ok=True),
            _round(2, "validation", "VALIDATION_PASSED", validation_index=1,
                   error_count=0, error_codes=[]),
            _round(3, "finish", "ACCEPTED",
                   validation_status="VALIDATION_PASSED"),
            _round(4, "execute", "SUCCESS", ok=True),
        ],
        history=[_hist(1, 2, "VALIDATION_PASSED")],
    ), {
        "status": "NOT_TERMINAL", "candidate": None,
        "candidate_basis": "ORDER_CONFLICT", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 2, "repairs": 1,
        "advisory": "NO_CONCLUSION_UNKNOWN", "feasible": False,
        "unknown": "TERMINAL_ORDER_CONFLICT",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": 1, "repair_attempts_remaining": 1}),
    _case("P9", "预算未知时不放行交付", _report(
        None, calls=1, left=None, repair_left=None, executions=1, repairs=0,
        rounds=[_round(1, "execute", "SUCCESS", ok=True)], delivered=True,
    ), {
        "status": "NOT_TERMINAL", "candidate": True,
        "candidate_basis": "LAST_EXECUTE_SUCCESS", "checks_only": None,
        "submitted": False, "requests": "CONSISTENT",
        "executions": 1, "repairs": 0,
        "advisory": "STOP_INSUFFICIENT_BUDGET", "feasible": False,
        "shortage": "REQUESTS_UNKNOWN",
    }, origin="LAB_SYNTHETIC",
        budget={"requests_remaining": None, "repair_attempts_remaining": None}),
]

ALL_ROUND_CASES = ROUND_CASES + LAB_CASES + PREFIX_CASES


# ---------------------------------------------------------------------------
# B 部分：资产收益率小表（单位：万元；全部为公开合成数字）
# ---------------------------------------------------------------------------
ASSET_TABLE = [
    {"company": "C01", "year": 2023, "net_profit": "900", "total_assets": "9000"},
    {"company": "C01", "year": 2024, "net_profit": "1200", "total_assets": "14000"},
    {"company": "C02", "year": 2023, "net_profit": "1200", "total_assets": "10000"},
    {"company": "C02", "year": 2024, "net_profit": "1200", "total_assets": "10000"},
    {"company": "C03", "year": 2024, "net_profit": "500", "total_assets": "12000"},
    {"company": "C04", "year": 2024, "net_profit": "300", "total_assets": "0"},
    {"company": "C05", "year": 2023, "net_profit": "800", "total_assets": "7500"},
    {"company": "C05", "year": 2024, "net_profit": "1000", "total_assets": "12500"},
    {"company": "C06", "year": 2024, "net_profit": None, "total_assets": "9000"},
    {"company": "C07", "year": 2023, "net_profit": "700", "total_assets": "-1500"},
    {"company": "C07", "year": 2024, "net_profit": "600", "total_assets": "15000"},
    {"company": "C08", "year": 2024, "net_profit": "240", "total_assets": "8000"},
]

ASSET_DUPLICATE_TABLE = ASSET_TABLE + [
    {"company": "C01", "year": 2024, "net_profit": "1200", "total_assets": "14000"},
]


def asset_convention(basis, company, year):
    return {
        "rule_version": "asset_return_v1",
        "denominator_basis": basis,
        "table_unit": "CNY_10K",
        "ratio_unit": "PERCENT",
        "missing_policy": "REJECT",
        "tolerance": "0.000001",
        "as_of": "2024-12-31",
        "target": {"company": company, "year": year},
    }


# 手算真值（测试侧）：profit / 分母 * 100，保留 6 位小数。
HAND_ASSET = {
    # C01 期末：1200 / 14000 = 8.571428571% -> 8.571429
    "C01_PERIOD_END": {"value": "8.571429", "denominator": "14000.000000"},
    # C01 平均：(9000 + 14000) / 2 = 11500；1200 / 11500 = 10.4347826%
    "C01_AVERAGE": {"value": "10.434783", "denominator": "11500.000000"},
    # C02 资产不变：1200 / 10000 = 12%，两种口径数值相同
    "C02_PERIOD_END": {"value": "12.000000", "denominator": "10000.000000"},
    "C02_AVERAGE": {"value": "12.000000", "denominator": "10000.000000"},
    # C05 期末：1000 / 12500 = 8%；平均：(7500+12500)/2 = 10000 -> 10%
    "C05_PERIOD_END": {"value": "8.000000", "denominator": "12500.000000"},
    "C05_AVERAGE": {"value": "10.000000", "denominator": "10000.000000"},
    # C08 期末：240 / 8000 = 3%（无上年行也应可算）
    "C08_PERIOD_END": {"value": "3.000000", "denominator": "8000.000000"},
}

ASSET_CASES = [
    {
        "id": "F1", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "8.571429",
                     "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END",
                     "denominator_value": "14000"},
        "hand": HAND_ASSET["C01_PERIOD_END"],
    },
    {
        "id": "F2", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "convention": asset_convention("AVERAGE_TWO_YEAR_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "10.434783",
                     "ratio_unit": "PERCENT",
                     "declared_basis": "AVERAGE_TWO_YEAR_END",
                     "denominator_value": "11500"},
        "hand": HAND_ASSET["C01_AVERAGE"],
    },
    {
        "id": "F3", "expect": "CONFLICT", "numeric": "MATCH",
        "method": "MISMATCH",
        "convention": asset_convention("PERIOD_END", "C02", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C02", "year": 2024, "value": "12",
                     "ratio_unit": "PERCENT",
                     "declared_basis": "AVERAGE_TWO_YEAR_END",
                     "denominator_value": "10000"},
        "hand": HAND_ASSET["C02_PERIOD_END"],
        "note": "资产不变时两种口径数值相同，但计算依据错",
    },
    {
        "id": "F4", "expect": "PASS", "numeric": "MATCH",
        "method": "UNVERIFIABLE",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "8.571429",
                     "ratio_unit": "PERCENT"},
        "hand": HAND_ASSET["C01_PERIOD_END"],
        "note": "只有数值没有过程：数值一致但方法不可证",
    },
    {
        "id": "F5", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("AVERAGE_TWO_YEAR_END", "C03", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C03", "year": 2024, "value": "4.166667",
                     "ratio_unit": "PERCENT",
                     "declared_basis": "AVERAGE_TWO_YEAR_END"},
        "pending": "DENOMINATOR_UNAVAILABLE",
        "note": "断年不得静默补值",
    },
    {
        "id": "F6", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C04", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C04", "year": 2024, "value": "0",
                     "ratio_unit": "PERCENT"},
        "pending": "DENOMINATOR_NON_POSITIVE",
    },
    {
        "id": "F7", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("AVERAGE_TWO_YEAR_END", "C07", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C07", "year": 2024, "value": "4",
                     "ratio_unit": "PERCENT"},
        "pending": "DENOMINATOR_NON_POSITIVE",
    },
    {
        "id": "F8", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C06", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C06", "year": 2024, "value": "13.333333",
                     "ratio_unit": "PERCENT"},
        "pending": "MISSING_PROFIT",
    },
    {
        "id": "F9", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "convention": asset_convention("PERIOD_END", "C05", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C05", "year": 2024, "value": "0.08",
                     "ratio_unit": "DECIMAL",
                     "declared_basis": "PERIOD_END",
                     "denominator_value": "12500"},
        "hand": HAND_ASSET["C05_PERIOD_END"],
        "note": "比率单位不同但可确定性换算",
    },
    {
        "id": "F10", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C05", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C99", "year": 2024, "value": "8",
                     "ratio_unit": "PERCENT"},
        "pending": "TARGET_MISMATCH",
    },
    {
        "id": "F11", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "convention": asset_convention("AVERAGE_TWO_YEAR_END", "C05", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C05", "year": 2024, "value": "10",
                     "ratio_unit": "PERCENT",
                     "declared_basis": "AVERAGE_TWO_YEAR_END",
                     "denominator_value": "10000"},
        "hand": HAND_ASSET["C05_AVERAGE"],
    },
    {
        "id": "F12", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_DUPLICATE_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "8.571429",
                     "ratio_unit": "PERCENT"},
        "pending": "DUPLICATE_KEY",
    },
    {
        "id": "F13", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "convention": asset_convention("PERIOD_END", "C08", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C08", "year": 2024, "value": "3",
                     "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END",
                     "denominator_value": "8000"},
        "hand": HAND_ASSET["C08_PERIOD_END"],
        "note": "期末法无需上年",
    },
    {
        "id": "F14", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "8.571429"},
        "pending": "REPORTED_UNIT_MISSING",
        "note": "单位缺失不猜测",
    },
    {
        "id": "F15", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": None,
                     "ratio_unit": "PERCENT"},
        "pending": "REPORTED_VALUE_MISSING",
    },
    {
        "id": "F16", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "convention": asset_convention("PERIOD_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "7.5",
                     "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END",
                     "denominator_value": "14000"},
        "hand": HAND_ASSET["C01_PERIOD_END"],
    },
    {
        "id": "F17", "expect": "CONFLICT", "numeric": "MATCH",
        "method": "MISMATCH",
        "convention": asset_convention("AVERAGE_TWO_YEAR_END", "C01", 2024),
        "table": ASSET_TABLE,
        "reported": {"company": "C01", "year": 2024, "value": "10.434783",
                     "ratio_unit": "PERCENT", "declared_basis": "PERIOD_END",
                     "denominator_value": "14000"},
        "hand": HAND_ASSET["C01_AVERAGE"],
        "note": "数字看起来对、方法却不对",
    },
]


# ---------------------------------------------------------------------------
# B 部分：月度组合小表（收益率单位：%；全部为公开合成数字）
# ---------------------------------------------------------------------------
PORTFOLIO_CONVENTION = {
    "rule_version": "portfolio_month_v1",
    "months": ["2023-11", "2023-12", "2024-01", "2024-02"],
    "groups": ["A", "B"],
    "weighting": "EQUAL",
    "missing_policy": "EXCLUDE_AND_COUNT",
    "delta": "A_MINUS_B",
    "ratio_unit": "PERCENT",
    "tolerance": "0.000001",
}

BASE_MEMBERSHIP = [
    {"month": "2023-11", "group": "A", "members": ["S01", "S02", "S03"]},
    {"month": "2023-11", "group": "B", "members": ["S11", "S12", "S13"]},
    {"month": "2023-12", "group": "A",
     "members": ["S01", "S02", "S03", "S04"]},
    {"month": "2023-12", "group": "B",
     "members": ["S11", "S12", "S13", "S14"]},
    {"month": "2024-01", "group": "A", "members": ["S02", "S03", "S04"]},
    {"month": "2024-01", "group": "B", "members": ["S12", "S13", "S14"]},
    {"month": "2024-02", "group": "A", "members": ["S01", "S02"]},
    {"month": "2024-02", "group": "B", "members": ["S11", "S12"]},
]

BASE_RETURNS = [
    {"month": "2023-11", "code": "S01", "return": "1.0"},
    {"month": "2023-11", "code": "S02", "return": "2.0"},
    {"month": "2023-11", "code": "S03", "return": "3.0"},
    {"month": "2023-11", "code": "S11", "return": "0.0"},
    {"month": "2023-11", "code": "S12", "return": "-1.0"},
    {"month": "2023-11", "code": "S13", "return": "4.0"},
    {"month": "2023-12", "code": "S01", "return": "-2.0"},
    {"month": "2023-12", "code": "S02", "return": "0.0"},
    {"month": "2023-12", "code": "S03", "return": "3.0"},
    {"month": "2023-12", "code": "S04", "return": "5.0"},
    {"month": "2023-12", "code": "S11", "return": "1.5"},
    {"month": "2023-12", "code": "S12", "return": "2.5"},
    {"month": "2023-12", "code": "S13", "return": "0.0"},
    {"month": "2023-12", "code": "S14", "return": "-4.0"},
    {"month": "2024-01", "code": "S02", "return": "4.0"},
    {"month": "2024-01", "code": "S03", "return": "-1.0"},
    {"month": "2024-01", "code": "S04", "return": "2.0"},
    {"month": "2024-01", "code": "S12", "return": "3.0"},
    {"month": "2024-01", "code": "S13", "return": "1.0"},
    {"month": "2024-01", "code": "S14", "return": "-2.0"},
    {"month": "2024-02", "code": "S01", "return": "2.0"},
    {"month": "2024-02", "code": "S02", "return": "3.0"},
    {"month": "2024-02", "code": "S11", "return": "-1.0"},
    {"month": "2024-02", "code": "S12", "return": "1.0"},
]

# 手算真值（测试侧）：
# 2023-11 A=(1+2+3)/3=2；B=(0-1+4)/3=1；差值 1
# 2023-12 A=(-2+0+3+5)/4=1.5；B=(1.5+2.5+0-4)/4=0；差值 1.5
# 2024-01 A=(4-1+2)/3=1.6666667；B=(3+1-2)/3=0.6666667；差值 1
# 2024-02 A=(2+3)/2=2.5；B=(-1+1)/2=0；差值 2.5
HAND_PORTFOLIO = {
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000", "n_valid_a": 3, "n_valid_b": 3},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000", "n_valid_a": 4, "n_valid_b": 4},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000", "n_valid_a": 3, "n_valid_b": 3},
    "2024-02": {"mean_a": "2.500000", "mean_b": "0.000000",
                "delta": "2.500000", "n_valid_a": 2, "n_valid_b": 2},
}

PORTFOLIO_METHOD = {
    "weighting": "EQUAL",
    "missing_policy": "EXCLUDE_AND_COUNT",
    "delta": "A_MINUS_B",
}


def _reported_months(values, method=True):
    rows = []
    for month, payload in values.items():
        row = {"month": month, **payload}
        if method:
            row["method"] = dict(PORTFOLIO_METHOD)
        rows.append(row)
    return rows


BASE_REPORTED = _reported_months(HAND_PORTFOLIO)

_EXTRA_YEAR_JOIN = {
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000"},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    # 错用上一条（2023-12）记录替代 2024-01：
    "2024-01": {"mean_a": "2.666667", "mean_b": "-0.500000",
                "delta": "3.166667"},
    "2024-02": {"mean_a": "2.500000", "mean_b": "0.000000",
                "delta": "2.500000"},
}

_ZERO_FILL = {
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000"},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000"},
    "2024-02": {"mean_a": "0.000000", "mean_b": "0.000000",
                "delta": "0.000000"},
}

_DROP_ZERO_MEMBER = {
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.500000",
                "delta": "0.500000"},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000"},
    "2024-02": {"mean_a": "2.500000", "mean_b": "0.000000",
                "delta": "2.500000"},
}

_REVERSED_DELTA = {
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "-1.000000"},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000"},
    "2024-02": {"mean_a": "2.500000", "mean_b": "0.000000",
                "delta": "2.500000"},
}

_ALL_ZERO_RETURNS = [
    row for row in BASE_RETURNS if row["month"] != "2024-02"
] + [
    {"month": "2024-02", "code": "S01", "return": "0.0"},
    {"month": "2024-02", "code": "S02", "return": "0.0"},
    {"month": "2024-02", "code": "S11", "return": "0.0"},
    {"month": "2024-02", "code": "S12", "return": "0.0"},
]

_SWAPPED_MEMBERSHIP = []
for row in BASE_MEMBERSHIP:
    if row["month"] == "2023-12":
        if row["group"] == "A":
            _SWAPPED_MEMBERSHIP.append(
                {"month": "2023-12", "group": "A",
                 "members": ["S11", "S02", "S03", "S04"]})
        else:
            _SWAPPED_MEMBERSHIP.append(
                {"month": "2023-12", "group": "B",
                 "members": ["S01", "S12", "S13", "S14"]})
    else:
        _SWAPPED_MEMBERSHIP.append({
            "month": row["month"], "group": row["group"],
            "members": list(row["members"]),
        })

_MISSING_FEB_MEMBERSHIP = [
    row for row in BASE_MEMBERSHIP if row["month"] != "2024-02"
]

_MISSING_FEB_RETURNS = [
    row for row in BASE_RETURNS if row["month"] != "2024-02"
]

_DUPLICATE_RETURNS = BASE_RETURNS + [
    {"month": "2023-12", "code": "S02", "return": "0.5"},
]

_COUNT_MISMATCH_REPORTED = _reported_months({
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000", "n_valid_a": 5},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000"},
    "2024-02": {"mean_a": "2.500000", "mean_b": "0.000000",
                "delta": "2.500000"},
})

_EXTRA_MONTH_REPORTED = _reported_months({
    **HAND_PORTFOLIO,
    "2024-03": {"mean_a": "1.000000", "mean_b": "1.000000",
                "delta": "0.000000"},
})

_WRONG_METHOD_REPORTED = []
for row in BASE_REPORTED:
    copied = dict(row)
    copied["method"] = {"weighting": "PRICE_WEIGHTED",
                        "missing_policy": "EXCLUDE_AND_COUNT",
                        "delta": "A_MINUS_B"}
    _WRONG_METHOD_REPORTED.append(copied)

_NULL_FEB_REPORTED = _reported_months({
    "2023-11": {"mean_a": "2.000000", "mean_b": "1.000000",
                "delta": "1.000000"},
    "2023-12": {"mean_a": "1.500000", "mean_b": "0.000000",
                "delta": "1.500000"},
    "2024-01": {"mean_a": "1.666667", "mean_b": "0.666667",
                "delta": "1.000000"},
    "2024-02": {"mean_a": None, "mean_b": None, "delta": None},
})

PORTFOLIO_CASES = [
    {
        "id": "G1", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": BASE_REPORTED,
        "note": "基线：跨年 + 含 0 收益成员",
    },
    {
        "id": "G2", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _reported_months(_EXTRA_YEAR_JOIN),
        "note": "跨年错用上一条记录替代自然月",
    },
    {
        "id": "G3", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": _MISSING_FEB_RETURNS,
        "reported": _reported_months(_ZERO_FILL),
        "note": "无有效样本填零",
    },
    {
        "id": "G4", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "membership": BASE_MEMBERSHIP, "returns": _DUPLICATE_RETURNS,
        "reported": BASE_REPORTED,
        "note": "重复键不择一",
    },
    {
        "id": "G5", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _reported_months(_DROP_ZERO_MEMBER),
        "note": "漏掉收益恰为零的成员",
    },
    {
        "id": "G6", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": _SWAPPED_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": BASE_REPORTED,
        "note": "等量换成员后仍用旧成员表",
    },
    {
        "id": "G7", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _reported_months(_REVERSED_DELTA),
        "note": "差值方向反转",
    },
    {
        "id": "G8", "expect": "PASS", "numeric": "MATCH", "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": _ALL_ZERO_RETURNS,
        "reported": _reported_months({**HAND_PORTFOLIO, "2024-02": {
            "mean_a": "0.000000", "mean_b": "0.000000",
            "delta": "0.000000"}}),
        "note": "正常收益恰为零不得拒绝",
    },
    {
        "id": "G9", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _EXTRA_MONTH_REPORTED,
        "note": "自报超出约定月份无法核验",
    },
    {
        "id": "G10", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "MATCH",
        "membership": _MISSING_FEB_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": BASE_REPORTED,
        "note": "成员表断月",
    },
    {
        "id": "G11", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _COUNT_MISMATCH_REPORTED,
        "note": "有效样本数不一致",
    },
    {
        "id": "G12", "expect": "UNKNOWN", "numeric": "UNKNOWN",
        "method": "MATCH",
        "membership": BASE_MEMBERSHIP, "returns": _MISSING_FEB_RETURNS,
        "reported": _NULL_FEB_REPORTED,
        "note": "无样本且自报空值：未知而非零",
    },
    {
        "id": "G13", "expect": "CONFLICT", "numeric": "MISMATCH",
        "method": "MISMATCH",
        "membership": BASE_MEMBERSHIP, "returns": BASE_RETURNS,
        "reported": _WRONG_METHOD_REPORTED,
        "note": "自报口径与约定不一致",
    },
]
