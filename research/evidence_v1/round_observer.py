"""FA v2 离线原型 A（r2）：只读逐轮观察器 + 建议函数。

r2 相对 r1 的严格化
------------------
1. 终止判定同时看事件与报告：最后一条已是终止事件时（含 ACCEPTED 仍有余量、
   模型鉴权/连接失败、执行后端致命错误），即使 report.status 尚未生成，
   也不再建议执行或交卷；VALIDATION_PASSED 与 ACCEPTED 属同一次 finish 内部，
   不建议第二次 finish。
2. 校验成功也校验链条：缺前置有效执行、跨执行旧验证、非相邻配对、通过却有
   错误、最终状态冲突、历史索引/调用序号/计数不一致，都不能确认交付。
3. 分开“控制器接受”“结构通过”“记录器已封存”：无记录器证据时封存恒为 UNKNOWN；
   用 accepted_with_validation 表示已接受且校验通过。
4. 可信标记只来自独立参数 trusted，报告内字段一律忽略。
5. 纯观察、纯建议：不改变消息/预算/状态，不执行、不重试、不消费。
"""

from __future__ import annotations

import json
from typing import Any, Optional

# 只读核对后冻结的错误码白名单副本（来源：正式项目 agent/harness.py 的
# _VALIDATION_ERROR_CODE_WHITELIST 与 _VALIDATION_REVIEW_CODE_WHITELIST）。
# 原型不导入正式项目模块，避免把离线观察器与运行时耦合。
_VALIDATION_ERROR_CODE_WHITELIST = frozenset({
    "ARTIFACT_TOO_LARGE", "EMPTY_ARTIFACT", "EXTRA_ARTIFACT",
    "INTERNAL_CONSISTENCY_ERROR", "INVALID_ARTIFACTS", "INVALID_ARTIFACT_KEY",
    "INVALID_ARTIFACT_NAME", "INVALID_ARTIFACT_TYPE", "INVALID_ENCODING",
    "INVALID_JSON", "INVALID_UNICODE", "JSON_TOO_DEEP", "MISSING_ARTIFACT",
    "MISSING_EXPECTED_KEY", "MISSING_QUESTION_ID", "NON_FINITE_NUMBER",
    "NUMBER_TOO_LARGE", "QUESTION_ID_MISMATCH", "ROW_COUNT_MISMATCH",
    "TOP_LEVEL_NOT_OBJECT", "WHITESPACE_ONLY", "DUPLICATE_KEY",
    "DUPLICATE_SET_RECORD", "SCHEMA_TYPE", "SCHEMA_REQUIRED",
    "SCHEMA_ADDITIONAL_PROPERTY", "SCHEMA_CONST", "SCHEMA_ENUM",
    "SCHEMA_MINIMUM", "SCHEMA_MAXIMUM", "SCHEMA_EXCLUSIVE_MINIMUM",
    "SCHEMA_EXCLUSIVE_MAXIMUM", "SCHEMA_MIN_LENGTH", "SCHEMA_MAX_LENGTH",
    "SCHEMA_PATTERN", "SCHEMA_MIN_ITEMS", "SCHEMA_MAX_ITEMS",
    "SCHEMA_UNIQUE_ITEMS", "SCHEMA_ITEMS", "SCHEMA_VIOLATION",
    "VALIDATION_ERROR",
})

_VALIDATION_REVIEW_CODE_WHITELIST = frozenset({
    "ANSWER_SEMANTICS_NEEDS_REVIEW", "CHECKS_ITEM_NOT_FOUND",
    "CHECKS_OBSTACLE_NOT_MENTIONED", "CHECKS_SEMANTICS_NEEDS_REVIEW",
    "CHECKS_VAGUE_VERIFICATION", "OBSTRUCTION_AUTHENTICITY_NEEDS_REVIEW",
    "RANK_ORDER_NEEDS_REVIEW", "SOLUTION_REPRO_NEEDS_REVIEW",
})

SCHEMA = "round_obs_v3"

ACTIONS = ("plan", "tool", "execute", "finish", "validation", "model",
           "invalid_output", "parse_error")

MODEL_STATUSES = frozenset({
    "CLIENT_EXCEPTION", "INVALID_RESULT", "OUTPUT_TRUNCATED",
    "empty_response", "invalid_response", "incomplete_response",
    "authentication_error", "insufficient_balance", "request_error",
    "rate_limited", "redirect_blocked", "server_error", "http_error",
    "timeout", "connection_error", "network_error",
})

STATUS_TABLE = {
    "plan": frozenset({"RECORDED"}),
    "tool": frozenset({"OK", "ERROR", "INTERNAL_ERROR", "INVALID_RESULT",
                       "INVALID_ARGUMENTS", "UNKNOWN_FILE", "UNKNOWN_COLUMN",
                       "DUPLICATE_COLUMNS", "RESULT_TOO_LARGE", "DATA_ERROR",
                       "FILE_TAMPERED", "WORKSPACE_CLOSED"}),
    "execute": frozenset({"SUCCESS", "RUNTIME_ERROR", "SYNTAX_ERROR", "TIMEOUT",
                          "RESOURCE_LIMIT", "NO_ANSWER", "INVALID_ANSWER",
                          "EXECUTOR_EXCEPTION", "INVALID_EXECUTION_RESULT",
                          "BACKEND_UNAVAILABLE", "INPUT_CHANGED",
                          "WORKSPACE_CLOSED", "CLEANUP_FAILED", "BACKEND_ERROR",
                          "REPAIR_BUDGET_EXHAUSTED",
                          "SKIPPED_REPAIR_BUDGET_EXHAUSTED"}),
    "finish": frozenset({"ACCEPTED", "REJECTED_NO_VALID_ARTIFACT",
                         "REJECTED_ARTIFACT_NOT_CONFIRMED",
                         "REJECTED_INVALID_TEXT"}),
    "validation": frozenset({"VALIDATION_PASSED", "VALIDATION_FAILED",
                             "INVALID_PUBLIC_TASK", "VALIDATION_ERROR"}),
    "model": MODEL_STATUSES,
    "invalid_output": frozenset({"NO_DECISION_TEXT"}),
    "parse_error": frozenset({"INVALID_CONTENT", "INVALID_JSON",
                              "INVALID_FIELDS", "INVALID_FIELD_TYPE",
                              "INVALID_ACTION", "UNKNOWN_TOOL",
                              "INVALID_TOOL_ARGUMENTS", "CODE_TOO_LONG",
                              "SENSITIVE_CONTENT"}),
}

TERMINAL_ROUNDS = {
    "plan": frozenset(),
    "tool": frozenset({"INTERNAL_ERROR", "INVALID_RESULT", "DATA_ERROR",
                       "FILE_TAMPERED", "WORKSPACE_CLOSED"}),
    "execute": frozenset({"EXECUTOR_EXCEPTION", "INVALID_EXECUTION_RESULT",
                          "BACKEND_UNAVAILABLE", "BACKEND_ERROR",
                          "INPUT_CHANGED", "WORKSPACE_CLOSED",
                          "CLEANUP_FAILED", "REPAIR_BUDGET_EXHAUSTED"}),
    "finish": frozenset({"ACCEPTED"}),
    "validation": frozenset({"INVALID_PUBLIC_TASK", "VALIDATION_ERROR"}),
    "model": MODEL_STATUSES - {"OUTPUT_TRUNCATED"},
    "invalid_output": frozenset(),
    "parse_error": frozenset(),
}

TERMINAL_REPORT_STATUSES = frozenset({
    "STRUCTURE_VALIDATED", "READY_FOR_VALIDATION", "MODEL_BUDGET_EXHAUSTED",
    "REPAIR_BUDGET_EXHAUSTED", "MODEL_ERROR", "TOOL_FATAL", "EXECUTION_FATAL",
    "BACKEND_UNAVAILABLE", "INPUT_CHANGED", "WORKSPACE_CLOSED",
    "CLEANUP_FAILED", "ARTIFACT_VERIFICATION_FAILED", "VALIDATION_ERROR",
    "INVALID_PUBLIC_TASK", "SENSITIVE_ARTIFACT_DETECTED", "INTERNAL_ERROR",
    "CONTEXT_LIMIT_EXCEEDED", "INVALID_WORKSPACE",
})

DELIVERY_BLOCKING_TERMINAL = frozenset({
    "ARTIFACT_VERIFICATION_FAILED", "INPUT_CHANGED", "WORKSPACE_CLOSED",
    "CLEANUP_FAILED", "INTERNAL_ERROR", "MODEL_ERROR", "VALIDATION_ERROR",
    "INVALID_PUBLIC_TASK", "BACKEND_UNAVAILABLE", "CONTEXT_LIMIT_EXCEEDED",
    "TOOL_FATAL", "EXECUTION_FATAL", "SENSITIVE_ARTIFACT_DETECTED",
    "INVALID_WORKSPACE",
})

# 报告的失败终态：预算耗尽本身不是交付证据，与已接受链并存即为矛盾。
CONTROLLER_EXHAUSTED_TERMINAL = frozenset({"MODEL_BUDGET_EXHAUSTED",
                                          "REPAIR_BUDGET_EXHAUSTED"})

STOP_REASONS = frozenset({
    "ROUNDS_UNAVAILABLE", "NON_DICT_ROUND", "INVALID_ROUND_INDEX",
    "ROUND_INDEX_ORDER", "INCOMPATIBLE_ROUND", "UNKNOWN_ACTION",
    "UNKNOWN_STATUS",
})

VALIDATION_KINDS = frozenset({"PASSED", "CHECKS_ONLY", "STRUCTURAL", "UNKNOWN"})
EVIDENCE_SOURCES = frozenset({"DERIVED_LOCATIONS", "TRUSTED_MARKER",
                              "UNAVAILABLE"})
CHANGE_CODES = frozenset({
    "CANDIDATE_ESTABLISHED", "CANDIDATE_RETAINED_BUDGET_BLOCKED",
    "CANDIDATE_ABSENT_REFUSED", "CANDIDATE_ABSENT_FINISH_REJECTED",
    "CANDIDATE_RETAINED_TEXT_REJECTED", "CANDIDATE_RETAINED_CHECKS_ONLY",
    "CANDIDATE_REVOKED_EXECUTE_FAILED",
    "CANDIDATE_REVOKED_READBACK_UNCONFIRMED",
    "CANDIDATE_REVOKED_STRUCTURAL_FAILURE", "DELIVERED_ACCEPTED",
    "VALIDATION_PASSED_PENDING_DELIVERY", "VALIDATION_CONTROL_TERMINAL",
    "CHECKS_ONLY_UNPROVEN", "CHAIN_REJECTED", "ORDER_CONFLICT", "UNCHANGED",
})
CANDIDATE_BASIS = frozenset({
    "NO_EXECUTE", "LAST_EXECUTE_SUCCESS", "SKIPPED_EXECUTE_RETAINED",
    "EXECUTE_REFUSED_AFTER_EXHAUSTION", "LAST_EXECUTE_NOT_SUCCESS",
    "FINISH_ARTIFACT_NOT_CONFIRMED", "FINISH_NO_VALID_ARTIFACT",
    "CHECKS_ONLY_RETAINED", "VALIDATION_PASSED_PENDING_DELIVERY",
    "VALIDATION_CODE_REPAIR_REQUIRED", "CHECKS_ONLY_UNPROVEN",
    "VALIDATION_CONTROL_TERMINAL", "ARTIFACT_RECHECK_FAILED",
    "TERMINAL_WITHOUT_DELIVERY_EVIDENCE",
    "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED", "ORDER_CONFLICT",
    "PREFIX_ONLY", "UNAVAILABLE", "UNKNOWN_ROUND",
    "EVIDENCE_INCOMPLETE_EXECUTION_COUNT", "CHAIN_INVALID",
})
PENDING_CODES = frozenset({
    "VALIDATION_HISTORY_UNAVAILABLE", "VALIDATION_INDEX_UNVERIFIABLE",
    "VALIDATION_INDEX_MISMATCH", "VALIDATION_HISTORY_ENTRY_MISSING",
    "VALIDATION_STATUS_MISMATCH", "VALIDATION_COUNT_MISMATCH",
    "VALIDATION_CODES_MISMATCH", "VALIDATION_EVIDENCE_INCOMPLETE",
    "VALIDATION_LOCATIONS_TRUNCATED",
    "VALIDATION_LOCATION_COUNT_MISMATCH",
    "ROUNDS_PREFIX_ONLY", "REQUESTS_PARTIAL", "EXECUTIONS_PARTIAL",
    "REPAIRS_PARTIAL", "BUDGET_UNAVAILABLE", "TERMINAL_ORDER_CONFLICT",
    "EXECUTION_COUNT_EXCEEDS_EVENTS", "REPORT_MARKERS_IGNORED",
})
CHAIN_ISSUES = frozenset({
    "HISTORY_UNAVAILABLE", "HISTORY_INDEX_MISMATCH",
    "HISTORY_STATUS_MISMATCH", "HISTORY_COUNT_MISMATCH",
    "HISTORY_CODES_MISMATCH", "HISTORY_CALL_ORDER",
    "HISTORY_ENTRY_MISSING", "PASSED_WITH_ERRORS",
    "PASSED_EVIDENCE_INCOMPLETE", "NON_ADJACENT_PAIR", "IN_FLIGHT",
    "MISSING_PRIOR_EXECUTE", "OLD_VALIDATION_REUSE",
    "DUPLICATE_PASSED_VALIDATION", "FINAL_STATUS_CONFLICT",
    "EXECUTION_COUNT_EXCEEDS_EVENTS", "LOCATION_PREFIX_INVALID",
    "LOCATIONS_TRUNCATED", "LOCATION_COUNT_MISMATCH",
    "HISTORY_LENGTH_MISMATCH", "HISTORY_CALL_MISMATCH",
    "HISTORY_CODES_UNKNOWN", "ATTEMPT_ID_MISMATCH",
    "VALIDATION_AFTER_FAILED_EXECUTE", "ACCOUNTING_CONFLICT",
    "VALIDATION_AFTER_STRUCTURAL_FAILURE",
})
ACCOUNTING_EVIDENCE = frozenset({
    "CONSISTENT", "REQUESTS_PARTIAL", "EXECUTIONS_PARTIAL",
    "REPAIRS_PARTIAL", "EVIDENCE_CONFLICT", "UNAVAILABLE",
})
ACCEPTANCE_BASIS = frozenset({
    "HARNESS_FINISH_ACCEPTED", "NO_FINISH_ACCEPTED",
    "TERMINAL_ORDER_CONFLICT", "PREFIX_ONLY", "UNAVAILABLE",
})
STRUCTURE_BASIS = frozenset({
    "VALIDATION_PASSED_CHAIN_OK", "VALIDATION_FAILED",
    "NO_VALIDATION_EVIDENCE", "CHAIN_INVALID", "PREFIX_ONLY",
    "UNAVAILABLE",
})
SEALING_BASIS = frozenset({"NO_RECORDER_EVIDENCE"})
ADVISORY_ACTIONS = frozenset({
    "NO_ACTION_TERMINAL", "SUBMIT_FINISH", "RESUBMIT_CHECKS_ONLY",
    "RUN_INITIAL_EXECUTION", "REPAIR_THEN_RERUN",
    "DIAGNOSE_REPEATED_ERROR", "AWAIT_IN_FLIGHT_FINISH",
    "MODEL_TRANSIENT_NO_RETRY", "MODEL_AUTH_BLOCK", "MODEL_BALANCE_BLOCK",
    "MODEL_NETWORK_BLOCK", "STOP_INSUFFICIENT_BUDGET",
    "NO_CONCLUSION_UNKNOWN",
})
ADVISORY_NOTES = frozenset({
    "LAST_REQUEST_RESERVED_FOR_DELIVERY",
    "SAME_ERROR_CODE_ROOT_CAUSE_UNPROVEN",
    "ERROR_CATEGORY_SAME_EVIDENCE_ABSENT",
    "REPEATED_TYPE_DIFFERENT_EVIDENCE_ALLOWED",
    "NO_REPAIR_BUDGET",
    "STRUCTURAL_REPAIR_NEEDS_EXECUTE_AND_FINISH",
    "INITIAL_EXECUTION_NEEDS_EXECUTE_AND_FINISH",
    "CHECKS_ONLY_NEEDS_NO_REEXECUTE",
    "TERMINAL_STOPS_DRIVING",
    "TERMINAL_WITHOUT_EVENT_EVIDENCE",
    "IN_FLIGHT_FINISH_NOT_RESTARTED",
    "CANDIDATE_RETAINED", "CANDIDATE_ABSENT",
})
ADVISORY_BASIS = frozenset({
    "TERMINAL_STATUS", "TERMINAL_EVENT", "DELIVERED", "MODEL_LAYER_FAILURE",
    "CANDIDATE_READY_FOR_FINISH", "CHECKS_ONLY_GAP",
    "NO_CANDIDATE_INITIAL", "NO_CANDIDATE_AFTER_FAILURE",
    "BUDGET_SHORTAGE", "ORDER_CONFLICT", "ROUNDS_PARTIAL",
    "ROUNDS_UNAVAILABLE", "UNKNOWN_STATUS", "CANDIDATE_UNKNOWN",
    "CHAIN_EVIDENCE_CONFLICT", "IN_FLIGHT_FINISH",
})
ADVISORY_COVERAGE = frozenset({
    "COVERED_BY_SUBMISSION_HINT", "COVERED_BY_VALIDATION_FEEDBACK",
    "COVERED_BY_EXHAUSTION_NOTICE", "NOT_COVERED",
})
ADVISORY_ALWAYS_NOT = ("EXECUTE", "RETRY_MODEL_CALL", "CONSUME_BUDGET",
                       "CONFIRM_CANDIDATE", "SEAL_RECORD")
SHORTAGE_CODES = frozenset({"REQUESTS_UNKNOWN", "REQUESTS_INSUFFICIENT",
                            "REPAIRS_UNKNOWN", "REPAIRS_INSUFFICIENT"})
EXISTING_COVERAGE = {
    "SUBMIT_FINISH": "COVERED_BY_SUBMISSION_HINT",
    "RESUBMIT_CHECKS_ONLY": "COVERED_BY_VALIDATION_FEEDBACK",
    "REPAIR_THEN_RERUN": "COVERED_BY_EXHAUSTION_NOTICE",
}
LOCATIONS_STORED_CAP = 3
_EXACT_LOCATION = "checks.md"
MODEL_FAILURE_ACTIONS = {
    "authentication_error": "MODEL_AUTH_BLOCK",
    "insufficient_balance": "MODEL_BALANCE_BLOCK",
    "timeout": "MODEL_NETWORK_BLOCK",
    "connection_error": "MODEL_NETWORK_BLOCK",
    "network_error": "MODEL_NETWORK_BLOCK",
    "server_error": "MODEL_NETWORK_BLOCK",
    "rate_limited": "MODEL_NETWORK_BLOCK",
    "http_error": "MODEL_NETWORK_BLOCK",
    "redirect_blocked": "MODEL_NETWORK_BLOCK",
    "empty_response": "MODEL_TRANSIENT_NO_RETRY",
    "invalid_response": "MODEL_TRANSIENT_NO_RETRY",
    "incomplete_response": "MODEL_TRANSIENT_NO_RETRY",
    "OUTPUT_TRUNCATED": "MODEL_TRANSIENT_NO_RETRY",
    "NO_DECISION_TEXT": "MODEL_TRANSIENT_NO_RETRY",
    "CLIENT_EXCEPTION": "MODEL_TRANSIENT_NO_RETRY",
    "INVALID_RESULT": "MODEL_TRANSIENT_NO_RETRY",
}
NO_EXEC_STATUSES = frozenset({"SKIPPED_REPAIR_BUDGET_EXHAUSTED",
                              "REPAIR_BUDGET_EXHAUSTED"})
CHAIN_BLOCKING_ADVICE = frozenset({
    "HISTORY_UNAVAILABLE", "HISTORY_INDEX_MISMATCH",
    "HISTORY_STATUS_MISMATCH", "HISTORY_COUNT_MISMATCH",
    "HISTORY_CODES_MISMATCH", "HISTORY_CALL_ORDER", "FINAL_STATUS_CONFLICT",
    "EXECUTION_COUNT_EXCEEDS_EVENTS", "DUPLICATE_PASSED_VALIDATION",
    "HISTORY_ENTRY_MISSING", "HISTORY_LENGTH_MISMATCH",
    "HISTORY_CALL_MISMATCH", "HISTORY_CODES_UNKNOWN",
    "ATTEMPT_ID_MISMATCH", "VALIDATION_AFTER_FAILED_EXECUTE",
    "VALIDATION_AFTER_STRUCTURAL_FAILURE",
})
# 阻断“确认仍有可交卷候选”的链条证据：存在即不确认候选与结构。
CANDIDATE_BLOCKING = CHAIN_BLOCKING_ADVICE | frozenset({
    "ACCOUNTING_CONFLICT",
    "PASSED_WITH_ERRORS", "PASSED_EVIDENCE_INCOMPLETE",
    "NON_ADJACENT_PAIR", "IN_FLIGHT", "MISSING_PRIOR_EXECUTE",
    "OLD_VALIDATION_REUSE", "LOCATION_PREFIX_INVALID",
    "LOCATION_COUNT_MISMATCH",
})


def _plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _nonneg_or_none(value):
    if _plain_int(value) and value >= 0:
        return value
    return None


def _whitelisted_codes(values, limit=8):
    codes = []
    if isinstance(values, list):
        for code in values[:limit]:
            if isinstance(code, str) and code in _VALIDATION_ERROR_CODE_WHITELIST:
                codes.append(code)
    return codes


def _review_codes(values):
    codes = []
    if isinstance(values, list):
        for code in values[:8]:
            if isinstance(code, str) and code in _VALIDATION_REVIEW_CODE_WHITELIST:
                codes.append(code)
    return codes


def _is_terminal(action, status):
    return status in TERMINAL_ROUNDS.get(action, frozenset())


def _exact_checks_location(value):
    # 冻结控制器只输出 checks.md 与 checks.md 顶层 两种位置写法；
    # 其余带任意空格后缀的写法一律不接受。
    return isinstance(value, str) and value in (_EXACT_LOCATION,
                                               _EXACT_LOCATION + " 顶层")


def _parse_rounds(report):
    raw = report.get("rounds")
    if not isinstance(raw, list):
        return {"events": [], "stop_reason": "ROUNDS_UNAVAILABLE",
                "stop_index": None}
    events = []
    for position, entry in enumerate(raw, start=1):
        if not isinstance(entry, dict):
            return {"events": events, "stop_reason": "NON_DICT_ROUND",
                    "stop_index": position}
        index = entry.get("index")
        if not _plain_int(index) or index < 1:
            return {"events": events, "stop_reason": "INVALID_ROUND_INDEX",
                    "stop_index": position}
        if index != position:
            return {"events": events, "stop_reason": "ROUND_INDEX_ORDER",
                    "stop_index": position}
        action = entry.get("action")
        status = entry.get("status")
        if not isinstance(action, str) or not isinstance(status, str):
            return {"events": events, "stop_reason": "INCOMPATIBLE_ROUND",
                    "stop_index": position}
        if action not in ACTIONS:
            return {"events": events, "stop_reason": "UNKNOWN_ACTION",
                    "stop_index": position}
        if status not in STATUS_TABLE[action]:
            return {"events": events, "stop_reason": "UNKNOWN_STATUS",
                    "stop_index": position}
        events.append({"index": index, "action": action, "status": status,
                       "_raw": entry})
    return {"events": events, "stop_reason": "", "stop_index": None}

def _dedupe(values):
    out = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


def _classify_failure(entry):
    if entry.get("errors_truncated") is not False \
            or entry.get("error_enumeration_complete") is not True:
        return "UNKNOWN", "VALIDATION_EVIDENCE_INCOMPLETE"
    count = entry.get("error_count")
    if not _plain_int(count) or count < 1:
        return "UNKNOWN", "VALIDATION_EVIDENCE_INCOMPLETE"
    locations = entry.get("locations")
    if not isinstance(locations, list) \
            or not all(isinstance(item, str) for item in locations):
        return "UNKNOWN", "VALIDATION_EVIDENCE_INCOMPLETE"
    if count > LOCATIONS_STORED_CAP:
        return "UNKNOWN", "LOCATIONS_TRUNCATED"
    if len(locations) != count:
        return "UNKNOWN", "LOCATION_COUNT_MISMATCH"
    if all(_exact_checks_location(item) for item in locations):
        return "CHECKS_ONLY", None
    if any(item.startswith("checks") for item in locations):
        return "UNKNOWN", "LOCATION_PREFIX_INVALID"
    return "STRUCTURAL", None


_PROBLEM_PENDING = {
    "LOCATIONS_TRUNCATED": "VALIDATION_LOCATIONS_TRUNCATED",
    "LOCATION_COUNT_MISMATCH": "VALIDATION_LOCATION_COUNT_MISMATCH",
}


def _trusted_marks(trusted):
    marks = {}
    if not isinstance(trusted, dict):
        return marks
    raw = trusted.get("checks_only")
    if not isinstance(raw, dict):
        return marks
    for key, value in raw.items():
        if _plain_int(key) and isinstance(value, bool):
            marks[key] = value
    return marks


def _analyze_validation(report, events, trusted):
    issues = []
    records = [None] * len(events)
    history = report.get("validation_history")
    entries = history if isinstance(history, list) else None
    if entries is None:
        issues.append("HISTORY_UNAVAILABLE")
    marks = _trusted_marks(trusted)
    ordinal = 0
    epoch = 0
    previous = None
    for position, event in enumerate(events):
        if event["action"] == "execute" and event["status"] == "SUCCESS":
            epoch += 1
        if event["action"] != "validation":
            continue
        ordinal += 1
        record = {
            "ordinal": ordinal,
            "status": event["status"],
            "kind": "UNKNOWN",
            "source": "UNAVAILABLE",
            "error_count": None,
            "codes": _whitelisted_codes(event["_raw"].get("error_codes")),
            "pending": [],
            "epoch": epoch,
            "pairing": "NOT_APPLICABLE",
            "issues": [],
        }
        entry = None
        raw_index = event["_raw"].get("validation_index")
        if entries is None:
            record["pending"].append("VALIDATION_HISTORY_UNAVAILABLE")
        elif not _plain_int(raw_index) or raw_index < 1:
            record["pending"].append("VALIDATION_INDEX_UNVERIFIABLE")
            issues.append("HISTORY_INDEX_MISMATCH")
        elif raw_index != ordinal:
            record["pending"].append("VALIDATION_INDEX_MISMATCH")
            issues.append("HISTORY_INDEX_MISMATCH")
        elif raw_index > len(entries):
            record["pending"].append("VALIDATION_HISTORY_ENTRY_MISSING")
            issues.append("HISTORY_ENTRY_MISSING")
        else:
            candidate = entries[raw_index - 1]
            if not isinstance(candidate, dict):
                record["pending"].append("VALIDATION_HISTORY_ENTRY_MISSING")
                issues.append("HISTORY_ENTRY_MISSING")
            elif not _plain_int(candidate.get("validation_index")) \
                    or candidate.get("validation_index") != raw_index:
                # 严格整数索引：布尔 True 不能当作索引 1。
                record["pending"].append("VALIDATION_INDEX_MISMATCH")
                issues.append("HISTORY_INDEX_MISMATCH")
            elif candidate.get("status") != event["status"]:
                record["pending"].append("VALIDATION_STATUS_MISMATCH")
                issues.append("HISTORY_STATUS_MISMATCH")
            else:
                entry = candidate
        if entry is not None:
            raw_count = event["_raw"].get("error_count")
            entry_count = entry.get("error_count")
            if not _plain_int(raw_count) or not _plain_int(entry_count) \
                    or raw_count != entry_count:
                record["pending"].append("VALIDATION_COUNT_MISMATCH")
                issues.append("HISTORY_COUNT_MISMATCH")
                entry = None
            else:
                record["error_count"] = entry_count
                entry_codes = _whitelisted_codes(entry.get("error_codes"))
                if any(code not in entry_codes for code in record["codes"]):
                    record["pending"].append("VALIDATION_CODES_MISMATCH")
                    issues.append("HISTORY_CODES_MISMATCH")
                    entry = None
        if event["status"] == "VALIDATION_PASSED":
            record["kind"] = "PASSED"
            record["source"] = "TRUSTED_MARKER" if ordinal in marks \
                else "DERIVED_LOCATIONS"
            if entry is not None:
                if entry.get("error_count") != 0:
                    record["issues"].append("PASSED_WITH_ERRORS")
                if entry.get("errors_truncated") is not False \
                        or entry.get("error_enumeration_complete") is not True:
                    record["issues"].append("PASSED_EVIDENCE_INCOMPLETE")
            elif entries is not None:
                record["issues"].append("PASSED_EVIDENCE_INCOMPLETE")
            following = events[position + 1] if position + 1 < len(events) else None
            if following is not None and following["action"] == "finish" \
                    and following["status"] == "ACCEPTED":
                record["pairing"] = "ADJACENT_TO_ACCEPTED"
            elif following is None:
                record["pairing"] = "IN_FLIGHT"
                record["issues"].append("IN_FLIGHT")
            else:
                record["pairing"] = "NON_ADJACENT"
                record["issues"].append("NON_ADJACENT_PAIR")
            if epoch < 1:
                record["issues"].append("MISSING_PRIOR_EXECUTE")
            elif previous is not None and previous["epoch"] == epoch \
                    and previous["status"] == "VALIDATION_PASSED":
                record["issues"].append("DUPLICATE_PASSED_VALIDATION")
        elif event["status"] == "VALIDATION_FAILED":
            if ordinal in marks:
                record["source"] = "TRUSTED_MARKER"
                record["kind"] = "CHECKS_ONLY" if marks[ordinal] \
                    else "STRUCTURAL"
            elif entry is not None:
                record["source"] = "DERIVED_LOCATIONS"
                kind, problem = _classify_failure(entry)
                record["kind"] = kind
                if problem is not None:
                    record["issues"].append(problem)
                    mapped = _PROBLEM_PENDING.get(problem)
                    if mapped is not None:
                        record["pending"].append(mapped)
            else:
                record["pending"].append("VALIDATION_EVIDENCE_INCOMPLETE")
        else:
            record["source"] = "DERIVED_LOCATIONS"
        for issue in record["issues"]:
            if issue not in issues:
                issues.append(issue)
        records[position] = record
        previous = record

    if entries is not None:
        previous_call = None
        for item in entries:
            if not isinstance(item, dict):
                continue
            call = item.get("model_call")
            if _plain_int(call):
                if previous_call is not None and call <= previous_call \
                        and "HISTORY_CALL_ORDER" not in issues:
                    issues.append("HISTORY_CALL_ORDER")
                previous_call = call
    validations = [record for record in records if record is not None]
    reported_count = report.get("validation_count")
    if _plain_int(reported_count) and reported_count != len(validations):
        issues.append("HISTORY_COUNT_MISMATCH")
    failures = sum(1 for record in validations
                   if record["status"] == "VALIDATION_FAILED")
    reported_failures = report.get("validation_failure_count")
    if _plain_int(reported_failures) and reported_failures != failures:
        issues.append("HISTORY_COUNT_MISMATCH")
    final_status = report.get("final_validation_status")
    if isinstance(final_status, str) and validations \
            and final_status != validations[-1]["status"]:
        issues.append("FINAL_STATUS_CONFLICT")
    return records, _dedupe(issues), marks


_BASIS_BY_CHANGE = {
    "CANDIDATE_ESTABLISHED": "LAST_EXECUTE_SUCCESS",
    "CANDIDATE_RETAINED_BUDGET_BLOCKED": "SKIPPED_EXECUTE_RETAINED",
    "CANDIDATE_RETAINED_TEXT_REJECTED": "LAST_EXECUTE_SUCCESS",
    "CANDIDATE_RETAINED_CHECKS_ONLY": "CHECKS_ONLY_RETAINED",
    "VALIDATION_PASSED_PENDING_DELIVERY": "VALIDATION_PASSED_PENDING_DELIVERY",
    "CANDIDATE_ABSENT_REFUSED": "EXECUTE_REFUSED_AFTER_EXHAUSTION",
    "CANDIDATE_REVOKED_EXECUTE_FAILED": "LAST_EXECUTE_NOT_SUCCESS",
    "CANDIDATE_REVOKED_READBACK_UNCONFIRMED": "FINISH_ARTIFACT_NOT_CONFIRMED",
    "CANDIDATE_ABSENT_FINISH_REJECTED": "FINISH_NO_VALID_ARTIFACT",
    "CANDIDATE_REVOKED_STRUCTURAL_FAILURE": "VALIDATION_CODE_REPAIR_REQUIRED",
    "CHECKS_ONLY_UNPROVEN": "CHECKS_ONLY_UNPROVEN",
    "CHAIN_REJECTED": "CHAIN_INVALID",
    "VALIDATION_CONTROL_TERMINAL": "VALIDATION_CONTROL_TERMINAL",
    "DELIVERED_ACCEPTED": "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED",
    "ARTIFACT_RECHECK_FAILED": "ARTIFACT_RECHECK_FAILED",
    "TERMINAL_WITHOUT_DELIVERY_EVIDENCE": "TERMINAL_WITHOUT_DELIVERY_EVIDENCE",
}


def _replay_candidate(report, events, records):
    state = False
    last_change = "UNCHANGED"
    delivered = False
    saw_execute = False
    changes = []
    for position, event in enumerate(events):
        action, status = event["action"], event["status"]
        change = "UNCHANGED"
        if action == "execute":
            saw_execute = True
            if status == "SUCCESS":
                state, change = True, "CANDIDATE_ESTABLISHED"
            elif status == "SKIPPED_REPAIR_BUDGET_EXHAUSTED":
                # 预算挡下没有真的执行：不撤销候选、也不产生新尝试。
                if state is True:
                    change = "CANDIDATE_RETAINED_BUDGET_BLOCKED"
            elif status == "REPAIR_BUDGET_EXHAUSTED":
                if state is True:
                    state, change = None, "ORDER_CONFLICT"
                else:
                    change = "CANDIDATE_ABSENT_REFUSED"
            else:
                state, change = False, "CANDIDATE_REVOKED_EXECUTE_FAILED"
        elif action == "finish":
            if status == "ACCEPTED":
                state, change = False, "DELIVERED_ACCEPTED"
                delivered = True
            elif status == "REJECTED_ARTIFACT_NOT_CONFIRMED":
                state, change = False, "CANDIDATE_REVOKED_READBACK_UNCONFIRMED"
            elif status == "REJECTED_NO_VALID_ARTIFACT":
                state, change = False, "CANDIDATE_ABSENT_FINISH_REJECTED"
            elif status == "REJECTED_INVALID_TEXT":
                change = "CANDIDATE_RETAINED_TEXT_REJECTED"
        elif action == "validation":
            record = records[position] or {}
            kind = record.get("kind", "UNKNOWN")
            problems = record.get("issues") or []
            if status == "VALIDATION_PASSED":
                if state is False:
                    state, change = None, "ORDER_CONFLICT"
                elif problems:
                    state, change = None, "CHAIN_REJECTED"
                else:
                    change = "VALIDATION_PASSED_PENDING_DELIVERY"
            elif status == "VALIDATION_FAILED":
                if kind == "CHECKS_ONLY" and not problems:
                    if state is False:
                        state, change = None, "ORDER_CONFLICT"
                    else:
                        change = "CANDIDATE_RETAINED_CHECKS_ONLY"
                elif kind == "STRUCTURAL" and not problems:
                    state, change = False, "CANDIDATE_REVOKED_STRUCTURAL_FAILURE"
                else:
                    state, change = None, "CHECKS_ONLY_UNPROVEN"
            else:
                state, change = None, "VALIDATION_CONTROL_TERMINAL"
        changes.append(change)
        if change != "UNCHANGED":
            last_change = change

    if not saw_execute and state is not None:
        state, last_change = False, "NO_EXECUTE"

    report_status = report.get("status")
    if not isinstance(report_status, str):
        report_status = None
    if state is True:
        if report_status == "ARTIFACT_VERIFICATION_FAILED":
            state, last_change = False, "ARTIFACT_RECHECK_FAILED"
        elif report_status in DELIVERY_BLOCKING_TERMINAL:
            state, last_change = None, "TERMINAL_WITHOUT_DELIVERY_EVIDENCE"

    if last_change == "ORDER_CONFLICT":
        basis = "ORDER_CONFLICT"
    elif delivered:
        basis = "HARNESS_ACCEPTED_NOT_RECORDER_CONFIRMED"
    elif state is True:
        basis = _BASIS_BY_CHANGE.get(last_change, "LAST_EXECUTE_SUCCESS")
    else:
        basis = _BASIS_BY_CHANGE.get(last_change, "NO_EXECUTE")
    return {"value": state, "basis": basis, "changes": changes,
            "delivered": delivered}


def _request_units(events):
    units = 0
    position = 0
    while position < len(events):
        event = events[position]
        paired = (
            event["action"] == "validation"
            and event["status"] == "VALIDATION_PASSED"
            and position + 1 < len(events)
            and events[position + 1]["action"] == "finish"
            and events[position + 1]["status"] == "ACCEPTED"
        )
        units += 1
        position += 2 if paired else 1
    return units


def _executions(events):
    return sum(1 for event in events
               if event["action"] == "execute"
               and event["status"] not in NO_EXEC_STATUSES)


def _accounting(reported, observed, partial_code, both_ways=False):
    value = _nonneg_or_none(reported)
    if value is None:
        evidence = "UNAVAILABLE"
    elif observed > value:
        evidence = "EVIDENCE_CONFLICT"
    elif observed < value:
        evidence = "EVIDENCE_CONFLICT" if both_ways else partial_code
    else:
        evidence = "CONSISTENT"
    return {"reported": value, "observed": observed, "evidence": evidence}


def _failure_signature(event):
    action, status = event["action"], event["status"]
    if action == "plan":
        return None
    if action == "tool" and status == "OK":
        return None
    if action == "execute" and (status == "SUCCESS" or status in NO_EXEC_STATUSES):
        return None
    if action == "finish" and status == "ACCEPTED":
        return None
    if action == "validation" and status == "VALIDATION_PASSED":
        return None
    codes = tuple(((event.get("validation") or {}).get("codes")) or ())
    return (action, status, codes)


def _repeated_failure(events):
    signatures = [signature for signature in
                  (_failure_signature(event) for event in events)
                  if signature is not None]
    if len(signatures) < 2:
        return {"same_category": False, "same_evidence": False,
                "evidence_present": False}
    last, previous = signatures[-1], signatures[-2]
    same_category = last[:2] == previous[:2]
    evidence_present = bool(last[2]) and bool(previous[2])
    return {"same_category": same_category,
            "same_evidence": same_category and evidence_present
            and last[2] == previous[2],
            "evidence_present": evidence_present}


def _requirement(need_requests, need_repairs, observation):
    shortage = []
    budget = observation.get("budget") or {}
    requests_remaining = budget.get("requests_remaining")
    repairs_remaining = budget.get("repair_attempts_remaining")
    if requests_remaining is None:
        shortage.append("REQUESTS_UNKNOWN")
    elif requests_remaining < need_requests:
        shortage.append("REQUESTS_INSUFFICIENT")
    if need_repairs > 0:
        if repairs_remaining is None:
            shortage.append("REPAIRS_UNKNOWN")
        elif repairs_remaining < need_repairs:
            shortage.append("REPAIRS_INSUFFICIENT")
    return (not shortage), shortage


def suggest_next_step(observation):
    """根据观察结果给出下一步建议；任何情况下都不执行动作。"""
    base = {
        "action": "NO_CONCLUSION_UNKNOWN",
        "basis": [],
        "feasible": False,
        "requires": {"requests": 0, "repairs": 0},
        "shortage": [],
        "notes": [],
        "locate_hint": [],
        "existing_coverage": "NOT_COVERED",
        "drives_action": False,
        "consumes": "NONE",
        "does_not": list(ADVISORY_ALWAYS_NOT),
        "unknowns": [],
    }
    if not isinstance(observation, dict):
        base["basis"] = ["ROUNDS_UNAVAILABLE"]
        return base

    base["unknowns"] = list(observation.get("unknowns") or [])
    events = observation.get("events") or []
    status = observation.get("status")
    grade = observation.get("evidence_grade")
    terminal_state = observation.get("terminal_state") or "NONE"
    chain = observation.get("chain") or {}
    issues = list(chain.get("issues") or [])
    repeated = _repeated_failure(events)
    budget = observation.get("budget") or {}

    if status == "UNAVAILABLE":
        base["basis"] = ["ROUNDS_UNAVAILABLE"]
        return base
    if status == "UNKNOWN":
        base["basis"] = ["UNKNOWN_STATUS"]
        return base
    if grade != "DIRECT":
        base["basis"] = ["ROUNDS_PARTIAL"]
        return base
    if terminal_state == "CONFLICT":
        base["basis"] = ["ORDER_CONFLICT"]
        return base
    if any(issue in CHAIN_BLOCKING_ADVICE for issue in issues):
        base["basis"] = ["CHAIN_EVIDENCE_CONFLICT"]
        return base

    if terminal_state in ("EVENT_TERMINAL", "REPORT_TERMINAL"):
        action = "NO_ACTION_TERMINAL"
        basis = ["TERMINAL_STATUS"]
        notes = ["TERMINAL_STOPS_DRIVING"]
        last_event = events[-1] if events else None
        if terminal_state == "EVENT_TERMINAL":
            basis.append("TERMINAL_EVENT")
        if terminal_state == "REPORT_TERMINAL" and events:
            notes.append("TERMINAL_WITHOUT_EVENT_EVIDENCE")
        if status == "STRUCTURE_VALIDATED":
            basis.append("DELIVERED")
        if last_event is not None and last_event["action"] == "model":
            mapped = MODEL_FAILURE_ACTIONS.get(last_event["status"])
            if mapped:
                action = mapped
                basis.append("MODEL_LAYER_FAILURE")
        base.update({"action": action, "basis": basis, "feasible": False,
                     "notes": notes, "drives_action": False})
        return base

    if "ACCOUNTING_CONFLICT" in issues:
        base.update({"action": "NO_CONCLUSION_UNKNOWN",
                     "basis": ["CHAIN_EVIDENCE_CONFLICT"]})
        return base

    last_event = events[-1] if events else None
    last_validation = chain.get("last_validation") or {}
    if last_event is not None and last_event["action"] == "validation" \
            and last_event["status"] == "VALIDATION_PASSED":
        base.update({"action": "AWAIT_IN_FLIGHT_FINISH",
                     "basis": ["IN_FLIGHT_FINISH"],
                     "feasible": False,
                     "notes": ["IN_FLIGHT_FINISH_NOT_RESTARTED"],
                     "drives_action": False})
        return base

    candidate = (observation.get("candidate") or {}).get("value")
    requests_left = budget.get("requests_remaining")
    repairs_left = budget.get("repair_attempts_remaining")

    if candidate is True:
        checks_active = (observation.get("checks_only") or {}).get("value") is True
        checks_gap = last_validation.get("status") == "VALIDATION_FAILED" \
            and checks_active
        if checks_gap:
            action = "RESUBMIT_CHECKS_ONLY"
            basis = ["CHECKS_ONLY_GAP"]
            notes = ["CHECKS_ONLY_NEEDS_NO_REEXECUTE"]
        else:
            action = "SUBMIT_FINISH"
            basis = ["CANDIDATE_READY_FOR_FINISH"]
            notes = []
        feasible, shortage = _requirement(1, 0, observation)
        if feasible and requests_left == 1:
            notes.append("LAST_REQUEST_RESERVED_FOR_DELIVERY")
        base.update({"action": action if feasible else "STOP_INSUFFICIENT_BUDGET",
                     "basis": basis if feasible else ["BUDGET_SHORTAGE"],
                     "feasible": feasible,
                     "requires": {"requests": 1, "repairs": 0},
                     "shortage": shortage,
                     "notes": notes + ["CANDIDATE_RETAINED"],
                     "drives_action": False})
        return base

    if candidate is False:
        executions = (observation.get("accounting") or {}).get(
            "executions", {}).get("observed", 0)
        if executions == 0:
            feasible, shortage = _requirement(2, 0, observation)
            base.update({
                "action": "RUN_INITIAL_EXECUTION" if feasible
                else "STOP_INSUFFICIENT_BUDGET",
                "basis": ["NO_CANDIDATE_INITIAL"] if feasible
                else ["BUDGET_SHORTAGE"],
                "feasible": feasible,
                "requires": {"requests": 2, "repairs": 0},
                "shortage": shortage,
                "notes": ["INITIAL_EXECUTION_NEEDS_EXECUTE_AND_FINISH",
                          "CANDIDATE_ABSENT"],
                "drives_action": False,
            })
            return base

        feasible, shortage = _requirement(2, 1, observation)
        action = "REPAIR_THEN_RERUN"
        basis = ["NO_CANDIDATE_AFTER_FAILURE"]
        notes = ["STRUCTURAL_REPAIR_NEEDS_EXECUTE_AND_FINISH",
                 "CANDIDATE_ABSENT"]
        locate = []
        if repeated["same_evidence"]:
            action = "DIAGNOSE_REPEATED_ERROR"
            notes.append("SAME_ERROR_CODE_ROOT_CAUSE_UNPROVEN")
            locate = ["INSPECT_LAST_FAILURE_LOCATION",
                      "COMPARE_PARAMS_WITH_PREVIOUS_FAILURE"]
        elif repeated["same_category"]:
            if repeated["evidence_present"]:
                notes.append("REPEATED_TYPE_DIFFERENT_EVIDENCE_ALLOWED")
            else:
                notes.append("ERROR_CATEGORY_SAME_EVIDENCE_ABSENT")
        if not feasible:
            action = "STOP_INSUFFICIENT_BUDGET"
            basis = ["BUDGET_SHORTAGE"]
            locate = []
            if repairs_left == 0:
                notes.append("NO_REPAIR_BUDGET")
        base.update({"action": action, "basis": basis, "feasible": feasible,
                     "requires": {"requests": 2, "repairs": 1},
                     "shortage": shortage, "notes": notes,
                     "locate_hint": locate, "drives_action": False})
        return base

    base["basis"] = ["CANDIDATE_UNKNOWN"]
    return base


ACCEPTED_BASIS = frozenset({
    "ACCEPTED_AND_VALIDATED", "ACCEPTED_VALIDATION_UNCONFIRMED",
    "ACCEPTED_VALIDATION_FAILED", "NOT_ACCEPTED", "PREFIX_ONLY",
    "ORDER_CONFLICT",
})
TERMINAL_STATES = frozenset({"NONE", "REPORT_TERMINAL", "EVENT_TERMINAL",
                             "CONFLICT"})
PAIRINGS = frozenset({"ADJACENT_TO_ACCEPTED", "NON_ADJACENT", "IN_FLIGHT",
                      "NOT_APPLICABLE"})


def _allowed_strings():
    values = {SCHEMA, "UNKNOWN", "UNAVAILABLE", "DIRECT", "PARTIAL",
              "NOT_TERMINAL", "NOT_DERIVED", "REPORT_FINAL",
              "CONTROLLER_SNAPSHOT", "INFERRED", "NONE", ""}
    for table in STATUS_TABLE.values():
        values |= set(table)
    for table in TERMINAL_ROUNDS.values():
        values |= set(table)
    values |= set(ACTIONS) | TERMINAL_REPORT_STATUSES | STOP_REASONS
    values |= VALIDATION_KINDS | EVIDENCE_SOURCES | CHANGE_CODES
    values |= CANDIDATE_BASIS | PENDING_CODES | ACCOUNTING_EVIDENCE
    values |= CHAIN_ISSUES | ACCEPTANCE_BASIS | STRUCTURE_BASIS | SEALING_BASIS
    values |= ACCEPTED_BASIS | TERMINAL_STATES | PAIRINGS
    values |= ADVISORY_ACTIONS | ADVISORY_NOTES | ADVISORY_BASIS
    values |= ADVISORY_COVERAGE | set(ADVISORY_ALWAYS_NOT) | SHORTAGE_CODES
    values |= set(EXISTING_COVERAGE.values())
    values |= set(_VALIDATION_ERROR_CODE_WHITELIST)
    values |= set(_VALIDATION_REVIEW_CODE_WHITELIST)
    return frozenset(values)


ALLOWED_STRINGS = _allowed_strings()

_ALLOWED_KEYS = frozenset({
    "schema", "evidence_grade", "status", "terminal_state", "events", "stop",
    "reason", "index", "chain", "issues", "history_consistent",
    "validation_count", "last_validation", "executions", "candidate", "value",
    "basis", "source", "checks_only", "acceptance", "controller_accepted",
    "structure", "validated", "sealing", "sealed",
    "accepted_with_validation", "submitted", "accounting", "requests",
    "repairs", "reported", "observed", "evidence", "budget",
    "requests_remaining", "repair_attempts_remaining", "per_round",
    "review_codes", "report_markers_ignored", "unknowns", "action", "terminal",
    "change", "validation", "kind", "error_count", "codes", "pending",
    "pairing", "ordinal", "feasible", "requires", "shortage", "notes",
    "locate_hint", "existing_coverage", "drives_action", "consumes",
    "does_not",
})


def assert_observation_clean(observation, forbidden_texts=None,
                             forbidden_values=None):
    """校验观察结果只含白名单字符串，且不含禁用原文/路径。"""
    text = json.dumps(observation, ensure_ascii=False, allow_nan=False,
                      sort_keys=True)
    for forbidden in forbidden_texts or []:
        if forbidden and forbidden in text:
            raise AssertionError("observation contains forbidden marker")
    for forbidden in forbidden_values or []:
        if forbidden and forbidden in text:
            raise AssertionError("observation contains forbidden value")
    if "\\" in text or ":/" in text:
        raise AssertionError("observation contains path separator")

    def walk(node):
        if isinstance(node, dict):
            for key, item in node.items():
                if key not in _ALLOWED_KEYS:
                    raise AssertionError("observation has unlisted key")
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, str):
            if node not in ALLOWED_STRINGS:
                raise AssertionError("observation has unknown string")
        elif isinstance(node, bool) or node is None:
            return
        elif _plain_int(node):
            return
        else:
            raise AssertionError("observation has invalid value type")

    walk(observation)
ACCEPTED_BASIS = frozenset({
    "ACCEPTED_AND_VALIDATED", "ACCEPTED_VALIDATION_UNCONFIRMED",
    "ACCEPTED_VALIDATION_FAILED", "NOT_ACCEPTED", "PREFIX_ONLY",
    "ORDER_CONFLICT",
})
TERMINAL_STATES = frozenset({"NONE", "REPORT_TERMINAL", "EVENT_TERMINAL",
                             "CONFLICT"})
PAIRINGS = frozenset({"ADJACENT_TO_ACCEPTED", "NON_ADJACENT", "IN_FLIGHT",
                      "NOT_APPLICABLE"})


def _request_ordinals(events):
    """按请求计数：通过的 validation 与其后紧邻的 ACCEPTED finish 共用一次请求。"""
    units = {}
    unit = 0
    position = 0
    while position < len(events):
        event = events[position]
        paired = (
            event["action"] == "validation"
            and event["status"] == "VALIDATION_PASSED"
            and position + 1 < len(events)
            and events[position + 1]["action"] == "finish"
            and events[position + 1]["status"] == "ACCEPTED"
        )
        unit += 1
        units[position] = unit
        if paired:
            units[position + 1] = unit
            position += 2
        else:
            position += 1
    return units


def _attempt_ordinals(events):
    """按真正执行成功切分尝试；预算挡下的 execute 不产生新尝试。"""
    ordinals = {}
    attempt = 0
    for position, event in enumerate(events):
        if event["action"] == "execute" and event["status"] == "SUCCESS":
            attempt += 1
        ordinals[position] = attempt
    return ordinals


def _audit_history(report, events, records):
    """逐条核对历史长度、索引、请求序号、错误码与尝试归属。

    尝试归属只把“同一次尝试内可比”的历史放在一起核对：结构失败后重新执行
    成功时旧验证归旧尝试，不要求全部历史都等于最新有效尝试标签。
    """
    issues = []
    history = report.get("validation_history")
    entries = history if isinstance(history, list) else None
    positions = [index for index, event in enumerate(events)
                 if event["action"] == "validation"]
    if entries is not None and len(entries) != len(positions):
        issues.append("HISTORY_LENGTH_MISMATCH")
    units = _request_ordinals(events)
    attempts = _attempt_ordinals(events)
    latest_attempt = report.get("latest_valid_attempt_id")
    attempt_ids = {}
    for position in positions:
        raw = events[position]["_raw"]
        codes = raw.get("error_codes")
        if codes is not None:
            if not isinstance(codes, list) or any(
                    not isinstance(code, str)
                    or code not in _VALIDATION_ERROR_CODE_WHITELIST
                    for code in codes):
                issues.append("HISTORY_CODES_UNKNOWN")
        if entries is None:
            continue
        index = raw.get("validation_index")
        if not _plain_int(index) or not 1 <= index <= len(entries):
            continue
        entry = entries[index - 1]
        if not isinstance(entry, dict):
            continue
        expected = units.get(position)
        call = entry.get("model_call")
        if not _plain_int(call) or call != expected:
            issues.append("HISTORY_CALL_MISMATCH")
        attempt = entry.get("attempt_id")
        if isinstance(attempt, str) and attempt:
            attempt_ids.setdefault(attempts[position], []).append(attempt)
        entry_codes = entry.get("error_codes")
        if isinstance(entry_codes, list):
            if not isinstance(codes, list) or not codes:
                if entry_codes:
                    issues.append("HISTORY_CODES_MISMATCH")
            elif entry.get("error_count") == 0 and entry_codes:
                issues.append("HISTORY_CODES_MISMATCH")
    # 没有重新执行的两次验证必须使用同一尝试标签。
    for attempt in attempt_ids:
        if len(set(attempt_ids[attempt])) > 1:
            issues.append("ATTEMPT_ID_MISMATCH")
    # 按事件前缀定位当前成功序号：仅当该序号已有可比验证标签时才与最新
    # 有效尝试比对；当前尝试尚未验证时，最新 ID 没有历史可对齐。旧验证之间
    # 仍按各自尝试核对，不引入第三份状态。
    current_attempt = max(attempts.values()) if attempts else 0
    if attempt_ids and isinstance(latest_attempt, str) and latest_attempt \
            and current_attempt in attempt_ids:
        if set(attempt_ids[current_attempt]) != {latest_attempt}:
            issues.append("ATTEMPT_ID_MISMATCH")
    attempt_ok = False
    structural_failed = False
    for position, event in enumerate(events):
        action, status = event["action"], event["status"]
        if action == "execute":
            if status == "SUCCESS":
                attempt_ok = True
                structural_failed = False
            elif status in NO_EXEC_STATUSES:
                # 预算挡下没有真的执行：既不撤销候选，也不产生新尝试。
                continue
            else:
                attempt_ok = False
                structural_failed = False
        elif action == "validation":
            record = records[position] or {}
            if status == "VALIDATION_PASSED":
                if not attempt_ok:
                    issues.append("VALIDATION_AFTER_FAILED_EXECUTE")
                elif structural_failed:
                    # 结构失败已撤销候选，未再成功执行时通过也不能确认交付。
                    issues.append("VALIDATION_AFTER_STRUCTURAL_FAILURE")
            elif status == "VALIDATION_FAILED" \
                    and record.get("kind") == "STRUCTURAL":
                structural_failed = True
    return _dedupe(issues)


def _unavailable_observation():
    return {
        "schema": SCHEMA,
        "evidence_grade": "UNAVAILABLE",
        "status": "UNAVAILABLE",
        "terminal_state": "NONE",
        "events": [],
        "stop": {"reason": "ROUNDS_UNAVAILABLE", "index": None},
        "chain": {"issues": ["HISTORY_UNAVAILABLE"],
                  "history_consistent": False, "validation_count": 0,
                  "last_validation": None, "executions": 0},
        "candidate": {"value": None, "basis": "UNAVAILABLE",
                      "source": "INFERRED"},
        "checks_only": {"value": None, "source": "UNAVAILABLE"},
        "acceptance": {"controller_accepted": False, "basis": "UNAVAILABLE"},
        "structure": {"validated": None, "basis": "UNAVAILABLE"},
        "sealing": {"sealed": None, "basis": "NO_RECORDER_EVIDENCE"},
        "accepted_with_validation": {"value": False, "basis": "PREFIX_ONLY"},
        "submitted": {"value": False, "basis": "UNAVAILABLE"},
        "accounting": {
            "requests": {"reported": None, "observed": 0,
                         "evidence": "UNAVAILABLE"},
            "executions": {"reported": None, "observed": 0,
                           "evidence": "UNAVAILABLE"},
            "repairs": {"reported": None, "observed": 0,
                        "evidence": "UNAVAILABLE"},
        },
        "budget": {"requests_remaining": None, "repair_attempts_remaining": None,
                   "source": "REPORT_FINAL", "per_round": "NOT_DERIVED"},
        "review_codes": [],
        "report_markers_ignored": False,
        "unknowns": ["ROUNDS_UNAVAILABLE"],
    }


def observe_rounds(report, budget=None, trusted=None):
    """只读观察：返回脱敏、严格 JSON 可序列化的逐轮观察结果。"""
    if not isinstance(report, dict):
        return _unavailable_observation()

    parsed = _parse_rounds(report)
    events = parsed["events"]
    stop_reason = parsed["stop_reason"]
    grade = "DIRECT" if not stop_reason else "PARTIAL"
    if not isinstance(report.get("rounds"), list):
        grade = "UNAVAILABLE"

    records, chain_issues, _marks = _analyze_validation(report, events, trusted)
    for issue in _audit_history(report, events, records):
        if issue not in chain_issues:
            chain_issues.append(issue)
    last_event = events[-1] if events else None
    last_terminal = last_event is not None and _is_terminal(
        last_event["action"], last_event["status"])
    terminal_count = sum(1 for event in events
                         if _is_terminal(event["action"], event["status"]))
    any_terminal = terminal_count > 0
    # 最后一个事件是终止态时，仍需检查更早是否已有另一个终止事件。
    order_conflict = any_terminal and (terminal_count > 1 or not last_terminal)

    raw_status = report.get("status")
    if raw_status is None:
        status = "NOT_TERMINAL"
    elif isinstance(raw_status, str) and raw_status in TERMINAL_REPORT_STATUSES:
        status = raw_status
    else:
        status = "UNKNOWN"

    if order_conflict:
        terminal_state = "CONFLICT"
    elif last_terminal:
        terminal_state = "EVENT_TERMINAL"
    elif status in TERMINAL_REPORT_STATUSES:
        terminal_state = "REPORT_TERMINAL"
    else:
        terminal_state = "NONE"

    executions_observed = _executions(events)
    reported_executions = _nonneg_or_none(report.get("execution_count"))
    if reported_executions is not None and reported_executions > executions_observed:
        if "EXECUTION_COUNT_EXCEEDS_EVENTS" not in chain_issues:
            chain_issues.append("EXECUTION_COUNT_EXCEEDS_EVENTS")

    replay = _replay_candidate(report, events, records)
    if "EXECUTION_COUNT_EXCEEDS_EVENTS" in chain_issues and not replay["delivered"]:
        replay = {"value": None,
                  "basis": "EVIDENCE_INCOMPLETE_EXECUTION_COUNT",
                  "changes": replay["changes"], "delivered": False}
    if order_conflict:
        replay = {"value": None, "basis": "ORDER_CONFLICT",
                  "changes": replay["changes"], "delivered": False}
    elif replay["delivered"] and any(issue in CANDIDATE_BLOCKING
                                     for issue in chain_issues):
        # 交付链条存在冲突证据时不确认候选，保留已知事件与原因。
        replay = {"value": None, "basis": "CHAIN_INVALID",
                  "changes": replay["changes"], "delivered": False}

    validations = [record for record in records if record is not None]
    checks_value = None
    checks_source = "UNAVAILABLE"
    for position, event in enumerate(events):
        if event["action"] == "execute" and event["status"] == "SUCCESS":
            checks_value = None
        elif event["action"] == "validation":
            record = records[position]
            if record is None:
                continue
            if record["status"] == "VALIDATION_PASSED":
                continue
            if record["kind"] == "CHECKS_ONLY":
                checks_value = True
                checks_source = record["source"]
            elif record["kind"] == "STRUCTURAL":
                checks_value = False
                checks_source = record["source"]
            else:
                checks_value = None
                checks_source = record["source"]

    requests = _accounting(report.get("model_calls"), _request_units(events),
                           "REQUESTS_PARTIAL")
    executions = _accounting(reported_executions, executions_observed,
                             "EXECUTIONS_PARTIAL")
    repairs = _accounting(report.get("repair_count"),
                          max(0, executions_observed - 1), "REPAIRS_PARTIAL",
                          both_ways=True)
    for item in (requests, executions, repairs):
        if item["evidence"] == "EVIDENCE_CONFLICT" \
                and "ACCOUNTING_CONFLICT" not in chain_issues:
            chain_issues.append("ACCOUNTING_CONFLICT")

    if isinstance(budget, dict):
        requests_remaining = _nonneg_or_none(budget.get("requests_remaining"))
        repairs_remaining = _nonneg_or_none(
            budget.get("repair_attempts_remaining"))
        budget_source = "CONTROLLER_SNAPSHOT"
    else:
        requests_remaining = _nonneg_or_none(
            report.get("model_calls_remaining"))
        repairs_remaining = _nonneg_or_none(
            report.get("repair_attempts_remaining"))
        budget_source = "REPORT_FINAL"

    # “控制器接受”只反映最后一次 finish 事件是否被 Harness 接受，
    # 与候选确认、结构通过、记录器封存分开判定。
    finish_accepted = False
    for event in events:
        if event["action"] == "finish":
            finish_accepted = event["status"] == "ACCEPTED"
    if order_conflict:
        acceptance = {"controller_accepted": False,
                      "basis": "TERMINAL_ORDER_CONFLICT"}
    elif grade != "DIRECT":
        acceptance = {"controller_accepted": False, "basis": "PREFIX_ONLY"}
    elif finish_accepted:
        acceptance = {"controller_accepted": True,
                      "basis": "HARNESS_FINISH_ACCEPTED"}
    else:
        acceptance = {"controller_accepted": False,
                      "basis": "NO_FINISH_ACCEPTED"}

    if grade != "DIRECT":
        structure = {"validated": None, "basis": "PREFIX_ONLY"}
    elif order_conflict:
        structure = {"validated": None, "basis": "CHAIN_INVALID"}
    elif status in DELIVERY_BLOCKING_TERMINAL:
        # 报告本身是失败终态时，不得正向确认交付。
        structure = {"validated": None, "basis": "CHAIN_INVALID"}
    elif not validations:
        structure = {"validated": None, "basis": "NO_VALIDATION_EVIDENCE"}
    elif validations[-1]["status"] != "VALIDATION_PASSED":
        # 最近一次校验明确失败属于直接事件证据，不因历史不一致改判为未知。
        structure = {"validated": False, "basis": "VALIDATION_FAILED"}
    elif status in CONTROLLER_EXHAUSTED_TERMINAL:
        # 预算耗尽等失败终态与已接受链互相矛盾时，不得确认交付。
        structure = {"validated": None, "basis": "CHAIN_INVALID"}
    elif any(issue in CANDIDATE_BLOCKING for issue in chain_issues):
        structure = {"validated": None, "basis": "CHAIN_INVALID"}
    elif validations[-1]["issues"] \
            or validations[-1]["pairing"] != "ADJACENT_TO_ACCEPTED":
        structure = {"validated": None, "basis": "CHAIN_INVALID"}
    else:
        structure = {"validated": True,
                     "basis": "VALIDATION_PASSED_CHAIN_OK"}

    if not acceptance["controller_accepted"]:
        accepted_value = False
        accepted_basis = "NOT_ACCEPTED"
        if order_conflict:
            accepted_basis = "ORDER_CONFLICT"
        elif grade != "DIRECT":
            accepted_basis = "PREFIX_ONLY"
    elif structure["validated"] is True:
        accepted_value, accepted_basis = True, "ACCEPTED_AND_VALIDATED"
    elif structure["validated"] is False:
        accepted_value, accepted_basis = False, "ACCEPTED_VALIDATION_FAILED"
    else:
        accepted_value = None
        accepted_basis = "ACCEPTED_VALIDATION_UNCONFIRMED"

    candidate_value = replay["value"]
    candidate_basis = replay["basis"]
    if grade != "DIRECT":
        candidate_value, candidate_basis = None, "PREFIX_ONLY"
    if status in ("UNAVAILABLE", "UNKNOWN"):
        candidate_value = None

    unknowns = []
    if grade == "PARTIAL":
        unknowns.append("ROUNDS_PREFIX_ONLY")
    if grade == "UNAVAILABLE":
        unknowns.append("ROUNDS_UNAVAILABLE")
    if order_conflict:
        unknowns.append("TERMINAL_ORDER_CONFLICT")
    for item in (requests, executions, repairs):
        if item["evidence"] in ("REQUESTS_PARTIAL", "EXECUTIONS_PARTIAL",
                                "REPAIRS_PARTIAL", "EVIDENCE_CONFLICT"):
            unknowns.append(item["evidence"])
    if "EXECUTION_COUNT_EXCEEDS_EVENTS" in chain_issues:
        unknowns.append("EXECUTION_COUNT_EXCEEDS_EVENTS")
    if report.get("control_markers") is not None:
        unknowns.append("REPORT_MARKERS_IGNORED")
    if requests_remaining is None or repairs_remaining is None:
        unknowns.append("BUDGET_UNAVAILABLE")

    output_events = []
    for position, event in enumerate(events):
        record = records[position]
        output_events.append({
            "index": event["index"],
            "action": event["action"],
            "status": event["status"],
            "terminal": _is_terminal(event["action"], event["status"]),
            "change": replay["changes"][position],
            "validation": None if record is None else {
                "kind": record["kind"],
                "source": record["source"],
                "error_count": record["error_count"],
                "codes": record["codes"],
                "pending": record["pending"],
                "issues": record["issues"],
                "pairing": record["pairing"],
            },
        })

    history_issues = [issue for issue in chain_issues
                      if issue.startswith("HISTORY_")
                      or issue in ("FINAL_STATUS_CONFLICT",
                                   "EXECUTION_COUNT_EXCEEDS_EVENTS")]
    last_validation_view = None
    if validations:
        last = validations[-1]
        last_validation_view = {"status": last["status"], "kind": last["kind"],
                                "pairing": last["pairing"]}

    return {
        "schema": SCHEMA,
        "evidence_grade": grade,
        "status": status,
        "terminal_state": terminal_state,
        "events": output_events,
        "stop": {"reason": stop_reason or "NONE", "index": parsed["stop_index"]},
        "chain": {
            "issues": chain_issues,
            "history_consistent": not history_issues,
            "validation_count": len(validations),
            "last_validation": last_validation_view,
            "executions": executions_observed,
        },
        "candidate": {"value": candidate_value, "basis": candidate_basis,
                      "source": "INFERRED"},
        "checks_only": {"value": checks_value, "source": checks_source},
        "acceptance": acceptance,
        "structure": structure,
        "sealing": {"sealed": None, "basis": "NO_RECORDER_EVIDENCE"},
        "accepted_with_validation": {"value": accepted_value,
                                    "basis": accepted_basis},
        "submitted": {"value": accepted_value, "basis": accepted_basis},
        "accounting": {"requests": requests, "executions": executions,
                       "repairs": repairs},
        "budget": {"requests_remaining": requests_remaining,
                   "repair_attempts_remaining": repairs_remaining,
                   "source": budget_source, "per_round": "NOT_DERIVED"},
        "review_codes": _review_codes(report.get("needs_review")),
        "report_markers_ignored": report.get("control_markers") is not None,
        "unknowns": unknowns,
    }


