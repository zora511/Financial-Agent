"""任务五B：自主决策、工具调度与代码修复循环。

AgentHarness 是可信控制层：由模型通过 5A 决策协议自主选择 plan / tool /
execute / finish，由 Harness 负责预算、状态转换、权限检查、真实产物确认与
最终终止。模型无权修改预算、授权范围或自行宣告执行成功。

本模块不创建模型客户端、不发起网络请求、不直接执行候选代码；所有执行均
通过 DataTools.call 与 CodeExecutor.execute 完成。模块导入与构造阶段无
副作用。
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import stat
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from .executor import CodeExecutor, ExecutionBackend
from .prompts import (
    build_feedback_message,
    build_system_prompt,
    build_task_message,
    parse_decision,
)
from .tools import DataTools
from .validator import AnswerValidator

__all__ = ["AgentHarness", "HarnessResult"]

# 传递给模型接口的上下文字符上限（非 Token 数估计，仅用于控制体积）。
MAX_CONTEXT_CHARS = 600_000

_USAGE_FIELDS: tuple[str, ...] = (
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "prompt_cache_hit_tokens",
    "prompt_cache_miss_tokens",
    "reasoning_tokens",
)

# 可由模型在模型预算内调整后重试的工具错误码。
_REPAIRABLE_TOOL_ERRORS = frozenset({
    "INVALID_ARGUMENTS",
    "UNKNOWN_FILE",
    "UNKNOWN_COLUMN",
    "DUPLICATE_COLUMNS",
    "RESULT_TOO_LARGE",
})

# 可修复的候选代码执行失败状态。
_REPAIRABLE_EXEC_STATUSES = frozenset({
    "SYNTAX_ERROR",
    "RUNTIME_ERROR",
    "TIMEOUT",
    "RESOURCE_LIMIT",
    "NO_ANSWER",
    "INVALID_ANSWER",
})

_STATUS_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_HASH_CHUNK = 1024 * 1024

_TRUNCATED_DIAGNOSTIC = (
    "模型输出因长度限制被截断，未执行任何内容；请精简代码或说明后重新输出完整 JSON 决策。"
)
_NO_DECISION_DIAGNOSTIC = (
    "模型响应未包含可解析的决策文本，请只输出一个符合协议的 JSON 对象。"
)
_SENSITIVE_DECISION_DIAGNOSTIC = (
    "决策包含疑似凭据或敏感信息，已安全拒绝且未执行；"
    "请移除凭据、令牌或密钥赋值后重新输出完整 JSON 决策。"
)
_SENSITIVE_ARTIFACT_REASON = "交付产物包含疑似敏感信息，已安全拒绝交付"

_VALIDATION_SYSTEM_NOTE = (
    "\n\n[结构与核验说明] 请在 solution.py 中实现与公开 verification 对应的"
    "可追溯检查、断言或独立复算；在 checks.md 中说明检查方法、对应代码位置、"
    "已有证据及受阻事项；不得编造未观察到的数值，无法完成的检查应如实说明；"
    "如收到答卷结构核验反馈，请依据公开 answer_schema 修订并提交完整修订代码"
    "或修正后的 finish 文本。本运行仅核验确定性结构与交付规范，不验证金融"
    "答案正确性、评分或实际复现成功。"
)

_VALIDATION_NOTE = (
    "STRUCTURE_VALIDATED 仅表示三份产物通过 6A 确定性结构与交付规范检查；"
    "未验证金融答案正确性、评分结果或实际复现成功。"
)

_VALIDATION_REPORT_KEYS: tuple[str, ...] = (
    "task_id", "status", "ok", "errors", "warnings", "checks", "summary",
)

_VALIDATION_STATUSES = frozenset({
    "VALIDATION_PASSED",
    "VALIDATION_FAILED",
    "INVALID_PUBLIC_TASK",
    "VALIDATION_ERROR",
})

_VALIDATION_CHECK_KEYS: tuple[str, ...] = (
    "artifacts", "solution_py", "answer_json", "schema", "layouts", "checks_md",
)

_VALIDATION_PASS_CHECK_VALUES: dict[str, frozenset[str]] = {
    "artifacts": frozenset({"passed"}),
    "solution_py": frozenset({"basic_passed", "passed"}),
    "answer_json": frozenset({"passed"}),
    "schema": frozenset({"passed"}),
    "layouts": frozenset({"passed"}),
    "checks_md": frozenset({"checked_with_warnings", "passed"}),
}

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

_VALIDATION_FEEDBACK_MAX_CHARS = 500

# 可识别的凭据/密钥形态；使用边界约束避免误伤 task-id、disk-usage 等普通文本。
_SENSITIVE_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?<![A-Za-z0-9_])sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
        r"secret[_-]?key|client[_-]?secret|private[_-]?key|password|passwd)"
        r"\s*[:=]\s*[\"']?[A-Za-z0-9._\-+/=]{8,}"
    ),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b[A-Z][A-Z0-9_]*API_KEY\b"),
)

_SENSITIVE_DECISION_KEYS = frozenset({
    "api_key", "apikey", "authorization", "secret", "client_secret",
    "secret_key", "password", "passwd", "access_token", "refresh_token",
    "credential", "credentials", "token", "private_key",
    "aws_secret_access_key",
})


class _StopRun(Exception):
    """内部控制流：携带终止状态、简短原因与可选成品字节。"""

    def __init__(
        self,
        status: str,
        reason: str,
        artifacts: Optional[dict[str, bytes]] = None,
    ) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.artifacts = artifacts


@dataclass
class HarnessResult:
    """单题运行结果：report 为严格可序列化字典，artifacts 单独保存原始字节。"""

    report: dict[str, Any]
    artifacts: dict[str, bytes]


@dataclass
class _RunState:
    task_id: Optional[str]
    run_id: Optional[int]
    model_calls_remaining: int
    repair_attempts_remaining: int
    model_call_count: int = 0
    tool_call_count: int = 0
    execution_count: int = 0
    repair_count: int = 0
    decision_parse_failures: int = 0
    truncated_responses: int = 0
    tool_call_counts: dict[str, int] = field(default_factory=dict)
    rounds: list[dict[str, Any]] = field(default_factory=list)
    model_requests: list[dict[str, Any]] = field(default_factory=list)
    latest_valid_attempt_id: Optional[str] = None
    pending_success: Optional[dict[str, Any]] = None
    usage_accum: dict[str, dict[str, int]] = field(default_factory=dict)
    validation_mode: bool = False
    validation_count: int = 0
    validation_failure_count: int = 0
    validation_repair_count: int = 0
    validation_history: list[dict[str, Any]] = field(default_factory=list)
    final_validation_status: str = "NOT_RUN"
    needs_review: list[str] = field(default_factory=list)
    pending_validation_repair_index: Optional[int] = None
    structural_repair_required: bool = False


# ---------------------------------------------------------------------------
# 基础校验与辅助
# ---------------------------------------------------------------------------
def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_token_count(value: Any) -> bool:
    return _is_plain_int(value) and value >= 0


def _is_valid_timeout(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return False
    return math.isfinite(number) and number > 0


def _contains_sensitive_text(text: str) -> bool:
    return any(pattern.search(text) for pattern in _SENSITIVE_TEXT_PATTERNS)


def _is_sensitive_decision_key(key: str) -> bool:
    lowered = key.strip().lower()
    if not lowered:
        return False
    if lowered in _SENSITIVE_DECISION_KEYS:
        return True
    canonical = re.sub(r"[^a-z0-9]+", "_", lowered).strip("_")
    if not canonical:
        return False
    if canonical in _SENSITIVE_DECISION_KEYS:
        return True
    parts = canonical.split("_")
    if any(part in {
        "apikey", "secret", "password", "passwd", "credential", "credentials",
    } for part in parts):
        return True
    if "key" in parts and any(
        part in {"api", "private", "secret", "access", "client"} for part in parts
    ):
        return True
    return False


def _value_contains_sensitive(value: Any, depth: int = 0) -> bool:
    if depth > 16:
        return True
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                if _is_sensitive_decision_key(key) \
                        or _contains_sensitive_text(key):
                    return True
            elif key is not None and _contains_sensitive_text(str(key)):
                return True
            if _value_contains_sensitive(item, depth + 1):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_value_contains_sensitive(item, depth + 1) for item in value)
    if isinstance(value, str):
        return _contains_sensitive_text(value)
    return False


def _decision_contains_sensitive(decision: dict[str, Any]) -> bool:
    return _value_contains_sensitive(decision)


def _bytes_contain_sensitive(data: bytes) -> bool:
    return _contains_sensitive_text(data.decode("utf-8", errors="ignore"))


def _safe_status_token(value: Any) -> str:
    if isinstance(value, str):
        candidate = value.strip()
        if _STATUS_TOKEN_RE.fullmatch(candidate) \
                and not _contains_sensitive_text(candidate):
            return candidate
    return "UNKNOWN"


def _safe_meta_text(value: Any, limit: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    if not text or _contains_sensitive_text(text):
        return None
    return text[:limit]


def _is_plain_csv_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and bool(name)
        and name == name.strip()
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
        and name not in (".", "..")
        and name.lower().endswith(".csv")
    )


def _new_usage_accum() -> dict[str, dict[str, int]]:
    return {
        name: {"sum": 0, "known_count": 0, "missing_count": 0}
        for name in _USAGE_FIELDS
    }


def _normalize_usage(raw: Any) -> dict[str, Optional[int]]:
    usage: dict[str, Optional[int]] = {name: None for name in _USAGE_FIELDS}
    if not isinstance(raw, dict):
        return usage
    for name in _USAGE_FIELDS:
        value = raw.get(name)
        if _is_token_count(value):
            usage[name] = value
    return usage


def _accumulate_usage(
    accum: dict[str, dict[str, int]], usage: dict[str, Optional[int]]
) -> None:
    for name in _USAGE_FIELDS:
        value = usage.get(name)
        if _is_token_count(value):
            accum[name]["sum"] += value
            accum[name]["known_count"] += 1
        else:
            accum[name]["missing_count"] += 1


def _summarize_usage(
    accum: dict[str, dict[str, int]],
    model_requests: list[dict[str, Any]],
    calls_total: int,
) -> dict[str, Any]:
    fields: dict[str, dict[str, Any]] = {}
    for name in _USAGE_FIELDS:
        entry = accum.get(name, {"sum": 0, "known_count": 0, "missing_count": 0})
        known = entry["known_count"]
        fields[name] = {
            "known_count": known,
            "missing_count": entry["missing_count"],
            "sum": entry["sum"] if known > 0 else None,
        }
    complete_calls = 0
    for record in model_requests:
        usage = record.get("usage", {})
        if all(usage.get(name) is not None for name in _USAGE_FIELDS):
            complete_calls += 1
    all_fields_complete = (
        calls_total > 0
        and all(
            fields[name]["known_count"] == calls_total for name in _USAGE_FIELDS
        )
    )
    return {
        "calls_total": calls_total,
        "calls_with_complete_usage": complete_calls,
        "all_usage_complete": bool(calls_total > 0 and complete_calls == calls_total),
        "all_fields_known_for_all_calls": all_fields_complete,
        "fields": fields,
    }


def _make_request_record(
    call_index: int,
    result: Any,
    exception_type: Optional[str] = None,
) -> dict[str, Any]:
    if exception_type is not None:
        return {
            "call_index": call_index,
            "status": "client_exception",
            "ok": False,
            "requested_model": None,
            "response_model": None,
            "request_id": None,
            "finish_reason": None,
            "elapsed_seconds": None,
            "usage": {name: None for name in _USAGE_FIELDS},
        }
    if not isinstance(result, dict):
        return {
            "call_index": call_index,
            "status": "invalid_result",
            "ok": False,
            "requested_model": None,
            "response_model": None,
            "request_id": None,
            "finish_reason": None,
            "elapsed_seconds": None,
            "usage": {name: None for name in _USAGE_FIELDS},
        }
    status = result.get("status")
    status_text = (
        " ".join(status.split())[:40]
        if isinstance(status, str) and status.strip()
        else "unknown"
    )
    if status_text != "unknown" and _contains_sensitive_text(status_text):
        status_text = "unknown"
    elapsed = result.get("elapsed_seconds")
    if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)):
        elapsed_value: Optional[float] = None
    else:
        try:
            number = float(elapsed)
            elapsed_value = round(number, 6) if math.isfinite(number) and number >= 0 else None
        except (OverflowError, ValueError):
            elapsed_value = None
    record = {
        "call_index": call_index,
        "status": status_text,
        "ok": result.get("ok") is True,
        "requested_model": _safe_meta_text(result.get("requested_model"), 128),
        "response_model": _safe_meta_text(result.get("response_model"), 128),
        "request_id": _safe_meta_text(result.get("request_id"), 128),
        "finish_reason": _safe_meta_text(result.get("finish_reason"), 64),
        "elapsed_seconds": elapsed_value,
        "usage": _normalize_usage(result.get("usage")),
    }
    return record


def _make_report(
    state: _RunState,
    status: str,
    reason: str,
    elapsed_seconds: float,
) -> dict[str, Any]:
    report = {
        "task_id": state.task_id,
        "run_id": state.run_id,
        "status": status,
        "reason": reason,
        "model_calls": state.model_call_count,
        "model_calls_remaining": max(0, state.model_calls_remaining),
        "repair_attempts_remaining": max(0, state.repair_attempts_remaining),
        "tool_calls": state.tool_call_count,
        "tool_call_counts": {
            key: state.tool_call_counts[key]
            for key in sorted(state.tool_call_counts)
        },
        "execution_count": state.execution_count,
        "repair_count": state.repair_count,
        "decision_parse_failures": state.decision_parse_failures,
        "truncated_responses": state.truncated_responses,
        "elapsed_seconds": round(float(elapsed_seconds), 6),
        "latest_valid_attempt_id": state.latest_valid_attempt_id,
        "rounds": state.rounds,
        "model_requests": state.model_requests,
        "usage": _summarize_usage(
            state.usage_accum, state.model_requests, state.model_call_count
        ),
    }
    if state.validation_mode:
        report.update({
            "validation_count": state.validation_count,
            "validation_failure_count": state.validation_failure_count,
            "validation_repair_count": state.validation_repair_count,
            "validation_history": state.validation_history,
            "final_validation_status": state.final_validation_status,
            "needs_review": list(state.needs_review),
            "validation_note": _VALIDATION_NOTE,
        })
    return report


def _record_round(
    state: _RunState,
    action: str,
    status: str,
    **extra: Any,
) -> None:
    entry: dict[str, Any] = {
        "index": len(state.rounds) + 1,
        "action": action,
        "status": status,
    }
    for key, value in extra.items():
        entry[key] = value
    state.rounds.append(entry)


def _budget_payload(state: _RunState) -> dict[str, int]:
    return {
        "model_calls_remaining": max(0, state.model_calls_remaining),
        "repair_attempts_remaining": max(0, state.repair_attempts_remaining),
    }


def _canonical_decision(decision: dict[str, Any]) -> str:
    return json.dumps(
        decision, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )


def _tool_error_code(tool_result: dict[str, Any]) -> Optional[str]:
    error = tool_result.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        if isinstance(code, str) and code.strip():
            return _safe_status_token(code)
    return None


# ---------------------------------------------------------------------------
# 工作区与输入完整性
# ---------------------------------------------------------------------------
def _extract_ids(workspace: Any) -> tuple[Optional[str], Optional[int]]:
    try:
        task_id = getattr(workspace, "task_id", None)
        run_id = getattr(workspace, "run_id", None)
    except Exception:
        return None, None
    safe_task_id = task_id if isinstance(task_id, str) and task_id.strip() else None
    safe_run_id = run_id if _is_plain_int(run_id) and run_id >= 0 else None
    return safe_task_id, safe_run_id


def _bind_workspace(workspace: Any, state: _RunState) -> dict[str, Any]:
    required = (
        "active", "run_id", "task_id", "directory",
        "input_sources", "public_task", "register_close_callback",
    )
    if workspace is None or not all(hasattr(workspace, attr) for attr in required):
        raise _StopRun("INVALID_WORKSPACE", "工作区对象无效或缺少必要接口")
    if workspace.active is not True or workspace.directory is None:
        raise _StopRun("WORKSPACE_CLOSED", "工作区尚未准备或已关闭")
    task_id = workspace.task_id
    if not isinstance(task_id, str) or not task_id.strip():
        raise _StopRun("INVALID_WORKSPACE", "工作区题号无效")
    run_id = workspace.run_id
    if not _is_plain_int(run_id) or run_id < 0:
        raise _StopRun("INVALID_WORKSPACE", "工作区运行代号无效")
    try:
        directory = workspace.directory
        lexical = os.path.abspath(str(directory))
        real = os.path.realpath(str(directory))
    except Exception:
        raise _StopRun("INVALID_WORKSPACE", "工作区目录无效") from None
    if os.path.normcase(lexical) != os.path.normcase(real):
        raise _StopRun("INVALID_WORKSPACE", "工作区目录存在链接重定向")
    try:
        st = os.stat(real)
    except OSError:
        raise _StopRun("INVALID_WORKSPACE", "工作区目录不可访问") from None
    if not stat.S_ISDIR(st.st_mode):
        raise _StopRun("INVALID_WORKSPACE", "工作区路径不是目录")
    sources = workspace.input_sources
    if not isinstance(sources, list) or not sources:
        raise _StopRun("INVALID_WORKSPACE", "工作区授权输入清单无效")
    for entry in sources:
        if not isinstance(entry, dict):
            raise _StopRun("INVALID_WORKSPACE", "工作区授权输入项无效")
        filename = entry.get("filename")
        columns = entry.get("columns")
        if not _is_plain_csv_name(filename) or not isinstance(columns, list) \
                or not columns or not all(
                    isinstance(c, str) and c.strip() for c in columns
                ):
            raise _StopRun("INVALID_WORKSPACE", "工作区授权输入清单无效")
    if not isinstance(workspace.public_task, dict):
        raise _StopRun("INVALID_WORKSPACE", "工作区缺少公开任务")
    _ = task_id, run_id
    return {
        "task_id": task_id,
        "run_id": run_id,
        "directory": directory,
        "directory_text": str(directory),
        "real": os.path.normcase(real),
        "dev": st.st_dev,
        "ino": st.st_ino,
    }


def _workspace_ok(workspace: Any, binding: dict[str, Any]) -> bool:
    try:
        if workspace.active is not True:
            return False
        if workspace.run_id != binding["run_id"]:
            return False
        if workspace.task_id != binding["task_id"]:
            return False
        if workspace.directory is None:
            return False
        if str(workspace.directory) != binding["directory_text"]:
            return False
        lexical = os.path.abspath(str(workspace.directory))
        real = os.path.realpath(str(workspace.directory))
        if os.path.normcase(lexical) != os.path.normcase(real):
            return False
        if os.path.normcase(real) != binding["real"]:
            return False
        st = os.stat(real)
        if not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_dev != binding["dev"] or st.st_ino != binding["ino"]:
            return False
        return True
    except Exception:
        return False


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _input_file_record(
    binding: dict[str, Any], filename: str
) -> Optional[dict[str, Any]]:
    path = os.path.join(binding["directory_text"], filename)
    lexical = os.path.abspath(path)
    real = os.path.realpath(path)
    if os.path.normcase(lexical) != os.path.normcase(real):
        return None
    if os.path.normcase(os.path.dirname(real)) != binding["real"]:
        return None
    try:
        st = os.stat(real)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_nlink", 1) > 1:
        return None
    try:
        digest = _hash_file(path)
    except OSError:
        return None
    return {
        "sha256": digest,
        "size": st.st_size,
        "dev": st.st_dev,
        "ino": st.st_ino,
    }


def _capture_inputs(
    workspace: Any, binding: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    snapshot: dict[str, dict[str, Any]] = {}
    for entry in workspace.input_sources:
        filename = entry["filename"]
        if filename in snapshot:
            raise _StopRun("INVALID_WORKSPACE", "工作区输入文件名重复")
        record = _input_file_record(binding, filename)
        if record is None:
            raise _StopRun("INPUT_CHANGED", "授权输入文件不可访问或完整性异常")
        snapshot[filename] = record
    if not snapshot:
        raise _StopRun("INVALID_WORKSPACE", "工作区授权输入清单为空")
    return snapshot


def _verify_inputs_unchanged(
    binding: dict[str, Any], snapshot: dict[str, dict[str, Any]]
) -> None:
    for filename, expected in snapshot.items():
        current = _input_file_record(binding, filename)
        if current is None:
            raise _StopRun("INPUT_CHANGED", "授权输入文件完整性发生异常")
        if (
            current["sha256"] != expected["sha256"]
            or current["size"] != expected["size"]
            or current["dev"] != expected["dev"]
            or current["ino"] != expected["ino"]
        ):
            raise _StopRun("INPUT_CHANGED", "授权输入文件内容发生异常变化")


# ---------------------------------------------------------------------------
# 后端与执行产物
# ---------------------------------------------------------------------------
def _check_backend(backend: Any) -> None:
    if backend is None:
        raise _StopRun("BACKEND_UNAVAILABLE", "未提供隔离执行后端，已安全终止")
    if not isinstance(backend, ExecutionBackend):
        raise _StopRun("BACKEND_UNAVAILABLE", "执行后端类型无效，已安全终止")
    try:
        available = backend.available
    except Exception:
        raise _StopRun("BACKEND_UNAVAILABLE", "执行后端状态异常，已安全终止") from None
    if available is not True:
        raise _StopRun("BACKEND_UNAVAILABLE", "隔离执行后端不可用，已安全终止")
    if not callable(getattr(backend, "run", None)):
        raise _StopRun("BACKEND_UNAVAILABLE", "执行后端接口无效，已安全终止")


def _verify_success_artifacts(
    executor: CodeExecutor,
    exec_result: dict[str, Any],
    code: str,
) -> dict[str, Any]:
    if exec_result.get("ok") is not True:
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "成功状态与结果不一致")
    attempt_id = exec_result.get("attempt_id")
    if not isinstance(attempt_id, str) or not attempt_id.strip():
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "成功尝试缺少合法 attempt_id")
    try:
        raw = executor.get_artifacts(attempt_id)
    except Exception:
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "无法取回成功尝试的原始产物") from None
    if not isinstance(raw, dict):
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "执行产物结构无效")
    solution_bytes = raw.get("solution.py")
    answer_bytes = raw.get("answer.json")
    if not isinstance(solution_bytes, bytes) or not isinstance(answer_bytes, bytes):
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "执行产物原始字节无效")

    meta_list = exec_result.get("artifacts")
    if not isinstance(meta_list, list):
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "执行结果缺少产物清单")
    meta: dict[str, dict[str, Any]] = {}
    for item in meta_list:
        if not isinstance(item, dict):
            continue
        filename = item.get("filename")
        if filename in ("solution.py", "answer.json"):
            if filename in meta:
                raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "执行结果产物清单重复")
            meta[filename] = item
    for name, data in (
        ("solution.py", solution_bytes),
        ("answer.json", answer_bytes),
    ):
        record = meta.get(name)
        if record is None:
            raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "执行结果缺少必需产物")
        if record.get("size_bytes") != len(data):
            raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "产物大小与执行结果不一致")
        if record.get("sha256") != hashlib.sha256(data).hexdigest():
            raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "产物摘要与执行结果不一致")

    try:
        code_bytes = code.encode("utf-8")
    except UnicodeEncodeError:
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "提交代码编码非法") from None
    if solution_bytes != code_bytes:
        raise _StopRun("ARTIFACT_VERIFICATION_FAILED", "产物代码与本次提交不一致")
    return {
        "attempt_id": attempt_id,
        "solution.py": solution_bytes,
        "answer.json": answer_bytes,
    }


# ---------------------------------------------------------------------------
# 上下文管理
# ---------------------------------------------------------------------------
def _critical_indices(history: list[dict[str, Any]]) -> set[int]:
    critical = {0, 1}
    count = len(history)
    if count >= 1:
        critical.add(count - 1)
    if count >= 2:
        critical.add(count - 2)
    last_execute: Optional[int] = None
    last_validation_feedback: Optional[int] = None
    for index, entry in enumerate(history):
        if entry.get("role") == "assistant" and entry.get("action") == "execute":
            last_execute = index
        if entry.get("role") == "user" and entry.get("action") == "validation":
            last_validation_feedback = index
    if last_execute is not None:
        critical.add(last_execute)
        if last_execute + 1 < count:
            critical.add(last_execute + 1)
    if last_validation_feedback is not None:
        critical.add(last_validation_feedback)
    return critical


def _build_context(
    history: list[dict[str, Any]],
) -> Optional[list[dict[str, str]]]:
    """返回传给客户端的独立消息副本；超限时优先移除较早完整交互轮次。"""
    work = list(history)
    total_chars = sum(len(entry["content"]) for entry in work)
    while total_chars > MAX_CONTEXT_CHARS:
        critical = _critical_indices(work)
        droppable = [i for i in range(2, len(work)) if i not in critical]
        if not droppable:
            return None
        index = droppable[0]
        if (
            work[index].get("role") == "assistant"
            and index + 1 < len(work)
            and (index + 1) not in critical
            and work[index + 1].get("role") == "user"
        ):
            total_chars -= len(work[index]["content"]) + len(work[index + 1]["content"])
            del work[index:index + 2]
        else:
            total_chars -= len(work[index]["content"])
            del work[index]
    return [
        {"role": entry["role"], "content": entry["content"]}
        for entry in work
    ]


def _append_feedback(
    history: list[dict[str, Any]],
    message: dict[str, str],
    action: str,
) -> None:
    history.append({
        "role": "user",
        "content": message["content"],
        "kind": "feedback",
        "action": action,
    })


# ---------------------------------------------------------------------------
# 6B 结构核验报告处理与安全反馈
# ---------------------------------------------------------------------------
def _validation_outcome(
    kind: str,
    *,
    report_status: str,
    terminal_status: Optional[str] = None,
    reason: str = "",
    safe_code: Optional[str] = None,
    error_count: int = 0,
    warning_count: int = 0,
    errors_truncated: bool = False,
    warnings_truncated: bool = False,
    error_enumeration_complete: bool = False,
    error_codes: Optional[list[str]] = None,
    locations: Optional[list[str]] = None,
    review_codes: Optional[list[str]] = None,
    checks_only: bool = False,
    requires_code_repair: bool = False,
) -> dict[str, Any]:
    codes = list(error_codes or [])
    if not codes and safe_code:
        codes = [safe_code]
    return {
        "kind": kind,
        "report_status": report_status,
        "terminal_status": terminal_status,
        "reason": reason,
        "safe_code": safe_code,
        "error_count": max(0, int(error_count)),
        "warning_count": max(0, int(warning_count)),
        "errors_truncated": bool(errors_truncated),
        "warnings_truncated": bool(warnings_truncated),
        "error_enumeration_complete": bool(error_enumeration_complete),
        "error_codes": codes,
        "locations": list(locations or []),
        "review_codes": list(review_codes or []),
        "checks_only": bool(checks_only),
        "requires_code_repair": bool(requires_code_repair),
    }


def _validation_control_outcome(safe_code: str, reason: str) -> dict[str, Any]:
    return _validation_outcome(
        "control",
        report_status="VALIDATION_ERROR",
        terminal_status="VALIDATION_ERROR",
        reason=reason,
        safe_code=safe_code,
        error_enumeration_complete=False,
    )


def _nonneg_int_or_zero(value: Any) -> int:
    return value if _is_plain_int(value) and value >= 0 else 0


def _bool_or_false(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _safe_public_label(name: Any) -> Optional[str]:
    if not isinstance(name, str):
        return None
    text = name.strip()
    if not text or len(text) > 40 or _contains_sensitive_text(text):
        return None
    if any(ch in "/\\:\r\n\t\x00" or ord(ch) < 32 or ord(ch) == 127
           for ch in text):
        return None
    return text


def _public_schema_labels(public_task: Any) -> dict[str, Any]:
    labels: dict[str, Any] = {
        "top": set(),
        "tables": {},
        "summary": set(),
        "interpretation": set(),
    }
    try:
        schema = public_task["task"]["answer_schema"]
        props = schema["properties"]
        if not isinstance(props, dict):
            return labels
        for name in props:
            if _safe_public_label(name) is not None:
                labels["top"].add(name)
        tables = props.get("tables", {}).get("properties", {})
        if isinstance(tables, dict):
            for table_name, table_schema in tables.items():
                if _safe_public_label(table_name) is None \
                        or not isinstance(table_schema, dict):
                    continue
                fields: set[str] = set()
                item_props = table_schema.get("items", {}).get("properties", {})
                if isinstance(item_props, dict):
                    for field_name in item_props:
                        if _safe_public_label(field_name) is not None:
                            fields.add(field_name)
                labels["tables"][table_name] = fields
        for key in ("summary", "interpretation"):
            sub_props = props.get(key, {}).get("properties", {})
            if isinstance(sub_props, dict):
                for field_name in sub_props:
                    if _safe_public_label(field_name) is not None:
                        labels[key].add(field_name)
    except Exception:
        return {
            "top": set(), "tables": {}, "summary": set(),
            "interpretation": set(),
        }
    return labels


def _extract_safe_error_codes(errors: Any, limit: int = 5) -> list[str]:
    codes: list[str] = []
    if not isinstance(errors, list):
        return codes
    for item in errors:
        if not isinstance(item, dict):
            continue
        code = item.get("code")
        if not isinstance(code, str):
            continue
        if code not in _VALIDATION_ERROR_CODE_WHITELIST \
                or _contains_sensitive_text(code):
            continue
        if code not in codes:
            codes.append(code)
        if len(codes) >= limit:
            break
    return codes


def _extract_safe_locations(
    errors: Any, labels: dict[str, Any], limit: int = 3
) -> list[str]:
    locations: list[str] = []
    if not isinstance(errors, list):
        return locations
    table_fields = labels.get("tables", {}) if isinstance(labels, dict) else {}
    top_names = labels.get("top", set()) if isinstance(labels, dict) else set()

    def add(location: str) -> None:
        if location and location not in locations:
            locations.append(location)

    for item in errors:
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        artifact = item.get("artifact")
        if path == "/":
            if artifact in ("answer.json", "solution.py", "checks.md"):
                add(artifact + " 顶层")
            continue
        if not isinstance(path, str):
            continue
        if path == "/question_id" and "question_id" in top_names:
            add("question_id")
        elif path == "/tables":
            add("tables")
        elif path.startswith("/tables/"):
            segments = path.split("/")
            if len(segments) >= 3 and segments[2] in table_fields:
                table_name = segments[2]
                fields = table_fields[table_name]
                if len(segments) == 3:
                    add(f"tables.{table_name}")
                elif len(segments) >= 4:
                    fourth = segments[3]
                    if fourth.isdigit():
                        if len(segments) >= 5 and segments[4] in fields:
                            add(f"tables.{table_name}.{segments[4]}")
                        else:
                            add(f"tables.{table_name}[]")
                    elif fourth in fields:
                        add(f"tables.{table_name}.{fourth}")
                    else:
                        add(f"tables.{table_name}")
        elif path in ("/summary", "/interpretation"):
            add(path.lstrip("/"))
        elif path.startswith("/summary/") or path.startswith("/interpretation/"):
            segments = path.split("/")
            key = segments[1]
            if len(segments) >= 3 and segments[2] in labels.get(key, set()):
                add(f"{key}.{segments[2]}")
        if len(locations) >= limit:
            break
    return locations[:limit]


def _extract_review_codes(
    warnings: Any, summary: Any
) -> list[str]:
    codes: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, str):
            candidate = value
        elif isinstance(value, dict):
            candidate = value.get("code")
        else:
            return
        if isinstance(candidate, str) \
                and candidate in _VALIDATION_REVIEW_CODE_WHITELIST \
                and not _contains_sensitive_text(candidate) \
                and candidate not in codes:
            codes.append(candidate)

    if isinstance(warnings, list):
        for item in warnings:
            collect(item)
    if isinstance(summary, dict):
        needs = summary.get("needs_human_review")
        if isinstance(needs, list):
            for item in needs:
                collect(item)
        if not codes and warnings:
            codes.append("VALIDATION_WARNINGS_NEEDS_REVIEW")
    return codes[:12]


def _evaluate_validation_report(
    report: Any,
    expected_task_id: Optional[str],
    public_task: Any,
) -> dict[str, Any]:
    if not isinstance(report, dict):
        return _validation_control_outcome(
            "INVALID_VALIDATOR_RESULT", "结构核验器返回非字典结果，已安全终止"
        )
    for key in _VALIDATION_REPORT_KEYS:
        if key not in report:
            return _validation_control_outcome(
                "VALIDATOR_REPORT_MISSING_FIELD",
                "结构核验报告缺少必要字段，已安全终止",
            )
    task_id = report.get("task_id")
    status = report.get("status")
    ok = report.get("ok")
    errors = report.get("errors")
    warnings = report.get("warnings")
    checks = report.get("checks")
    summary = report.get("summary")
    if not isinstance(task_id, str):
        return _validation_control_outcome(
            "INVALID_VALIDATOR_TASK_ID", "结构核验报告题号字段无效，已安全终止"
        )
    if not isinstance(status, str) or status not in _VALIDATION_STATUSES:
        return _validation_control_outcome(
            "UNKNOWN_VALIDATION_STATUS", "结构核验状态未知，已安全终止"
        )
    if not isinstance(ok, bool):
        return _validation_control_outcome(
            "INVALID_VALIDATOR_RESULT", "结构核验报告 ok 字段非法，已安全终止"
        )
    if (status == "VALIDATION_PASSED") != (ok is True):
        return _validation_control_outcome(
            "VALIDATION_OK_STATUS_CONFLICT",
            "结构核验报告 ok 与 status 矛盾，已安全终止",
        )
    if not isinstance(errors, list) or not isinstance(warnings, list) \
            or not isinstance(checks, dict) or not isinstance(summary, dict):
        return _validation_control_outcome(
            "INVALID_VALIDATOR_RESULT", "结构核验报告字段类型非法，已安全终止"
        )
    if expected_task_id:
        if task_id != expected_task_id:
            return _validation_control_outcome(
                "VALIDATION_TASK_ID_MISMATCH",
                "结构核验报告题号与当前公开任务不一致，已安全终止",
            )
    elif status in ("VALIDATION_PASSED", "VALIDATION_FAILED"):
        return _validation_control_outcome(
            "VALIDATION_TASK_ID_MISMATCH",
            "结构核验报告题号无法确认，已安全终止",
        )

    labels = _public_schema_labels(public_task)
    report_codes = _extract_safe_error_codes(errors)
    locations = _extract_safe_locations(errors, labels)
    review_codes = _extract_review_codes(warnings, summary)
    summary_error_count = _nonneg_int_or_zero(summary.get("error_count"))
    summary_warning_count = _nonneg_int_or_zero(summary.get("warning_count"))
    summary_errors_truncated = _bool_or_false(summary.get("errors_truncated"))
    summary_warnings_truncated = _bool_or_false(summary.get("warnings_truncated"))
    summary_enumeration_complete = _bool_or_false(
        summary.get("error_enumeration_complete")
    )

    if status == "INVALID_PUBLIC_TASK":
        return _validation_outcome(
            "invalid_public",
            report_status=status,
            terminal_status="INVALID_PUBLIC_TASK",
            reason="公开任务未通过结构核验合同检查，已安全终止",
            error_count=summary_error_count,
            warning_count=summary_warning_count,
            errors_truncated=summary_errors_truncated,
            warnings_truncated=summary_warnings_truncated,
            error_enumeration_complete=summary_enumeration_complete,
            error_codes=report_codes or ["INVALID_PUBLIC_TASK"],
            locations=locations,
            review_codes=review_codes,
        )
    if status == "VALIDATION_ERROR":
        return _validation_outcome(
            "validation_error",
            report_status=status,
            terminal_status="VALIDATION_ERROR",
            reason="结构核验器报告内部错误，已安全终止",
            error_count=summary_error_count,
            warning_count=summary_warning_count,
            errors_truncated=summary_errors_truncated,
            warnings_truncated=summary_warnings_truncated,
            error_enumeration_complete=summary_enumeration_complete,
            error_codes=report_codes or ["VALIDATION_ERROR"],
            locations=locations,
            review_codes=review_codes,
        )

    # 顶层状态若与明确的控制端内部错误码矛盾，必须按控制端异常终止。
    for item in errors:
        if isinstance(item, dict) and item.get("code") in (
            "VALIDATION_ERROR", "INTERNAL_CONSISTENCY_ERROR", "INTERNAL_ERROR",
        ):
            return _validation_control_outcome(
                "VALIDATION_ERROR",
                "核验报告包含控制端内部错误码，已安全终止",
            )

    # VALIDATION_PASSED / VALIDATION_FAILED 需要完整且自洽的确定性证据。
    for key in (
        "error_count", "errors_returned", "warning_count", "warnings_returned",
        "schema_errors_confirmed", "table_count", "record_count",
    ):
        if not _is_plain_int(summary.get(key)) or summary.get(key) < 0:
            return _validation_control_outcome(
                "VALIDATOR_REPORT_MISSING_FIELD",
                "结构核验汇总缺少必要计数，已安全终止",
            )
    for key in (
        "errors_truncated", "warnings_truncated", "error_enumeration_complete",
    ):
        if not isinstance(summary.get(key), bool):
            return _validation_control_outcome(
                "VALIDATOR_REPORT_MISSING_FIELD",
                "结构核验汇总缺少必要状态字段，已安全终止",
            )
    for key in _VALIDATION_CHECK_KEYS:
        if key not in checks or not isinstance(checks.get(key), str):
            return _validation_control_outcome(
                "VALIDATOR_REPORT_MISSING_CHECK",
                "结构核验报告缺少必要检查状态，已安全终止",
            )
    check_results = summary.get("check_results")
    if not isinstance(check_results, dict):
        return _validation_control_outcome(
            "VALIDATOR_REPORT_MISSING_CHECK",
            "结构核验汇总缺少必要检查结果字典，已安全终止",
        )
    for item in errors:
        if not isinstance(item, dict) or not isinstance(item.get("code"), str) \
                or not item.get("code", "").strip():
            return _validation_control_outcome(
                "INVALID_ERROR_RECORD", "结构核验错误记录结构非法，已安全终止"
            )
    errors_returned = summary["errors_returned"]
    warnings_returned = summary["warnings_returned"]
    if errors_returned != len(errors):
        return _validation_control_outcome(
            "ERROR_COUNT_INCONSISTENT",
            "结构核验 errors_returned 与错误详情数量不一致，已安全终止",
        )
    if warnings_returned != len(warnings):
        return _validation_control_outcome(
            "WARNING_COUNT_INCONSISTENT",
            "结构核验 warnings_returned 与警告详情数量不一致，已安全终止",
        )
    if summary_error_count < errors_returned:
        return _validation_control_outcome(
            "ERROR_COUNT_INCONSISTENT",
            "结构核验已确认错误数小于返回错误数，已安全终止",
        )
    if summary_warning_count < warnings_returned:
        return _validation_control_outcome(
            "WARNING_COUNT_INCONSISTENT",
            "结构核验已确认警告数小于返回警告数，已安全终止",
        )
    if summary_errors_truncated != (summary_error_count > errors_returned):
        return _validation_control_outcome(
            "ERROR_COUNT_INCONSISTENT", "结构核验错误数与截断状态不一致，已安全终止"
        )
    if summary_warnings_truncated != (summary_warning_count > warnings_returned):
        return _validation_control_outcome(
            "WARNING_COUNT_INCONSISTENT",
            "结构核验警告数与截断状态不一致，已安全终止",
        )
    scope = summary.get("error_count_scope")
    expected_scope = "exact" if summary_enumeration_complete \
        else "confirmed_lower_bound"
    if not isinstance(scope, str) or scope != expected_scope:
        return _validation_control_outcome(
            "ERROR_COUNT_INCONSISTENT",
            "结构核验错误计数范围与枚举完成状态不一致，已安全终止",
        )

    if status == "VALIDATION_FAILED":
        if not errors or summary_error_count <= 0:
            return _validation_control_outcome(
                "VALIDATION_FAILURE_INCONSISTENT",
                "结构核验失败状态缺少确定性错误证据，已安全终止",
            )
        checks_only = all(
            isinstance(item, dict) and item.get("artifact") == "checks.md"
            for item in errors
        )
        return _validation_outcome(
            "failed",
            report_status=status,
            error_count=summary_error_count,
            warning_count=summary_warning_count,
            errors_truncated=summary_errors_truncated,
            warnings_truncated=summary_warnings_truncated,
            error_enumeration_complete=summary_enumeration_complete,
            error_codes=report_codes,
            locations=locations,
            review_codes=review_codes,
            checks_only=checks_only,
            requires_code_repair=not checks_only,
        )

    # VALIDATION_PASSED 的严格一致性检查。
    if errors or summary_error_count != 0 or errors_returned != 0:
        return _validation_control_outcome(
            "PASS_WITH_ERRORS", "结构核验宣称通过但存在确定性错误，已安全终止"
        )
    if summary_errors_truncated:
        return _validation_control_outcome(
            "PASS_WITH_ERRORS", "结构核验宣称通过但错误记录被截断，已安全终止"
        )
    if not summary_enumeration_complete:
        return _validation_control_outcome(
            "PASS_WITH_INCOMPLETE_ENUMERATION",
            "结构核验宣称通过但错误枚举未完成，已安全终止",
        )
    if scope != "exact":
        return _validation_control_outcome(
            "PASS_WITH_INCOMPLETE_ENUMERATION",
            "结构核验宣称通过但错误计数范围不是 exact，已安全终止",
        )
    if summary["schema_errors_confirmed"] != 0:
        return _validation_control_outcome(
            "PASS_WITH_SCHEMA_ERRORS",
            "结构核验宣称通过但已确认 Schema 错误数不为 0，已安全终止",
        )
    check_allowed_extra = {"needs_human_review"}
    for container_name, container in (
        ("checks", checks), ("check_results", check_results),
    ):
        extra_keys = set(container.keys()) - set(_VALIDATION_CHECK_KEYS) \
            - check_allowed_extra
        if extra_keys:
            return _validation_control_outcome(
                "PASS_WITH_UNKNOWN_CHECK",
                f"结构核验 {container_name} 包含未知检查项，已安全终止",
            )
        if "needs_human_review" in container \
                and not isinstance(container["needs_human_review"], bool):
            return _validation_control_outcome(
                "PASS_WITH_INVALID_CHECK_STATE",
                f"结构核验 {container_name} 复核标志类型非法，已安全终止",
            )
        for key in _VALIDATION_CHECK_KEYS:
            if key not in container:
                return _validation_control_outcome(
                    "PASS_WITH_MISSING_CHECK",
                    f"结构核验 {container_name} 缺少必要检查项，已安全终止",
                )
            value = container.get(key)
            if not isinstance(value, str) \
                    or value not in _VALIDATION_PASS_CHECK_VALUES[key]:
                return _validation_control_outcome(
                    "PASS_WITH_FAILED_CHECK",
                    "结构核验宣称通过但必要检查失败、未知或类型非法，已安全终止",
                )
    for key in _VALIDATION_CHECK_KEYS:
        if checks[key] != check_results[key]:
            return _validation_control_outcome(
                "PASS_WITH_INCONSISTENT_CHECKS",
                "结构核验 checks 与 summary.check_results 不一致，已安全终止",
            )
    return _validation_outcome(
        "passed",
        report_status=status,
        error_count=0,
        warning_count=summary_warning_count,
        errors_truncated=False,
        warnings_truncated=summary_warnings_truncated,
        error_enumeration_complete=True,
        error_codes=[],
        locations=[],
        review_codes=review_codes,
        checks_only=False,
        requires_code_repair=False,
    )


def _record_validation_outcome(
    state: _RunState,
    outcome: dict[str, Any],
    attempt_id: Any,
    call_index: int,
    elapsed_ms: int,
) -> None:
    if isinstance(attempt_id, str) and attempt_id.strip() \
            and len(attempt_id.strip()) <= 128 \
            and _STATUS_TOKEN_RE.fullmatch(attempt_id.strip()) \
            and not _contains_sensitive_text(attempt_id):
        safe_attempt_id = attempt_id.strip()
    else:
        safe_attempt_id = "UNKNOWN"
    entry = {
        "validation_index": state.validation_count,
        "attempt_id": safe_attempt_id,
        "model_call": max(0, int(call_index)),
        "status": outcome["report_status"],
        "error_count": outcome["error_count"],
        "warning_count": outcome["warning_count"],
        "errors_truncated": bool(outcome["errors_truncated"]),
        "warnings_truncated": bool(outcome["warnings_truncated"]),
        "error_enumeration_complete": bool(
            outcome["error_enumeration_complete"]
        ),
        "error_codes": list(outcome["error_codes"])[:8],
        "locations": list(outcome["locations"])[:5],
        "repair_triggered": False,
        "elapsed_ms": max(0, int(elapsed_ms)),
    }
    state.validation_history.append(entry)
    if outcome["kind"] != "passed":
        state.validation_failure_count += 1
    state.final_validation_status = outcome["report_status"]
    state.needs_review = list(outcome["review_codes"])
    _record_round(
        state,
        "validation",
        outcome["report_status"],
        validation_index=state.validation_count,
        error_count=outcome["error_count"],
        error_codes=list(outcome["error_codes"])[:5],
    )


def _build_validation_feedback_message(
    outcome: dict[str, Any], state: _RunState
) -> str:
    codes = list(outcome["error_codes"])[:5]
    locations = list(outcome["locations"])[:3]
    truncated_text = "是" if outcome["errors_truncated"] else "否"

    def compose(code_limit: int, location_limit: int) -> str:
        parts = ["答卷结构核验未通过。"]
        selected_codes = codes[:code_limit]
        if selected_codes:
            parts.append("主要错误代码：" + "、".join(selected_codes) + "。")
        selected_locations = locations[:location_limit]
        if selected_locations:
            parts.append("公开字段位置：" + "、".join(selected_locations) + "。")
        parts.append(
            f"已确认错误数 {outcome['error_count']}，是否截断：{truncated_text}。"
        )
        if outcome["checks_only"]:
            parts.append(
                "本次仅 checks.md 存在确定性结构问题，请仅重新提交修正后的"
                "完整 finish（含 checks 文本），无需重新执行代码。"
            )
        else:
            parts.append(
                "已撤销当前候选交付资格，请提交完整修订代码重新 execute，"
                "获得新的成功 attempt 后再 finish；不得重复 finish 旧答案。"
            )
        parts.append(
            f"剩余模型调用 {max(0, state.model_calls_remaining)} 次，"
            f"剩余修复机会 {max(0, state.repair_attempts_remaining)} 次。"
        )
        return "".join(parts)

    for code_limit, location_limit in ((5, 3), (3, 2), (2, 1), (1, 0), (0, 0)):
        message = compose(code_limit, location_limit)
        if len(message) <= _VALIDATION_FEEDBACK_MAX_CHARS:
            return message
    return message[: _VALIDATION_FEEDBACK_MAX_CHARS - 1] + "…"


def _enforce_structural_repair_budget(state: _RunState) -> None:
    """结构失败撤销旧候选后，持续核验完成修复所需的最低预算。"""
    if not state.structural_repair_required \
            or state.pending_success is not None:
        return
    if state.repair_attempts_remaining <= 0:
        raise _StopRun(
            "REPAIR_BUDGET_EXHAUSTED",
            "结构核验失败且修复预算已耗尽，无法重新提交代码",
        )
    if state.model_calls_remaining < 2:
        raise _StopRun(
            "MODEL_BUDGET_EXHAUSTED",
            "模型调用预算不足以完成结构修复与最终提交",
        )


def _pending_artifacts_intact(
    executor: CodeExecutor,
    state: _RunState,
    pending: dict[str, Any],
    deliverable_artifacts: dict[str, bytes],
    validation_artifacts: Any,
    expected_attempt_id: Any,
) -> bool:
    if state.pending_success is not pending:
        return False
    if not isinstance(validation_artifacts, dict):
        return False
    if set(validation_artifacts.keys()) != set(deliverable_artifacts.keys()):
        return False
    for name in ("solution.py", "answer.json", "checks.md"):
        expected = deliverable_artifacts.get(name)
        actual = validation_artifacts.get(name)
        if type(expected) is not bytes or type(actual) is not bytes \
                or actual != expected:
            return False
    if pending.get("attempt_id") != expected_attempt_id:
        return False
    try:
        raw = executor.get_artifacts(expected_attempt_id)
    except Exception:
        return False
    if not isinstance(raw, dict):
        return False
    solution_bytes = raw.get("solution.py")
    answer_bytes = raw.get("answer.json")
    if type(solution_bytes) is not bytes or type(answer_bytes) is not bytes:
        return False
    if solution_bytes != pending.get("solution.py") \
            or answer_bytes != pending.get("answer.json"):
        return False
    if solution_bytes != deliverable_artifacts["solution.py"] \
            or answer_bytes != deliverable_artifacts["answer.json"]:
        return False
    return True


# ---------------------------------------------------------------------------
# AgentHarness
# ---------------------------------------------------------------------------
class AgentHarness:
    """单题自主决策循环的可信控制层。

    典型用法::

        with manager.prepare(public_task, temporary=True) as ws:
            harness = AgentHarness(cfg, client, backend=backend)
            result = harness.run(ws)
    """

    def __init__(
        self,
        config: Any,
        llm_client: Any,
        *,
        backend: Optional[ExecutionBackend] = None,
        before_model_call: Optional[Any] = None,
    ) -> None:
        if config is None:
            raise ValueError("config 不能为空")
        max_calls = getattr(config, "max_model_calls", None)
        if not _is_plain_int(max_calls) or max_calls <= 0:
            raise ValueError("config.max_model_calls 必须为正整数")
        max_repairs = getattr(config, "max_repair_attempts", None)
        if not _is_plain_int(max_repairs) or max_repairs < 0:
            raise ValueError("config.max_repair_attempts 必须为非负整数")
        if not _is_valid_timeout(getattr(config, "code_execution_timeout", None)):
            raise ValueError("config.code_execution_timeout 必须为有限正数")
        chat = getattr(llm_client, "chat", None)
        if not callable(chat):
            raise TypeError("llm_client 必须提供可调用的 chat 方法")
        if before_model_call is not None and not callable(before_model_call):
            raise TypeError("before_model_call 必须为可调用对象或 None")
        self._config = config
        self._llm_client = llm_client
        self._backend = backend
        self._run_lock = threading.Lock()
        # 可信控制端注入的调用前检查（默认关闭，5B/6B 原有行为不变）。
        self._before_model_call = before_model_call

    def _run_before_model_call(self) -> None:
        """在真正扣减预算与发出请求之前执行控制端检查。

        合同：返回 None 表示通过；返回安全错误码字符串表示拒绝；
        其他返回值或回调异常一律安全终止，不回显原始异常正文。
        """
        callback = self._before_model_call
        if callback is None:
            return
        try:
            verdict = callback()
        except Exception:
            raise _StopRun("INTERNAL_ERROR", "控制端调用前检查异常") from None
        if verdict is None:
            return
        if isinstance(verdict, str) \
                and re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", verdict) is not None:
            raise _StopRun("INTERNAL_ERROR", "控制端调用前检查未通过")
        raise _StopRun("INTERNAL_ERROR", "控制端调用前检查返回值非法")

    def run(self, workspace: Any) -> HarnessResult:
        """在给定活动工作区上运行一次完整的自主决策循环（5B 兼容入口）。"""
        return self._run_entry(workspace, validated_mode=False)

    def run_validated(self, workspace: Any) -> HarnessResult:
        """运行自主决策循环，并在 finish 后接入 6A 结构核验与自主纠错。"""
        return self._run_entry(workspace, validated_mode=True)

    def _run_entry(
        self, workspace: Any, *, validated_mode: bool
    ) -> HarnessResult:
        started = time.monotonic()
        task_id, run_id = _extract_ids(workspace)
        state = _RunState(
            task_id=task_id,
            run_id=run_id,
            model_calls_remaining=self._config.max_model_calls,
            repair_attempts_remaining=self._config.max_repair_attempts,
            usage_accum=_new_usage_accum(),
            validation_mode=validated_mode,
        )
        if not self._run_lock.acquire(blocking=False):
            report = _make_report(
                state,
                "REENTRANT_CALL",
                "同一 Harness 实例正在运行，拒绝并发重入",
                time.monotonic() - started,
            )
            return HarnessResult(report=report, artifacts={})
        try:
            return self._run_locked(
                workspace, state, started, validated_mode=validated_mode
            )
        finally:
            self._run_lock.release()

    def _run_locked(
        self,
        workspace: Any,
        state: _RunState,
        started: float,
        *,
        validated_mode: bool = False,
    ) -> HarnessResult:
        try:
            binding = _bind_workspace(workspace, state)
            state.task_id = binding["task_id"]
            state.run_id = binding["run_id"]

            trusted_public_task: Optional[dict[str, Any]] = None
            if validated_mode:
                try:
                    trusted_public_task = copy.deepcopy(workspace.public_task)
                except Exception:
                    raise _StopRun(
                        "INVALID_PUBLIC_TASK", "公开任务快照失败，已安全终止"
                    ) from None
                if not isinstance(trusted_public_task, dict):
                    raise _StopRun(
                        "INVALID_PUBLIC_TASK", "公开任务快照无效，已安全终止"
                    )
                task_source: Any = trusted_public_task
            else:
                task_source = workspace.public_task
            try:
                task_message = build_task_message(task_source)
            except Exception:
                raise _StopRun(
                    "INVALID_PUBLIC_TASK", "公开任务消息构造失败，已安全终止"
                ) from None
            _check_backend(self._backend)

            try:
                tools = DataTools(workspace)
                executor = CodeExecutor(
                    workspace, self._config, backend=self._backend
                )
            except Exception:
                raise _StopRun(
                    "INVALID_WORKSPACE", "工具或执行器绑定工作区失败"
                ) from None

            if not _workspace_ok(workspace, binding):
                raise _StopRun("WORKSPACE_CLOSED", "工作区已关闭或身份发生变化")
            input_snapshot = _capture_inputs(workspace, binding)

            # 本轮最初捕获的可信输入快照作为唯一检查基准，不重新登记。
            runtime_checked = True

            def _verify_runtime() -> None:
                if not _workspace_ok(workspace, binding):
                    raise _StopRun(
                        "WORKSPACE_CLOSED", "工作区已关闭或身份发生变化"
                    )
                _verify_inputs_unchanged(binding, input_snapshot)
                _check_backend(self._backend)

            def _ensure_ready() -> None:
                nonlocal runtime_checked
                if not runtime_checked:
                    _verify_runtime()
                    runtime_checked = True

            system_prompt = build_system_prompt()
            if validated_mode:
                system_prompt = system_prompt + _VALIDATION_SYSTEM_NOTE
            history: list[dict[str, Any]] = [
                {"role": "system", "content": system_prompt, "kind": "system"},
                {
                    "role": "user",
                    "content": task_message["content"],
                    "kind": "task",
                },
            ]

            while True:
                if state.model_calls_remaining <= 0:
                    raise _StopRun("MODEL_BUDGET_EXHAUSTED", "模型调用预算已耗尽")
                _ensure_ready()
                # 每次模型调用前重新确认后端状态（不触发后端运行）。
                _check_backend(self._backend)
                if validated_mode:
                    _enforce_structural_repair_budget(state)

                messages = _build_context(history)
                if messages is None:
                    raise _StopRun(
                        "CONTEXT_LIMIT_EXCEEDED",
                        "无法在不截断关键内容的前提下构造合法上下文",
                    )

                # 可信控制端调用前检查：位于扣减预算与计数之前，
                # 拒绝时不会产生未发出的请求、也不会扣减预算。
                self._run_before_model_call()

                state.model_calls_remaining -= 1
                state.model_call_count += 1
                call_index = state.model_call_count
                raw_result: Any = None
                exception_type: Optional[str] = None
                try:
                    raw_result = self._llm_client.chat(messages)
                except Exception as exc:
                    exception_type = type(exc).__name__
                record = _make_request_record(call_index, raw_result, exception_type)
                state.model_requests.append(record)
                _accumulate_usage(state.usage_accum, record["usage"])
                # chat 返回并完成请求记账后立即复核工作区、输入与后端。
                runtime_checked = False
                _ensure_ready()

                if exception_type is not None:
                    _record_round(state, "model", "CLIENT_EXCEPTION")
                    raise _StopRun("MODEL_ERROR", "模型客户端调用异常")
                if not isinstance(raw_result, dict):
                    _record_round(state, "model", "INVALID_RESULT")
                    raise _StopRun("MODEL_ERROR", "模型返回结构非法")

                llm_status = record["status"]
                if raw_result.get("ok") is not True or llm_status != "success":
                    if llm_status == "output_truncated":
                        state.truncated_responses += 1
                        _record_round(state, "model", "OUTPUT_TRUNCATED")
                        if state.model_calls_remaining <= 0:
                            raise _StopRun(
                                "MODEL_BUDGET_EXHAUSTED",
                                "模型调用预算耗尽，截断响应未处理",
                            )
                        feedback = build_feedback_message({
                            "type": "parse_error",
                            "status": "OUTPUT_TRUNCATED",
                            "diagnostic": _TRUNCATED_DIAGNOSTIC,
                            "budget": _budget_payload(state),
                        })
                        _append_feedback(history, feedback, "parse_error")
                        continue
                    _record_round(state, "model", _safe_status_token(llm_status))
                    raise _StopRun(
                        "MODEL_ERROR", "模型请求失败：" + _safe_status_token(llm_status)
                    )

                content = raw_result.get("content")
                if not isinstance(content, str) or not content.strip():
                    state.decision_parse_failures += 1
                    _record_round(state, "invalid_output", "NO_DECISION_TEXT")
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，未取得合法决策",
                        )
                    feedback = build_feedback_message({
                        "type": "parse_error",
                        "status": "NO_DECISION_TEXT",
                        "diagnostic": _NO_DECISION_DIAGNOSTIC,
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "parse_error")
                    continue

                parsed = parse_decision(content)
                if not parsed["ok"]:
                    state.decision_parse_failures += 1
                    _record_round(state, "parse_error", parsed["status"])
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，未取得合法决策",
                        )
                    feedback = build_feedback_message({
                        "type": "parse_error",
                        "status": parsed["status"],
                        "diagnostic": parsed["diagnostic"],
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "parse_error")
                    continue

                decision = parsed["decision"]
                if _decision_contains_sensitive(decision):
                    state.decision_parse_failures += 1
                    _record_round(state, "parse_error", "SENSITIVE_CONTENT")
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，未取得合法决策",
                        )
                    feedback = build_feedback_message({
                        "type": "parse_error",
                        "status": "SENSITIVE_CONTENT",
                        "diagnostic": _SENSITIVE_DECISION_DIAGNOSTIC,
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "parse_error")
                    continue

                action = decision["action"]
                history.append({
                    "role": "assistant",
                    "content": _canonical_decision(decision),
                    "kind": "decision",
                    "action": action,
                })

                if action == "plan":
                    _record_round(
                        state, "plan", "RECORDED",
                        plan_steps=len(decision["plan"]),
                    )
                    feedback = build_feedback_message({
                        "type": "notice",
                        "message": (
                            "计划已记录。剩余模型调用 "
                            f"{state.model_calls_remaining} 次，剩余修复机会 "
                            f"{state.repair_attempts_remaining} 次。"
                            "请继续下一步决策。"
                        ),
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "plan")
                    continue

                if action == "tool":
                    # 工具调用前复用已完成的完整性检查，避免相邻重复读盘。
                    _ensure_ready()
                    tool_name = decision["tool_name"]
                    state.tool_call_count += 1
                    state.tool_call_counts[tool_name] = (
                        state.tool_call_counts.get(tool_name, 0) + 1
                    )
                    try:
                        tool_result = tools.call(tool_name, decision["arguments"])
                    except Exception:
                        runtime_checked = False
                        _record_round(
                            state, "tool", "INTERNAL_ERROR", tool_name=tool_name,
                            ok=False,
                        )
                        raise _StopRun("TOOL_FATAL", "工具调用发生内部异常") from None
                    runtime_checked = False
                    if not isinstance(tool_result, dict):
                        _record_round(
                            state, "tool", "INVALID_RESULT", tool_name=tool_name,
                            ok=False,
                        )
                        raise _StopRun("TOOL_FATAL", "工具返回结构异常")
                    ok = tool_result.get("ok") is True
                    error_code = None if ok else _tool_error_code(tool_result)
                    _record_round(
                        state,
                        "tool",
                        "OK" if ok else (error_code or "ERROR"),
                        tool_name=tool_name,
                        ok=ok,
                        error_code=error_code,
                    )
                    # 工具调用后立即复核；异常输入产生的反馈不发送给模型。
                    _ensure_ready()
                    if not ok and error_code not in _REPAIRABLE_TOOL_ERRORS:
                        if error_code == "WORKSPACE_CLOSED":
                            raise _StopRun(
                                "WORKSPACE_CLOSED", "工具检测到工作区已关闭"
                            )
                        if error_code in ("FILE_TAMPERED", "DATA_ERROR"):
                            raise _StopRun(
                                "INPUT_CHANGED", "工具检测到授权输入完整性异常"
                            )
                        raise _StopRun(
                            "TOOL_FATAL",
                            "工具返回严重异常：" + (error_code or "UNKNOWN"),
                        )
                    try:
                        feedback = build_feedback_message({
                            "type": "tool_result",
                            "result": tool_result,
                            "budget": _budget_payload(state),
                        })
                    except Exception:
                        raise _StopRun("TOOL_FATAL", "工具反馈构造失败") from None
                    _append_feedback(history, feedback, "tool")
                    continue

                if action == "execute":
                    _ensure_ready()
                    _check_backend(self._backend)
                    is_initial = state.execution_count == 0
                    if not is_initial and state.repair_attempts_remaining <= 0:
                        if state.pending_success is None:
                            _record_round(
                                state, "execute", "REPAIR_BUDGET_EXHAUSTED", ok=False
                            )
                            raise _StopRun(
                                "REPAIR_BUDGET_EXHAUSTED",
                                "修复预算已耗尽，无法继续执行代码",
                            )
                        _record_round(
                            state,
                            "execute",
                            "SKIPPED_REPAIR_BUDGET_EXHAUSTED",
                            ok=False,
                        )
                        feedback = build_feedback_message({
                            "type": "notice",
                            "message": (
                                "修复预算已耗尽，不能重新提交代码；"
                                "若已有成功产物请使用 finish 结束。"
                            ),
                            "budget": _budget_payload(state),
                        })
                        _append_feedback(history, feedback, "execute")
                        continue

                    # 任何新执行开始前立即撤销此前成功尝试的候选资格。
                    state.pending_success = None
                    if not is_initial:
                        state.repair_attempts_remaining -= 1
                        state.repair_count += 1
                    if state.pending_validation_repair_index is not None:
                        repair_index = state.pending_validation_repair_index
                        if 0 <= repair_index < len(state.validation_history):
                            state.validation_history[repair_index][
                                "repair_triggered"
                            ] = True
                        state.validation_repair_count += 1
                        state.pending_validation_repair_index = None
                    state.execution_count += 1

                    code = decision["code"]
                    try:
                        exec_result = executor.execute(code)
                    except Exception:
                        _record_round(
                            state, "execute", "EXECUTOR_EXCEPTION", ok=False
                        )
                        raise _StopRun("EXECUTION_FATAL", "执行器调用异常") from None
                    runtime_checked = False
                    _ensure_ready()
                    if not isinstance(exec_result, dict):
                        _record_round(
                            state, "execute", "INVALID_EXECUTION_RESULT", ok=False
                        )
                        raise _StopRun("EXECUTION_FATAL", "执行器返回结构异常")
                    exec_status = _safe_status_token(exec_result.get("status"))

                    if exec_status == "SUCCESS":
                        pending = _verify_success_artifacts(
                            executor, exec_result, code
                        )
                        state.pending_success = pending
                        state.structural_repair_required = False
                        state.latest_valid_attempt_id = pending["attempt_id"]
                        _record_round(state, "execute", "SUCCESS", ok=True)
                        try:
                            feedback = build_feedback_message({
                                "type": "execution_result",
                                "result": exec_result,
                                "budget": _budget_payload(state),
                                "_internal_submission_hint": True,
                            })
                        except Exception:
                            raise _StopRun(
                                "EXECUTION_FATAL", "执行反馈构造失败"
                            ) from None
                        _append_feedback(history, feedback, "execute")
                        continue

                    if exec_status in _REPAIRABLE_EXEC_STATUSES:
                        _record_round(state, "execute", exec_status, ok=False)
                        try:
                            feedback = build_feedback_message({
                                "type": "execution_result",
                                "result": exec_result,
                                "budget": _budget_payload(state),
                            })
                        except Exception:
                            raise _StopRun(
                                "EXECUTION_FATAL", "执行反馈构造失败"
                            ) from None
                        _append_feedback(history, feedback, "execute")
                        continue

                    _record_round(state, "execute", exec_status, ok=False)
                    if exec_status == "BACKEND_UNAVAILABLE":
                        raise _StopRun("BACKEND_UNAVAILABLE", "执行后端不可用")
                    if exec_status == "INPUT_CHANGED":
                        raise _StopRun("INPUT_CHANGED", "授权输入完整性异常")
                    if exec_status == "WORKSPACE_CLOSED":
                        raise _StopRun("WORKSPACE_CLOSED", "工作区已关闭")
                    if exec_status == "CLEANUP_FAILED":
                        raise _StopRun("CLEANUP_FAILED", "执行后端清理失败")
                    raise _StopRun(
                        "EXECUTION_FATAL",
                        "执行状态异常或基础设施失败：" + exec_status,
                    )

                # finish：仅提出结束请求，由可信控制端判定
                if state.pending_success is None:
                    _record_round(state, "finish", "REJECTED_NO_VALID_ARTIFACT")
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，尚无有效成功产物",
                        )
                    feedback = build_feedback_message({
                        "type": "notice",
                        "message": (
                            "结束请求未通过：尚无通过真实执行并核验成功的产物，"
                            "请先提交完整代码并成功执行。剩余模型调用 "
                            f"{state.model_calls_remaining} 次。"
                        ),
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "finish")
                    continue

                pending = state.pending_success
                raw_artifacts: Any = None
                try:
                    raw_artifacts = executor.get_artifacts(pending["attempt_id"])
                except Exception:
                    raw_artifacts = None
                confirmed = (
                    isinstance(raw_artifacts, dict)
                    and isinstance(raw_artifacts.get("solution.py"), bytes)
                    and isinstance(raw_artifacts.get("answer.json"), bytes)
                    and raw_artifacts["solution.py"] == pending["solution.py"]
                    and raw_artifacts["answer.json"] == pending["answer.json"]
                )
                if not confirmed:
                    state.pending_success = None
                    _record_round(
                        state, "finish", "REJECTED_ARTIFACT_NOT_CONFIRMED"
                    )
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，成功产物复核失败",
                        )
                    feedback = build_feedback_message({
                        "type": "notice",
                        "message": (
                            "结束请求未通过：成功产物复核失败，"
                            "请重新执行完整代码。剩余模型调用 "
                            f"{state.model_calls_remaining} 次。"
                        ),
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "finish")
                    continue

                try:
                    checks_bytes = decision["checks"].encode("utf-8")
                    decision["summary"].encode("utf-8")
                except UnicodeEncodeError:
                    _record_round(state, "finish", "REJECTED_INVALID_TEXT")
                    if state.model_calls_remaining <= 0:
                        raise _StopRun(
                            "MODEL_BUDGET_EXHAUSTED",
                            "模型调用预算耗尽，结束文本编码非法",
                        )
                    feedback = build_feedback_message({
                        "type": "notice",
                        "message": (
                            "结束请求未通过：summary 或 checks 文本无法编码为 UTF-8，"
                            "请修正后重新提交。剩余模型调用 "
                            f"{state.model_calls_remaining} 次。"
                        ),
                        "budget": _budget_payload(state),
                    })
                    _append_feedback(history, feedback, "finish")
                    continue

                # 最终交付前 fresh 复核工作区、输入完整性与后端状态。
                runtime_checked = False
                _ensure_ready()
                artifacts = {
                    "solution.py": pending["solution.py"],
                    "answer.json": pending["answer.json"],
                    "checks.md": checks_bytes,
                }
                if any(_bytes_contain_sensitive(data)
                       for data in artifacts.values()):
                    raise _StopRun(
                        "SENSITIVE_ARTIFACT_DETECTED", _SENSITIVE_ARTIFACT_REASON
                    )
                if not validated_mode:
                    _record_round(state, "finish", "ACCEPTED")
                    raise _StopRun(
                        "READY_FOR_VALIDATION",
                        "已通过协议检查并取得待核验答卷",
                        artifacts,
                    )

                # ---- 6B：可信公开任务快照 + 6A 结构核验 ----
                validation_started = time.monotonic()
                state.validation_count += 1
                validation_artifacts = dict(artifacts)
                expected_attempt_id = pending.get("attempt_id")
                expected_task_id: Optional[str] = None
                try:
                    task_obj = trusted_public_task.get("task") \
                        if isinstance(trusted_public_task, dict) else None
                    if isinstance(task_obj, dict):
                        candidate_id = task_obj.get("id")
                        if isinstance(candidate_id, str) and candidate_id.strip():
                            expected_task_id = candidate_id
                except Exception:
                    expected_task_id = None
                validation_exception = False
                validation_report: Any = None
                try:
                    validation_task_snapshot = copy.deepcopy(
                        trusted_public_task
                    )
                except Exception:
                    validation_exception = True
                    validation_task_snapshot = None
                if not validation_exception:
                    try:
                        validation_report = AnswerValidator().validate(
                            validation_task_snapshot, validation_artifacts
                        )
                    except Exception:
                        validation_exception = True
                elapsed_ms = max(
                    0,
                    int(round((time.monotonic() - validation_started) * 1000)),
                )
                if validation_exception:
                    outcome = _validation_control_outcome(
                        "VALIDATOR_EXCEPTION",
                        "结构核验器调用异常，已安全终止",
                    )
                else:
                    outcome = _evaluate_validation_report(
                        validation_report,
                        expected_task_id,
                        trusted_public_task,
                    )
                _record_validation_outcome(
                    state,
                    outcome,
                    pending.get("attempt_id"),
                    call_index,
                    elapsed_ms,
                )

                # 核验返回后与最终交付前：fresh 复核工作区、输入与后端。
                runtime_checked = False
                _ensure_ready()
                if not _pending_artifacts_intact(
                    executor,
                    state,
                    pending,
                    artifacts,
                    validation_artifacts,
                    expected_attempt_id,
                ):
                    state.pending_success = None
                    raise _StopRun(
                        "ARTIFACT_VERIFICATION_FAILED",
                        "核验后产物字节或尝试编号不一致，已安全终止",
                    )

                if outcome["kind"] in (
                    "control", "invalid_public", "validation_error"
                ):
                    raise _StopRun(
                        outcome["terminal_status"] or "VALIDATION_ERROR",
                        outcome["reason"],
                    )

                if outcome["kind"] == "passed":
                    runtime_checked = False
                    _ensure_ready()
                    if not _pending_artifacts_intact(
                        executor,
                        state,
                        pending,
                        artifacts,
                        validation_artifacts,
                        expected_attempt_id,
                    ):
                        state.pending_success = None
                        raise _StopRun(
                            "ARTIFACT_VERIFICATION_FAILED",
                            "交付前产物字节或尝试编号不一致，已安全终止",
                        )
                    state.pending_validation_repair_index = None
                    state.structural_repair_required = False
                    _record_round(
                        state, "finish", "ACCEPTED",
                        validation_status="VALIDATION_PASSED",
                    )
                    raise _StopRun(
                        "STRUCTURE_VALIDATED",
                        "三份产物已通过结构核验",
                        artifacts,
                    )

                if outcome["kind"] == "failed":
                    if not outcome["checks_only"]:
                        state.pending_success = None
                        state.structural_repair_required = True
                    else:
                        state.structural_repair_required = False
                    state.pending_validation_repair_index = (
                        len(state.validation_history) - 1
                    )
                    if outcome["checks_only"]:
                        if state.model_calls_remaining < 1:
                            raise _StopRun(
                                "MODEL_BUDGET_EXHAUSTED",
                                "模型调用预算不足以完成结构修复与最终提交",
                            )
                    else:
                        _enforce_structural_repair_budget(state)
                    try:
                        feedback_message = _build_validation_feedback_message(
                            outcome, state
                        )
                        feedback = build_feedback_message({
                            "type": "notice",
                            "message": feedback_message,
                            "budget": _budget_payload(state),
                        })
                    except Exception:
                        raise _StopRun(
                            "VALIDATION_ERROR",
                            "结构核验反馈构造失败，已安全终止",
                        ) from None
                    _append_feedback(history, feedback, "validation")
                    continue

                raise _StopRun(
                    "VALIDATION_ERROR",
                    "结构核验结果状态无法确认，已安全终止",
                )

        except _StopRun as stop:
            report = _make_report(
                state, stop.status, stop.reason, time.monotonic() - started
            )
            artifacts: dict[str, bytes] = {}
            if stop.status in ("READY_FOR_VALIDATION", "STRUCTURE_VALIDATED") \
                    and isinstance(stop.artifacts, dict):
                artifacts = dict(stop.artifacts)
            return HarnessResult(report=report, artifacts=artifacts)
        except Exception:
            report = _make_report(
                state,
                "INTERNAL_ERROR",
                "Harness 内部异常，已安全终止",
                time.monotonic() - started,
            )
            return HarnessResult(report=report, artifacts={})
