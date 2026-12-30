"""任务 7C：批量运行、断点恢复与实验统计。

职责边界：
- 只做批量编排：任务选择、既有状态判定、串行调度、批量总预算、断点恢复、
  批量台账与只读汇总。
- 单题运行链路完全复用 7B ``TaskRunner.run``（含运行预登记、``AgentHarness.run_validated``、
  6A 结构核验与 7A ``ExperimentRecorder`` 封存）。不复制 Harness 决策循环，
  不执行候选代码，不新增第二套单题封存或运行身份机制。
- 导入与构造不联网、不探测 Docker、不创建目录、不读写实验目录、不调用模型。
- 默认拒绝真实付费运行；只有显式 ``allow_real_run`` 或显式注入可信客户端与后端时
  才允许进入单题运行链路。

可靠性设计：
- 批量台账位于 ``experiments/_batch/<experiment>/<system>/``，独立于三份正式
  答卷目录、7A/7B 正式记录与 manifest；写入使用临时文件 + 原子替换 + 回读校验。
- 同一 (experiment, system) 范围使用独占批量锁；过期锁保留证据后接管，
  不删除未知文件、不覆盖既有正式结果。
- 每道题在调用模型前先写入"预算预留"台账；进程中断后按 7B 真实状态恢复，
  无法精确恢复时按预留上限保守计账，绝不让累计预算被重启重置。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat as stat_module
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import AgentConfig
from .recorder import RECORD_FORMAT_VERSION
from .runner import (
    EXIT_BUSY,
    EXIT_INTEGRITY,
    EXIT_OK,
    EXIT_PREFLIGHT,
    EXIT_RUN_FAILED,
    EXIT_SEAL_FAILED,
    EXIT_USAGE,
    RunOptions,
    RunnerError,
    TaskRunner,
)
from .task_loader import TaskBankError, TaskLoader, TaskNotFoundError, is_valid_task_id

__all__ = [
    "BATCH_FORMAT_VERSION",
    "BATCH_PROVENANCE",
    "BATCH_EXIT_HELP",
    "EXIT_BATCH_BUDGET",
    "BatchOptions",
    "BatchRunner",
]

# 批量台账与锁的格式版本。
BATCH_FORMAT_VERSION = "7C.1"
BATCH_PROVENANCE = "BATCH_7C_V1"
# 批量状态目录名（位于实验根目录下，独立于 submissions/records/manifests）。
BATCH_STATE_DIRNAME = "_batch"
# 批量锁心跳超时：超过该时长未更新视为上一次批量未正常结束。
BATCH_LOCK_TTL_SECONDS = 7200.0
# 台账规模上限，防止无界增长。
MAX_LEDGER_ENTRIES = 4096
MAX_LEDGER_BATCHES = 512
# 单题记录扫描上限（与 7A 有界扫描保持一致）。
MAX_RECORD_SCAN = 512
# 六项 Token 字段（与 7A/7B 保持一致，逐项独立计量）。
USAGE_FIELDS: tuple[str, ...] = (
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "prompt_cache_hit_tokens",
    "prompt_cache_miss_tokens",
    "reasoning_tokens",
)
# 批量总预算不足时的专用退出码。
EXIT_BATCH_BUDGET = 8

BATCH_EXIT_HELP: tuple[tuple[int, str], ...] = (
    (EXIT_OK, "全部选择题号均已完成或已有可信结果"),
    (EXIT_USAGE, "参数或实验条件不合法（未产生任何模型调用）"),
    (EXIT_PREFLIGHT, "运行条件不足（未产生任何模型调用）"),
    (EXIT_BUSY, "批量互斥被占用，或存在进行中/中断题号"),
    (EXIT_RUN_FAILED, "存在已保存真实失败记录的单题失败"),
    (EXIT_SEAL_FAILED, "结构核验或答卷封存失败"),
    (EXIT_INTEGRITY, "完整性、计量异常或需人工复核"),
    (EXIT_BATCH_BUDGET, "批量总模型调用预算不足，已按计划停止"),
)

_ID_TOKEN_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_SAFE_CODE_RE = re.compile(r"\A[A-Za-z0-9_\-]{1,64}\Z")
_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)bearer\s+\S+"),
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)(api[_-]?key|secret|passwd|password|token)\s*[:=]\s*\S+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"[A-Fa-f0-9]{40,}"),
)

# 任务级动作（批量调度矩阵的唯一取值集合）。
ACTION_RUN = "RUN"
ACTION_SKIP_COMMITTED = "SKIP_COMMITTED"
ACTION_SKIP_FAILED = "SKIP_FAILED"
ACTION_SKIP_BUSY = "SKIP_BUSY"
ACTION_SKIP_MANUAL = "SKIP_MANUAL"
ACTION_BUDGET_STOPPED = "BUDGET_STOPPED"

# 立即停止后续付费执行的运行结果状态。
_STOP_STATUSES = frozenset({
    "NEEDS_REVIEW", "INTERRUPTED", "SEAL_FAILED", "PREFLIGHT_FAILED",
    "CONTRACT_INVALID",
})
# 明确属于系统性模型/服务故障的请求状态（认证、余额、账户、服务不可用等）。
_SYSTEMIC_MODEL_STATUSES = frozenset({
    "authentication_error", "invalid_api_key", "missing_api_key",
    "unauthorized", "forbidden", "permission_denied",
    "insufficient_balance", "insufficient_quota", "quota_exceeded",
    "billing_error", "account_error", "account_suspended",
    "account_disabled", "payment_required",
    "rate_limited", "server_error", "service_unavailable",
    "backend_unavailable", "provider_unavailable", "model_unavailable",
    "connection_error", "network_error", "timeout", "redirect_blocked",
})
# 状态结果足以确认"未产生模型调用"的零消耗状态。
_ZERO_CALL_STATUSES = frozenset({
    "PREFLIGHT_FAILED", "CONTRACT_INVALID", "BUSY",
    "ALREADY_COMMITTED", "NOT_STARTED",
})
_ANY_IDENTITY = object()
_MISSING_IDENTITY = object()


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_stamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    parsed: Optional[datetime] = None
    for pattern in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = datetime.strptime(value, pattern)
            break
        except ValueError:
            continue
    if parsed is None:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_plain_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2,
    ).encode("utf-8") + b"\n"


def _safe_text(value: Any, limit: int = 128) -> Optional[str]:
    """稳定展示文本：拒绝控制字符与明显凭据形态。"""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > limit:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return None
    if any(pattern.search(text) is not None for pattern in _SENSITIVE_PATTERNS):
        return None
    return text


def _safe_code(value: Any) -> Optional[str]:
    if isinstance(value, str) and _SAFE_CODE_RE.fullmatch(value) is not None:
        return value
    return None


def _relative(root: Path, target: Path) -> str:
    try:
        text = os.path.relpath(str(target), str(root))
    except ValueError:
        return ""
    return text.replace(os.sep, "/")


def _reject_constant(_text: str) -> Any:
    raise ValueError("NaN/Infinity not allowed")


def _strict_loads(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_constant)


def _file_identity(path: Path) -> Optional[tuple[int, int]]:
    """返回普通非符号链接文件的 (st_dev, st_ino) 身份；否则 None。"""
    try:
        info = os.lstat(str(path))
    except OSError:
        return None
    if stat_module.S_ISLNK(info.st_mode) or not stat_module.S_ISREG(info.st_mode):
        return None
    return (info.st_dev, info.st_ino)


def _read_regular_bytes(path: Path) -> Optional[bytes]:
    try:
        info = os.lstat(str(path))
        if stat_module.S_ISLNK(info.st_mode) \
                or not stat_module.S_ISREG(info.st_mode):
            return None
        return path.read_bytes()
    except OSError:
        return None


def _read_json_file(path: Path) -> tuple[str, Any]:
    """读取严格 JSON 文件，返回 (missing | ok | invalid, payload)。"""
    try:
        if not os.path.lexists(str(path)):
            return "missing", None
        raw = _read_regular_bytes(path)
        if raw is None:
            return "invalid", None
        payload = _strict_loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeError):
        return "invalid", None
    return "ok", payload


def _unlink_owned(path: Path, identity: Optional[tuple[int, int]]) -> None:
    """仅当路径仍是本函数创建的同一文件时才清理。"""
    if identity is None:
        return
    if _file_identity(path) != identity:
        return
    try:
        os.unlink(str(path))
    except OSError:
        pass


def _restore_original(
    path: Path, old_bytes: Optional[bytes],
    expected_target_identity: Optional[tuple[int, int]],
) -> bool:
    """回读失败时仅在目标仍属于本次发布时恢复旧字节；否则保留现场。"""
    if old_bytes is None or expected_target_identity is None:
        return False
    temporary: Optional[Path] = path.with_name(
        f".{path.name}.restore.{uuid.uuid4().hex}"
    )
    identity: Optional[tuple[int, int]] = None
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(
            str(temporary),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY
            | getattr(os, "O_BINARY", 0),
            0o600,
        )
        info = os.fstat(descriptor)
        identity = (info.st_dev, info.st_ino)
        view = memoryview(old_bytes)
        offset = 0
        while offset < len(old_bytes):
            written = os.write(descriptor, view[offset:])
            if written <= 0:
                raise OSError("short restore write")
            offset += written
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        if _file_identity(temporary) != identity:
            raise OSError("restore identity")
        # 替换前核对目标仍是本函数此前发布的那一个文件；外部替换/目录/同内容
        # 不同身份一律保留现场，禁止无条件覆盖。
        if _file_identity(path) != expected_target_identity:
            raise OSError("target no longer owned")
        os.replace(str(temporary), str(path))
        temporary = None
        return True
    except (OSError, ValueError):
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary is not None:
            _unlink_owned(temporary, identity)
        return False


def _atomic_write_json(
    path: Path,
    payload: Any,
    *,
    expected_identity: Any = _ANY_IDENTITY,
) -> bool:
    """临时文件 + 完整写入/回读校验 + 原子替换；失败不破坏既有有效文件。"""
    try:
        data = _json_bytes(payload)
    except (TypeError, ValueError):
        return False
    if not path.is_absolute():
        return False
    try:
        target_exists = os.path.lexists(str(path))
    except OSError:
        return False
    target_identity: Optional[tuple[int, int]] = None
    old_bytes: Optional[bytes] = None
    if target_exists:
        target_identity = _file_identity(path)
        if target_identity is None:
            return False
        if expected_identity is _MISSING_IDENTITY:
            return False
        if expected_identity is not _ANY_IDENTITY \
                and target_identity != expected_identity:
            return False
        old_bytes = _read_regular_bytes(path)
        if old_bytes is None:
            return False
    else:
        if expected_identity is not _ANY_IDENTITY \
                and expected_identity is not _MISSING_IDENTITY:
            return False

    temporary = path.with_name(f".{path.name}.tmp.{uuid.uuid4().hex}")
    temp_identity: Optional[tuple[int, int]] = None
    try:
        with open(temporary, "xb") as handle:
            temp_stat = os.fstat(handle.fileno())
            temp_identity = (temp_stat.st_dev, temp_stat.st_ino)
            written = handle.write(data)
            if isinstance(written, bool) or not isinstance(written, int) \
                    or written != len(data):
                raise OSError("short write")
            handle.flush()
            os.fsync(handle.fileno())
        # 替换前核实：临时文件身份、字节长度、严格 JSON 回读全部一致。
        if _file_identity(temporary) != temp_identity:
            raise OSError("temp identity changed")
        raw = _read_regular_bytes(temporary)
        if raw is None or len(raw) != len(data) or raw != data:
            raise OSError("temp readback mismatch")
        if _strict_loads(raw.decode("utf-8")) != payload:
            raise ValueError("temp json mismatch")
        # 替换前再次确认目标未被同名替换。
        if target_exists:
            if _file_identity(path) != target_identity:
                raise OSError("target identity changed")
        elif os.path.lexists(str(path)):
            raise OSError("target appeared")
        os.replace(str(temporary), str(path))
        temporary = None  # type: ignore[assignment]
    except (OSError, ValueError, TypeError, UnicodeError):
        if temp_identity is not None:
            _unlink_owned(temporary, temp_identity)
        return False

    # 替换后回读：身份、严格 JSON、字节一致；失败则恢复旧原字节。
    try:
        if _file_identity(path) != temp_identity:
            raise OSError("target identity mismatch")
        raw = _read_regular_bytes(path)
        if raw is None or len(raw) != len(data) or raw != data:
            raise OSError("target readback mismatch")
        if _strict_loads(raw.decode("utf-8")) != payload:
            raise ValueError("target json mismatch")
    except (OSError, ValueError, UnicodeError):
        # 只有当目标仍是本次发布的新文件身份时才回滚或清理；
        # 外部替换（不同内容、同内容不同身份）、目录替换等保留现场。
        if _file_identity(path) == temp_identity:
            if old_bytes is not None:
                _restore_original(path, old_bytes, temp_identity)
            else:
                _unlink_owned(path, temp_identity)
        return False
    return True


def _atomic_create_json(path: Path, payload: Any) -> bool:
    """独占创建（O_EXCL 语义），用于批量锁；完整写入并回读校验。"""
    try:
        data = _json_bytes(payload)
    except (TypeError, ValueError):
        return False
    if not path.is_absolute():
        return False
    created_identity: Optional[tuple[int, int]] = None
    try:
        with open(path, "xb") as handle:
            info = os.fstat(handle.fileno())
            created_identity = (info.st_dev, info.st_ino)
            written = handle.write(data)
            if isinstance(written, bool) or not isinstance(written, int) \
                    or written != len(data):
                raise OSError("short write")
            handle.flush()
            os.fsync(handle.fileno())
        if _file_identity(path) != created_identity:
            raise OSError("lock identity changed")
        raw = _read_regular_bytes(path)
        if raw is None or len(raw) != len(data) or raw != data:
            raise OSError("lock readback mismatch")
        if _strict_loads(raw.decode("utf-8")) != payload:
            raise ValueError("lock json mismatch")
    except (OSError, ValueError, UnicodeError):
        _unlink_owned(path, created_identity)
        return False
    return True


# ---------------------------------------------------------------------------
# 批量参数
# ---------------------------------------------------------------------------
@dataclass
class BatchOptions:
    """批量运行参数（全部由可信控制端显式提供）。"""

    experiment_id: str
    system_id: str
    model: str
    task_ids: tuple[str, ...] = ()
    run_all: bool = False
    max_model_calls: int = 12
    max_repair_attempts: int = 3
    code_execution_timeout: float = 120.0
    model_timeout_seconds: float = 60.0
    max_tokens: int = 2048
    max_total_model_calls: Optional[int] = None
    allow_real_run: bool = False
    docker: Any = None
    model_version: Optional[str] = None
    code_version: Optional[str] = None

    def validated(self) -> "BatchOptions":
        """校验标识符、预算、题号选择与运行开关；不合法时抛出 RunnerError。

        单题预算与模型参数直接复用 7B ``RunOptions.validated`` 的同一套合同，
        避免出现第二套不一致的参数规则。
        """
        RunOptions(
            experiment_id=self.experiment_id,
            system_id=self.system_id,
            task_id="Q001",
            model=self.model,
            max_model_calls=self.max_model_calls,
            max_repair_attempts=self.max_repair_attempts,
            code_execution_timeout=self.code_execution_timeout,
            model_timeout_seconds=self.model_timeout_seconds,
            max_tokens=self.max_tokens,
            allow_real_run=self.allow_real_run,
            docker=self.docker,
            model_version=self.model_version,
            code_version=self.code_version,
        ).validated()
        if not isinstance(self.run_all, bool):
            raise RunnerError("INVALID_FLAG", "run_all 必须是布尔值")
        raw = self.task_ids
        if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
            raise RunnerError("INVALID_TASK_ID", "题号列表格式非法")
        selected = list(raw)
        if self.run_all and selected:
            raise RunnerError("SELECTION_CONFLICT", "全量选择与显式题号列表互斥")
        if not self.run_all and not selected:
            raise RunnerError("EMPTY_TASK_SELECTION", "必须显式指定题号列表或选择全部题目")
        seen: set[str] = set()
        for task_id in selected:
            if not is_valid_task_id(task_id):
                raise RunnerError("INVALID_TASK_ID", "题号必须为大写 Q 加三位数字")
            if task_id in seen:
                raise RunnerError("DUPLICATE_TASK_ID", "题号列表存在重复题号")
            seen.add(task_id)
        self.task_ids = tuple(selected)
        if self.max_total_model_calls is not None:
            if not _is_plain_int(self.max_total_model_calls) \
                    or self.max_total_model_calls <= 0:
                raise RunnerError("INVALID_BUDGET", "max_total_model_calls 必须为正整数")
        return self

    def run_options(self, task_id: str) -> RunOptions:
        """构造单题运行参数：与批量条件完全一致。"""
        return RunOptions(
            experiment_id=self.experiment_id,
            system_id=self.system_id,
            task_id=task_id,
            model=self.model,
            max_model_calls=self.max_model_calls,
            max_repair_attempts=self.max_repair_attempts,
            code_execution_timeout=self.code_execution_timeout,
            model_timeout_seconds=self.model_timeout_seconds,
            max_tokens=self.max_tokens,
            allow_real_run=self.allow_real_run,
            docker=self.docker,
            model_version=self.model_version,
            code_version=self.code_version,
        )


@dataclass
class _LockHandle:
    path: Path
    token: str
    identity: tuple[int, int]
    experiment_id: str
    system_id: str


class _LockLost(Exception):
    """批量互斥锁所有权丢失或被替换。"""


# ---------------------------------------------------------------------------
# 批量运行控制器
# ---------------------------------------------------------------------------
class BatchRunner:
    """批量运行、断点恢复与实验统计控制器。

    依赖均可注入：单题编排器、任务库、工作区管理器、Recorder 工厂、模型客户端
    与执行后端。注入对象视为可信控制端对象；未注入客户端与后端时必须显式
    ``allow_real_run`` 才可能进入真实付费链路。
    """

    def __init__(
        self,
        config: AgentConfig,
        *,
        runner: Optional[TaskRunner] = None,
        loader: Optional[TaskLoader] = None,
        workspace_manager: Any = None,
        recorder_factory: Any = None,
        llm_client: Any = None,
        backend: Any = None,
        state_root: Optional[Path] = None,
        injected_authorization: Optional[bool] = None,
    ) -> None:
        if not isinstance(config, AgentConfig):
            raise TypeError("config 必须是 AgentConfig 实例")
        self._config = config
        self._loader = loader
        self._loader_cache: Optional[TaskLoader] = None
        self._llm_client = llm_client
        self._backend = backend
        self._runner = runner if runner is not None else TaskRunner(
            config,
            loader=loader,
            workspace_manager=workspace_manager,
            recorder_factory=recorder_factory,
            llm_client=llm_client,
            backend=backend,
        )
        root = Path(config.experiments_root)
        self._state_root = Path(state_root) if state_root is not None \
            else root / BATCH_STATE_DIRNAME
        if not self._state_root.is_absolute():
            raise ValueError("批量状态根目录必须为绝对路径")
        if injected_authorization is None:
            injected_authorization = llm_client is not None and backend is not None
        self._injected_authorization = bool(injected_authorization)
        self._current_lock: Optional[_LockHandle] = None
        self._active_run = False
        self._ledger_identity: Any = _MISSING_IDENTITY

    # ==================================================================
    # 只读计划
    # ==================================================================
    def plan(self, options: BatchOptions) -> dict:
        """完全只读的批量计划：不创建目录、不登记、不调用模型、不启动 Docker。"""
        try:
            options = options.validated()
        except RunnerError as exc:
            return self._contract_invalid(str(exc.code), read_only=True)

        try:
            loader = self._task_loader()
            task_ids, mode = self._select_task_ids(options, loader)
            tasks_version = loader.version
        except RunnerError as exc:
            return self._contract_invalid(str(exc.code), read_only=True)
        except (TaskBankError, OSError, ValueError, TypeError):
            return self._preflight_failed(
                "TASK_BANK_UNAVAILABLE", "公开题库不可加载，未调用模型",
                read_only=True,
            )

        ledger, ledger_state = self._read_ledger(
            options.experiment_id, options.system_id
        )
        scope = self._scope(options, tasks_version)
        warnings: list[str] = []
        if ledger_state == "invalid":
            warnings.append("BATCH_LEDGER_UNTRUSTED")
        elif ledger_state == "ok":
            mismatch = _scope_mismatch(ledger.get("scope"), scope)
            if mismatch:
                warnings.append(f"BATCH_CONDITION_MISMATCH:{mismatch}")
            prior = _cumulative(ledger)
            if prior["uncertain_entries"] > 0 or prior["pending_entries"] > 0:
                warnings.append("BATCH_METERING_UNCERTAIN")
        history = self._scan_system_history(
            options.experiment_id, options.system_id
        )
        blockers = self._history_blockers(
            options, ledger, ledger_state, history
        )
        for blocker in blockers:
            if blocker not in warnings:
                warnings.append(blocker)
        condition_conflicts = self._condition_conflicts(scope, history)
        if condition_conflicts:
            warnings.append("BATCH_CONDITION_OBSERVED_MISMATCH")

        entries: list[dict] = []
        counts = {
            "not_started": 0,
            "committed_trusted": 0,
            "failed_recorded": 0,
            "busy_or_interrupted": 0,
            "needs_manual_review": 0,
        }
        for task_id in task_ids:
            inspected = (history.get("inspections") or {}).get(task_id)
            if inspected is None:
                try:
                    inspected = self._runner.inspect_task(
                        experiment_id=options.experiment_id,
                        system_id=options.system_id,
                        task_id=task_id,
                    )
                except (RunnerError, TaskBankError, OSError, ValueError,
                        KeyError, TypeError, AttributeError):
                    inspected = {
                        "status": "NEEDS_REVIEW",
                        "reason": "INSPECT_FAILED",
                        "detail": "无法确认既有状态",
                        "requires_review": True,
                    }
            action, reason, detail = _disposition(inspected)
            entries.append({
                "task_id": task_id,
                "module": self._module_of(loader, task_id),
                "status": inspected.get("status"),
                "reason": inspected.get("reason"),
                "detail": detail,
                "action": action,
                "requires_review": inspected.get("requires_review") is True,
                "accounting_complete": inspected.get("accounting_complete"),
                "submission_verified": inspected.get("submission_verified"),
                "version_verified": inspected.get("version_verified"),
            })
            if action == ACTION_RUN:
                counts["not_started"] += 1
            elif action == ACTION_SKIP_COMMITTED:
                counts["committed_trusted"] += 1
            elif action == ACTION_SKIP_FAILED:
                counts["failed_recorded"] += 1
            elif action == ACTION_SKIP_BUSY:
                counts["busy_or_interrupted"] += 1
            else:
                counts["needs_manual_review"] += 1

        new_runs = counts["not_started"]
        planned_max_calls = new_runs * options.max_model_calls
        cumulative = _cumulative(ledger) if ledger_state == "ok" else _cumulative(None)
        remaining_total = None
        if options.max_total_model_calls is not None:
            remaining_total = max(
                0, options.max_total_model_calls - cumulative["charged_model_calls"]
            )
        return {
            "status": "PLANNED",
            "read_only": True,
            "exit_code": EXIT_INTEGRITY
            if ("BATCH_LEDGER_UNTRUSTED" in warnings or blockers
                or condition_conflicts or "BATCH_CONDITION_MISMATCH" in " ".join(warnings))
            else EXIT_OK,
            "reason": None,
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "known_blockers": blockers,
            "condition_conflicts": condition_conflicts,
            "conditions": {
                "declared": dict(scope),
                "observed": history.get("observed_conditions") or {},
            },
            "selection": {
                "mode": mode,
                "count": len(task_ids),
                "task_ids": list(task_ids),
                "run_order": list(task_ids),
            },
            "scope": scope,
            "counts": counts,
            "planned_new_runs": new_runs,
            "planned_max_model_calls": planned_max_calls,
            "budget": {
                "per_task_max_model_calls": options.max_model_calls,
                "max_total_model_calls": options.max_total_model_calls,
                "confirmed_model_calls": cumulative["confirmed_model_calls"],
                "charged_model_calls": cumulative["charged_model_calls"],
                "pending_entries": cumulative["pending_entries"],
                "uncertain_entries": cumulative["uncertain_entries"],
                "remaining_total_model_calls": remaining_total,
                "planned_upper_bound_ok": (
                    remaining_total is None
                    or planned_max_calls <= remaining_total
                ),
                "note": "累计口径：同一实验与系统的批量台账已确认模型调用；"
                        "重启不清零，未确认的预留按上限保守计账",
            },
            "backend": self._backend_readiness(options),
            "ledger": {
                "state": ledger_state,
                "entry_count": cumulative["entry_count"],
                "confirmed_model_calls": cumulative["confirmed_model_calls"],
                "charged_model_calls": cumulative["charged_model_calls"],
            },
            "tasks": entries,
            "warnings": warnings,
            "requires_manual_handling": bool(blockers or condition_conflicts
                                             or "BATCH_LEDGER_UNTRUSTED" in warnings),
            "note": "只读计划：未创建目录、未登记运行、未调用模型、未启动 Docker",
        }

    # ==================================================================
    # 批量执行
    # ==================================================================
    def run(self, options: BatchOptions) -> dict:
        """串行执行一批题号；每次调用只释放本次实际取得的锁。"""
        if self._active_run:
            exp = getattr(options, "experiment_id", None)
            sys_id = getattr(options, "system_id", None)
            return {
                "status": "BATCH_BUSY",
                "exit_code": EXIT_BUSY,
                "reason": "BATCH_LOCK_ACTIVE",
                "detail": "同一 BatchRunner 实例已有运行进行中，未调用模型",
                "experiment_id": exp,
                "system_id": sys_id,
                "read_only": False,
                "lock_owner": None,
                "requires_review": False,
                "requires_manual_handling": False,
                "stop_batch": False,
                "tasks": [],
                "warnings": ["BATCH_LOCK_ACTIVE"],
            }
        self._active_run = True
        context: dict[str, Any] = {"handle": None}
        try:
            return self._run_core(options, context)
        finally:
            handle = context.get("handle")
            if handle is not None:
                self._release_lock(handle)
                if self._current_lock is handle:
                    self._current_lock = None
            self._active_run = False

    def _run_core(
        self, options: BatchOptions, context: dict[str, Any],
    ) -> dict:
        started_monotonic = time.monotonic()
        try:
            options = options.validated()
        except RunnerError as exc:
            return self._contract_invalid(str(exc.code), read_only=False)

        try:
            loader = self._task_loader()
            task_ids, mode = self._select_task_ids(options, loader)
            tasks_version = loader.version
        except RunnerError as exc:
            return self._contract_invalid(str(exc.code), read_only=False)
        except (TaskBankError, OSError, ValueError, TypeError):
            return self._preflight_failed(
                "TASK_BANK_UNAVAILABLE", "公开题库不可加载，未调用模型",
                read_only=False,
            )

        if not self._authorized(options):
            return self._preflight_failed(
                "REAL_RUN_NOT_AUTHORIZED",
                "未显式授权真实运行且未注入可信客户端与后端，已拒绝产生任何模型调用",
                read_only=False,
            )

        # 先取得独占互斥锁，再读取/验证台账与运行条件；锁前快照不得参与预算判断。
        acquired = self._acquire_lock(options)
        if acquired["state"] != "acquired":
            return {
                "status": "BATCH_BUSY",
                "exit_code": (EXIT_INTEGRITY if acquired.get("requires_manual")
                              else EXIT_BUSY),
                "reason": acquired.get("reason") or "BATCH_LOCK_ACTIVE",
                "detail": acquired.get("detail")
                or "同一实验与系统已有批量运行持有互斥锁，未调用模型",
                "experiment_id": options.experiment_id,
                "system_id": options.system_id,
                "read_only": False,
                "lock_owner": acquired.get("owner"),
                "requires_review": bool(acquired.get("requires_manual")),
                "requires_manual_handling": bool(acquired.get("requires_manual")),
                "stop_batch": False,
                "tasks": [],
                "warnings": list(acquired.get("warnings") or []),
            }
        handle: _LockHandle = acquired["handle"]
        context["handle"] = handle
        self._current_lock = handle
        self._ledger_identity: Any = _MISSING_IDENTITY
        warnings: list[str] = list(acquired.get("warnings") or [])

        batch_id = _new_batch_id()
        reports: list[dict] = []
        counters = {
            "ran": 0, "committed": 0, "failed": 0, "seal_failed": 0,
            "skipped_committed": 0, "skipped_failed": 0,
            "busy": 0, "manual": 0, "budget_stopped": 0,
        }
        session_model_calls = 0
        stop_reason: Optional[str] = None
        stop_batch = False
        requires_manual = False
        exit_code = EXIT_OK
        scope = self._scope(options, tasks_version)
        ledger: Optional[dict] = None
        lock_lost = False
        batch_registered = False

        try:
            # 取得锁后重新读取台账与条件，绝不使用锁前快照。
            ledger, ledger_state = self._read_ledger(
                options.experiment_id, options.system_id
            )
            if ledger_state == "ok":
                self._ledger_identity = _file_identity(
                    self._ledger_path(options.experiment_id, options.system_id)
                )
            if ledger_state == "invalid":
                return self._manual_result(
                    "BATCH_LEDGER_UNTRUSTED",
                    "批量台账不可解析，无法确认累计预算与实验条件，已拒绝运行",
                    read_only=False,
                )
            if ledger_state == "ok":
                mismatch = _scope_mismatch(ledger.get("scope"), scope)
                if mismatch:
                    return self._contract_invalid(
                        "BATCH_CONDITION_MISMATCH", read_only=False,
                        detail=f"批量恢复条件与既有台账不一致：{mismatch}",
                    )

            # 跨题目子集核对真实持久化记录与批量台账。
            history = self._scan_system_history(
                options.experiment_id, options.system_id
            )
            gate = self._history_gate(
                options, ledger, ledger_state, history, warnings
            )
            if gate is not None:
                return gate
            condition_conflicts = self._condition_conflicts(scope, history)
            if condition_conflicts:
                return self._condition_conflict_result(
                    options, scope, history, condition_conflicts, warnings,
                    batch_id=batch_id, task_ids=task_ids, mode=mode,
                )

            if ledger is None:
                ledger = self._new_ledger(options, scope)
                if history["has_records_or_files"]:
                    return self._manual_result(
                        "BATCH_LEDGER_MISSING_WITH_HISTORY",
                        "存在既有运行记录但批量台账缺失，无法可靠重建历史消耗"
                        "与运行条件，已拒绝新增消费并标记人工复核",
                        read_only=False, warnings=warnings,
                    )
            if ledger.get("scope") is None:
                ledger["scope"] = scope

            reconciled = self._reconcile_pending(ledger, options, history)
            if reconciled.get("error"):
                warnings.extend(reconciled["warnings"])
                return self._manual_result(
                    "BATCH_RECONCILE_CONTRADICTION",
                    "恢复候选与真实运行依据或风险证据矛盾，"
                    f"未改写原始台账并停止新增消费（{reconciled.get('detail')}）",
                    read_only=False, warnings=warnings,
                )
            if reconciled["reconciled"]:
                warnings.extend(reconciled["warnings"])
                if reconciled.get("uncertain"):
                    requires_manual = True
                ledger = reconciled["ledger"]
                saved = self._save_ledger(handle, ledger)
                if saved == "lost":
                    lock_lost = True
                    raise _LockLost()
                if saved != "ok":
                    return self._ledger_failure(options, warnings)
                post = self._ledger_history_problem(ledger, history, options)
                if post is not None:
                    return self._manual_result(
                        "BATCH_LEDGER_RECORD_MISMATCH",
                        f"批量台账与真实运行记录不一致：{post}",
                        read_only=False, warnings=warnings,
                    )

            cumulative_before = _cumulative(ledger)
            if cumulative_before["uncertain_entries"] > 0:
                warnings.append("BATCH_METERING_UNCERTAIN")
                result = self._run_result_payload(
                    options=options, status="BATCH_STOPPED",
                    exit_code=EXIT_INTEGRITY,
                    reason="BATCH_METERING_UNCERTAIN",
                    detail="既有台账存在无法确认的用量预留，已停止后续新增消费"
                           "并标记人工复核",
                    batch_id=batch_id, mode=mode, task_ids=task_ids,
                    scope=scope, counters=counters, reports=reports,
                    session_model_calls=0, started_monotonic=started_monotonic,
                    ledger=ledger, warnings=warnings,
                    requires_manual=True, stop_batch=True,
                )
                return result

            batch_record = {
                "batch_id": batch_id,
                "started_at": _utc_now(),
                "finished_at": None,
                "status": "RUNNING",
                "finalized": False,
                "task_ids": list(task_ids),
                "model_calls": 0,
                "exit_code": None,
                "stop_reason": None,
            }
            ledger.setdefault("batches", []).append(batch_record)
            batch_registered = True
            if len(ledger["batches"]) > MAX_LEDGER_BATCHES:
                return self._manual_result(
                    "BATCH_LEDGER_OVERFLOW",
                    "批量台账条目超过上限，已拒绝继续写入",
                    read_only=False, warnings=warnings,
                )
            saved = self._save_ledger(handle, ledger)
            if saved == "lost":
                lock_lost = True
                raise _LockLost()
            if saved != "ok":
                return self._ledger_failure(options, warnings)

            for task_id in task_ids:
                if not self._lock_owned(handle):
                    lock_lost = True
                    raise _LockLost()
                inspected = (history.get("inspections") or {}).get(task_id)
                if inspected is None:
                    try:
                        inspected = self._runner.inspect_task(
                            experiment_id=options.experiment_id,
                            system_id=options.system_id,
                            task_id=task_id,
                        )
                    except (RunnerError, TaskBankError, OSError, ValueError,
                            KeyError, TypeError, AttributeError):
                        reports.append(_report(
                            task_id, ACTION_SKIP_MANUAL, "NEEDS_REVIEW",
                            "INSPECT_FAILED", "无法确认既有状态，已停止批量", 0,
                        ))
                        counters["manual"] += 1
                        requires_manual = True
                        stop_reason = "BATCH_STATE_UNVERIFIABLE"
                        stop_batch = True
                        break

                action, reason, detail = _disposition(inspected)
                if action == ACTION_SKIP_COMMITTED:
                    counters["skipped_committed"] += 1
                    reports.append({
                        **_report(
                            task_id, action, "COMMITTED", reason, detail, 0,
                        ),
                        "execution_id": _inspect_execution_id(inspected),
                        "existing": True,
                    })
                    continue
                if action == ACTION_SKIP_FAILED:
                    counters["skipped_failed"] += 1
                    reports.append({
                        **_report(
                            task_id, action, "FAILED_RECORDED", reason, detail, 0,
                        ),
                        "execution_id": _inspect_execution_id(inspected),
                        "existing": True,
                    })
                    continue
                if action == ACTION_SKIP_BUSY:
                    counters["busy"] += 1
                    reports.append({
                        **_report(task_id, action, "BUSY", reason, detail, 0),
                        "execution_id": _inspect_execution_id(inspected),
                        "existing": True,
                    })
                    continue
                if action == ACTION_SKIP_MANUAL:
                    counters["manual"] += 1
                    requires_manual = True
                    reports.append({
                        **_report(task_id, action, "NEEDS_REVIEW", reason, detail, 0),
                        "execution_id": _inspect_execution_id(inspected),
                        "existing": True,
                    })
                    continue

                # ---- 新题开始前复核锁所有权、心跳与台账未被替换 ----
                if not self._heartbeat(handle):
                    lock_lost = True
                    raise _LockLost()
                if not self._ensure_ledger_identity(ledger, options):
                    stop_reason = "BATCH_LEDGER_REPLACED"
                    stop_batch = True
                    requires_manual = True
                    warnings.append("BATCH_LEDGER_REPLACED")
                    break

                # ---- 计划新运行：先做总预算检查，绝不静默降低单题预算 ----
                if options.max_total_model_calls is not None:
                    cumulative = _cumulative(ledger)
                    remaining = options.max_total_model_calls \
                        - cumulative["charged_model_calls"]
                    if remaining < options.max_model_calls:
                        counters["budget_stopped"] += 1
                        reports.append(_report(
                            task_id, ACTION_BUDGET_STOPPED, "NOT_STARTED",
                            "BATCH_TOTAL_BUDGET_EXHAUSTED",
                            "批量剩余额度不足以启动完整单题预算，已停止且未调用模型",
                            0,
                        ))
                        stop_reason = "BATCH_TOTAL_BUDGET_EXHAUSTED"
                        stop_batch = True
                        break

                # ---- 先写预算预留，再产生任何可能计费的调用 ----
                entry = {
                    "entry_id": f"entry_{uuid.uuid4().hex[:16]}",
                    "batch_id": batch_id,
                    "task_id": task_id,
                    "reserved": options.max_model_calls,
                    "actual": None,
                    "lower_bound": None,
                    "upper_bound": options.max_model_calls,
                    "budget_charge": options.max_model_calls,
                    "metering_basis": "RESERVED_PENDING",
                    "uncertain": False,
                    "status": "RESERVED",
                    "reason": None,
                    "execution_id": None,
                    "accounting_trusted": None,
                    "started_at": _utc_now(),
                    "finished_at": None,
                }
                ledger.setdefault("entries", []).append(entry)
                if len(ledger["entries"]) > MAX_LEDGER_ENTRIES:
                    return self._manual_result(
                        "BATCH_LEDGER_OVERFLOW",
                        "批量台账条目超过上限，已拒绝继续写入",
                        read_only=False, warnings=warnings,
                    )
                saved = self._save_ledger(handle, ledger)
                if saved == "lost":
                    lock_lost = True
                    raise _LockLost()
                if saved != "ok":
                    reports.append(_report(
                        task_id, ACTION_RUN, "NOT_STARTED",
                        "BATCH_LEDGER_WRITE_FAILED",
                        "预算预留无法可靠持久化，未调用模型", 0,
                    ))
                    stop_reason = "BATCH_LEDGER_WRITE_FAILED"
                    stop_batch = True
                    requires_manual = True
                    break

                launched = time.monotonic()
                unexpected = False
                interrupted = False
                try:
                    result = self._runner.run(options.run_options(task_id))
                    if not isinstance(result, dict):
                        result = {
                            "status": "INTERRUPTED",
                            "exit_code": EXIT_INTEGRITY,
                            "reason": "BATCH_RESULT_INVALID",
                            "model_calls": 0,
                            "requires_review": True,
                        }
                        unexpected = True
                except KeyboardInterrupt:
                    interrupted = True
                    result = {
                        "status": "INTERRUPTED",
                        "exit_code": EXIT_BUSY,
                        "reason": "BATCH_INTERRUPTED",
                        "model_calls": None,
                        "requires_review": True,
                    }
                except Exception:
                    unexpected = True
                    result = {
                        "status": "INTERRUPTED",
                        "exit_code": EXIT_INTEGRITY,
                        "reason": "BATCH_TASK_EXCEPTION",
                        "model_calls": 0,
                        "requires_review": True,
                        "warnings": ["BATCH_TASK_EXCEPTION"],
                    }

                if unexpected:
                    warnings.append("BATCH_TASK_EXCEPTION_UPPER_BOUND")
                _apply_result_to_entry(entry, result, options, unexpected=unexpected)
                calls = entry["actual"] if isinstance(entry["actual"], int) else 0
                if entry["uncertain"]:
                    warnings.append("BATCH_METERING_UNCERTAIN")
                if isinstance(entry["actual"], int) \
                        and entry["actual"] > options.max_model_calls:
                    warnings.append("BATCH_METERING_EXCEEDS_RESERVATION")
                    stop_reason = "BATCH_METERING_ANOMALY"
                    stop_batch = True
                    requires_manual = True
                session_model_calls += calls
                counters["ran"] += 1

                status = str(result.get("status") or "UNKNOWN")
                if status == "COMMITTED":
                    counters["committed"] += 1
                elif status == "FAILED_RECORDED":
                    counters["failed"] += 1
                elif status == "SEAL_FAILED":
                    counters["seal_failed"] += 1
                reports.append({
                    **_report(
                        task_id, ACTION_RUN, status, result.get("reason"),
                        str(result.get("detail") or ""), calls,
                        duration=round(time.monotonic() - launched, 6),
                    ),
                    "execution_id": entry["execution_id"],
                    "result_exit_code": result.get("exit_code"),
                    "requires_review": (
                        result.get("requires_review") is True
                        or entry["uncertain"] is True
                    ),
                    "accounting_trusted": entry["accounting_trusted"],
                    "actual_model_calls": entry["actual"],
                    "budget_charge": entry["budget_charge"],
                    "uncertain": entry["uncertain"],
                })

                # 写入任务结果前再次确认锁仍归本实例所有，丢失时不覆盖台账。
                if not self._lock_owned(handle):
                    lock_lost = True
                    raise _LockLost()
                saved = self._save_ledger(handle, ledger)
                if saved == "lost":
                    lock_lost = True
                    raise _LockLost()
                if saved != "ok":
                    stop_reason = "BATCH_LEDGER_WRITE_FAILED"
                    stop_batch = True
                    requires_manual = True
                    break
                if interrupted:
                    stop_reason = "BATCH_INTERRUPTED"
                    stop_batch = True
                    requires_manual = True
                    break

                # 利用可信结果与已验证记录识别系统性故障，普通失败可按规则继续。
                record = self._task_record_for_result(
                    options, task_id, entry.get("execution_id")
                )
                systemic = _systemic_stop(result, record)
                if systemic and not stop_batch:
                    stop_reason = systemic["reason"]
                    if systemic.get("warning"):
                        warnings.append(systemic["warning"])
                    stop_batch = True
                    requires_manual = True
                    break
                if entry["uncertain"] and not stop_batch:
                    stop_reason = "BATCH_METERING_UNCERTAIN"
                    stop_batch = True
                    requires_manual = True
                    break
                if stop_batch:
                    break
                if not self._heartbeat(handle):
                    lock_lost = True
                    raise _LockLost()
        except _LockLost:
            lock_lost = True
        except KeyboardInterrupt:
            stop_reason = "BATCH_INTERRUPTED"
            stop_batch = True
            requires_manual = True
        except Exception:
            # 编排层异常同样必须安全停止，并保留已写入的预算台账。
            stop_reason = "BATCH_INTERNAL_ERROR"
            stop_batch = True
            requires_manual = True
            warnings.append("BATCH_INTERNAL_ERROR")

        if lock_lost:
            warnings.append("BATCH_LOCK_LOST")
            stop_reason = "BATCH_LOCK_LOST"
            stop_batch = True
            requires_manual = True
            exit_code = EXIT_INTEGRITY
            # 锁被替换/丢失时不得写台账或覆盖其他实例状态；外层 finally 释放
            # 时也会因归属校验失败而保留对方锁文件。
            return self._run_result_payload(
                options=options, status="BATCH_STOPPED",
                exit_code=exit_code, reason=stop_reason,
                detail="批量互斥锁所有权丢失或被替换，已保守停止后续付费执行，"
                       "未覆盖台账且保留对方锁文件",
                batch_id=batch_id, mode=mode, task_ids=task_ids,
                scope=scope, counters=counters, reports=reports,
                session_model_calls=session_model_calls,
                started_monotonic=started_monotonic, ledger=ledger,
                warnings=warnings, requires_manual=True, stop_batch=True,
            )

        # ---- 收尾：仍在持有互斥锁时确定终态并写入、回读批量记录 ----
        if stop_reason == "BATCH_TOTAL_BUDGET_EXHAUSTED":
            status = "BATCH_BUDGET_STOPPED"
        elif stop_reason == "BATCH_INTERRUPTED":
            status = "BATCH_INTERRUPTED"
        elif stop_batch:
            status = "BATCH_STOPPED"
        else:
            status = "BATCH_COMPLETED"

        if counters["manual"] > 0 or requires_manual:
            exit_code = EXIT_INTEGRITY
        elif counters["seal_failed"] > 0:
            exit_code = EXIT_SEAL_FAILED
        elif counters["failed"] > 0:
            exit_code = EXIT_RUN_FAILED
        elif counters["busy"] > 0:
            exit_code = EXIT_BUSY
        else:
            exit_code = EXIT_OK
        if stop_reason == "BATCH_TOTAL_BUDGET_EXHAUSTED" and exit_code == EXIT_OK:
            exit_code = EXIT_BATCH_BUDGET

        if batch_registered and ledger is not None:
            target_record = None
            for candidate in ledger.get("batches") or []:
                if isinstance(candidate, dict) \
                        and candidate.get("batch_id") == batch_id:
                    target_record = candidate
                    break
            if target_record is None:
                warnings.append("BATCH_RECORD_MISSING")
                status = "NEEDS_REVIEW"
                exit_code = EXIT_INTEGRITY
                requires_manual = True
                stop_batch = True
            else:
                finished_at = _utc_now()
                target_record.update({
                    "finished_at": finished_at,
                    "status": status,
                    "finalized": True,
                    "model_calls": session_model_calls,
                    "exit_code": exit_code,
                    "stop_reason": stop_reason,
                    "counters": dict(counters),
                })
                ledger["updated_at"] = _utc_now()
                finalize_ok = False
                if not self._lock_owned(handle):
                    lock_lost = True
                else:
                    try:
                        saved = self._save_ledger(handle, ledger)
                        if saved == "lost":
                            lock_lost = True
                        elif saved != "ok":
                            warnings.append("BATCH_LEDGER_WRITE_FAILED")
                        else:
                            state, disk = _read_json_file(
                                self._ledger_path(
                                    options.experiment_id, options.system_id
                                )
                            )
                            disk_record = None
                            if state == "ok" and isinstance(disk, dict):
                                for candidate in disk.get("batches") or []:
                                    if isinstance(candidate, dict) \
                                            and candidate.get("batch_id") == batch_id:
                                        disk_record = candidate
                                        break
                            if isinstance(disk_record, dict) \
                                    and disk_record.get("status") == status \
                                    and disk_record.get("finalized") is True \
                                    and disk_record.get("finished_at") == finished_at \
                                    and disk_record.get("model_calls") == session_model_calls \
                                    and disk_record.get("exit_code") == exit_code \
                                    and disk_record.get("stop_reason") == stop_reason \
                                    and disk_record.get("counters") == counters:
                                finalize_ok = True
                            else:
                                warnings.append("BATCH_LEDGER_READBACK_FAILED")
                    except Exception:
                        warnings.append("BATCH_LEDGER_WRITE_FAILED")
                        finalize_ok = False
                if lock_lost:
                    warnings.append("BATCH_LOCK_LOST")
                    stop_reason = "BATCH_LOCK_LOST"
                    stop_batch = True
                    requires_manual = True
                    exit_code = EXIT_INTEGRITY
                    return self._run_result_payload(
                        options=options, status="BATCH_STOPPED",
                        exit_code=exit_code, reason=stop_reason,
                        detail="批量收尾期间互斥锁所有权丢失，未写入终态且保留对方锁文件",
                        batch_id=batch_id, mode=mode, task_ids=task_ids,
                        scope=scope, counters=counters, reports=reports,
                        session_model_calls=session_model_calls,
                        started_monotonic=started_monotonic, ledger=ledger,
                        warnings=warnings, requires_manual=True, stop_batch=True,
                    )
                if not finalize_ok:
                    if "BATCH_LEDGER_WRITE_FAILED" not in warnings \
                            and "BATCH_LEDGER_READBACK_FAILED" not in warnings:
                        warnings.append("BATCH_LEDGER_WRITE_FAILED")
                    status = "NEEDS_REVIEW"
                    stop_reason = "BATCH_LEDGER_WRITE_FAILED"
                    stop_batch = True
                    requires_manual = True
                    exit_code = EXIT_INTEGRITY

        return self._run_result_payload(
            options=options, status=status, exit_code=exit_code,
            reason=stop_reason, detail=_batch_detail(status, counters),
            batch_id=batch_id, mode=mode, task_ids=task_ids, scope=scope,
            counters=counters, reports=reports,
            session_model_calls=session_model_calls,
            started_monotonic=started_monotonic, ledger=ledger,
            warnings=warnings,
            requires_manual=requires_manual or counters["manual"] > 0,
            stop_batch=stop_batch,
        )

    def _run_result_payload(
        self, *, options: BatchOptions, status: str, exit_code: int,
        reason: Optional[str], detail: str, batch_id: str, mode: str,
        task_ids: list[str], scope: dict, counters: dict,
        reports: list[dict], session_model_calls: int,
        started_monotonic: float, ledger: Optional[dict], warnings: list[str],
        requires_manual: bool, stop_batch: bool,
    ) -> dict:
        cumulative = _cumulative(ledger)
        remaining = None
        if options.max_total_model_calls is not None:
            remaining = max(
                0,
                options.max_total_model_calls - cumulative["charged_model_calls"],
            )
        return {
            "status": status,
            "exit_code": exit_code,
            "reason": reason,
            "detail": detail,
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "batch_id": batch_id,
            "read_only": False,
            "selection": {
                "mode": mode,
                "count": len(task_ids),
                "task_ids": list(task_ids),
                "run_order": list(task_ids),
            },
            "scope": scope,
            "backend": self._backend_readiness(options),
            "counts": counters,
            "session": {
                "model_calls": session_model_calls,
                "elapsed_seconds": round(
                    time.monotonic() - started_monotonic, 6
                ),
            },
            "budget": {
                "per_task_max_model_calls": options.max_model_calls,
                "max_total_model_calls": options.max_total_model_calls,
                "confirmed_model_calls": cumulative["confirmed_model_calls"],
                "charged_model_calls": cumulative["charged_model_calls"],
                "uncertain_entries": cumulative["uncertain_entries"],
                "pending_entries": cumulative["pending_entries"],
                "remaining_total_model_calls": remaining,
                "stopped_by_budget": reason == "BATCH_TOTAL_BUDGET_EXHAUSTED",
                "note": "累计口径：同一实验与系统的批量台账；可信实际值按实际计，"
                        "未知/中断按预留上限保守计账，重启不清零",
            },
            "ledger": {
                "state": "ok",
                "path": _relative(
                    Path(self._config.experiments_root),
                    self._ledger_path(
                        options.experiment_id, options.system_id
                    ),
                ),
                "entry_count": cumulative["entry_count"],
                "batch_count": len((ledger or {}).get("batches") or []),
            },
            "lock": {
                "acquired": True,
                "released": "BATCH_LOCK_LOST" not in warnings,
                "lost": "BATCH_LOCK_LOST" in warnings,
            },
            "tasks": reports,
            "warnings": warnings,
            "requires_review": requires_manual,
            "requires_manual_handling": requires_manual,
            "stop_batch": stop_batch,
            "note": "COMMITTED/STRUCTURE_VALIDATED 仅表示结构与封存通过，不代表金融答案正确",
        }

    # ==================================================================
    # 只读汇总
    # ==================================================================
    def summary(
        self,
        experiment_id: str,
        system_id: str,
        *,
        task_ids: Optional[tuple[str, ...]] = None,
        batch_id: Optional[str] = None,
    ) -> dict:
        """完全只读汇总：不调用模型、不执行代码、不启动 Docker、不写文件。"""
        for label, value in (("experiment_id", experiment_id),
                             ("system_id", system_id)):
            if not isinstance(value, str) \
                    or _ID_TOKEN_RE.fullmatch(value) is None:
                return self._contract_invalid("INVALID_IDENTIFIER", read_only=True)
        if batch_id is not None:
            if not isinstance(batch_id, str) or not batch_id \
                    or len(batch_id) > 128 \
                    or _ID_TOKEN_RE.fullmatch(batch_id) is None:
                return self._contract_invalid("INVALID_BATCH_ID", read_only=True)
        try:
            loader = self._task_loader()
            if task_ids is None:
                selected = list(loader.get_task_ids())
                mode = "all"
            else:
                selected = list(task_ids)
                mode = "task_ids"
                if not selected:
                    return self._contract_invalid(
                        "EMPTY_TASK_SELECTION", read_only=True
                    )
                seen: set[str] = set()
                for task_id in selected:
                    if not is_valid_task_id(task_id):
                        return self._contract_invalid(
                            "INVALID_TASK_ID", read_only=True
                        )
                    if task_id in seen:
                        return self._contract_invalid(
                            "DUPLICATE_TASK_ID", read_only=True
                        )
                    seen.add(task_id)
                bank = set(loader.get_task_ids())
                if any(task_id not in bank for task_id in selected):
                    return self._contract_invalid(
                        "TASK_NOT_IN_BANK", read_only=True
                    )
            tasks_version = loader.version
        except (TaskBankError, OSError, ValueError, TypeError):
            return self._preflight_failed(
                "TASK_BANK_UNAVAILABLE", "公开题库不可加载", read_only=True
            )

        ledger, ledger_state = self._read_ledger(experiment_id, system_id)
        incomplete_reasons: list[str] = []
        counts: dict[str, Any] = {
            "selected": len(selected),
            "not_started": 0,
            "newly_completed": None,
            "existing_trusted_completed": 0,
            "completed_trusted_total": 0,
            "failed_recorded": 0,
            "busy_or_interrupted": 0,
            "needs_manual_review": 0,
            "untrusted_or_incomplete": 0,
        }
        status_distribution: dict[str, int] = {}
        reason_distribution: dict[str, int] = {}
        modules: dict[str, dict] = {}
        metering = {
            "executions": 0,
            "model_calls": 0,
            "tool_calls": 0,
            "tool_call_counts": {},
            "execution_count": 0,
            "repair_count": 0,
            "validation": {
                "validation_count": 0,
                "validation_failure_count": 0,
                "validation_repair_count": 0,
            },
            "elapsed_seconds": {"sum": 0.0, "known_count": 0, "missing_count": 0},
            "tokens": {
                name: {"sum": 0, "known_count": 0, "missing_count": 0}
                for name in USAGE_FIELDS
            },
        }
        # 收集每题的扫描/校验结果，再按全局 execution_id 去重与冲突判定。
        task_infos: dict[str, dict] = {}
        valid_candidates: list[tuple[str, str, dict]] = []
        untrusted_details: list[dict] = []
        conflict_count = 0
        untrusted_record_count = 0

        for order, task_id in enumerate(selected):
            module = self._module_of(loader, task_id)
            bucket = modules.setdefault(
                module, {"total": 0, "completed": 0, "failed": 0, "other": 0}
            )
            bucket["total"] += 1
            try:
                inspected = self._runner.inspect_task(
                    experiment_id=experiment_id,
                    system_id=system_id,
                    task_id=task_id,
                )
            except (RunnerError, TaskBankError, OSError, ValueError, KeyError,
                    TypeError, AttributeError):
                inspected = {
                    "status": "NEEDS_REVIEW",
                    "reason": "INSPECT_FAILED",
                    "requires_review": True,
                    "accounting_complete": False,
                    "inspect": {"record_scan_status": "unreadable",
                                "record_count": 0},
                }
            status = str(inspected.get("status") or "NEEDS_REVIEW")
            reason = inspected.get("reason")
            status_distribution[status] = status_distribution.get(status, 0) + 1
            key = str(reason or "NONE")
            reason_distribution[key] = reason_distribution.get(key, 0) + 1

            scan = self._scan_task_records_detailed(
                experiment_id, system_id, task_id
            )
            inspect_block = inspected.get("inspect") or {}
            inspect_scan = inspect_block.get("record_scan_status") or "unreadable"
            expected_count = inspect_block.get("record_count")
            task_problems: list[str] = []
            if inspect_scan not in ("ok", "empty"):
                task_problems.append(f"RECORDS_{inspect_scan}")
            if scan["status"] not in ("ok", "empty"):
                for code in scan["problems"]:
                    task_problems.append(str(code))
            if _is_plain_int(expected_count) \
                    and expected_count != len(scan["entries"]):
                task_problems.append("RECORD_COUNT_MISMATCH")

            valid_for_task: list[dict] = []
            for item in scan["entries"]:
                filename = item["filename"]
                record = item["record"]
                problems = _record_problems(
                    record, filename=filename,
                    experiment_id=experiment_id,
                    system_id=system_id,
                    task_id=task_id,
                )
                if problems:
                    untrusted_record_count += 1
                    for code in problems:
                        task_problems.append(str(code))
                    untrusted_details.append({
                        "task_id": task_id,
                        "record_file": f"records/{system_id}/{task_id}/{filename}",
                        "problems": sorted(set(str(code) for code in problems)),
                    })
                    continue
                valid_for_task.append(record)
                valid_candidates.append((task_id, filename, record))

            untrusted = bool(task_problems)
            if untrusted:
                incomplete_reasons.extend(
                    f"{task_id}:{code}" for code in sorted(set(task_problems))
                )
            task_infos[task_id] = {
                "order": order,
                "task_id": task_id,
                "module": module,
                "status": status,
                "reason": reason,
                "inspected": inspected,
                "scan": scan,
                "inspect_scan": inspect_scan,
                "untrusted": untrusted,
                "task_problems": sorted(set(task_problems)),
                "executions": [],
                "untrusted_records": len(scan["entries"]) - len(valid_for_task),
            }

        # 全局 execution_id 分组：同身份冲突不得任选一条，跨题重复也不得漏/重。
        grouped: dict[str, list[tuple[str, str, dict]]] = {}
        for task_id, filename, record in valid_candidates:
            grouped.setdefault(record["execution_id"], []).append(
                (task_id, filename, record)
            )
        trusted_records: dict[str, tuple[str, dict]] = {}
        for execution, items in grouped.items():
            tasks_in_group = {item[0] for item in items}
            if len(tasks_in_group) > 1:
                conflict_count += 1
                for task_id in tasks_in_group:
                    info = task_infos[task_id]
                    info["untrusted"] = True
                    info["task_problems"].append("RECORD_EXECUTION_CROSS_TASK")
                    incomplete_reasons.append(
                        f"{task_id}:RECORD_EXECUTION_CROSS_TASK"
                    )
                untrusted_details.append({
                    "task_id": ",".join(sorted(tasks_in_group)),
                    "record_file": None,
                    "problems": ["RECORD_EXECUTION_CROSS_TASK"],
                })
                continue
            first = items[0][2]
            if any(not _record_same_content(first, other[2])
                   for other in items[1:]):
                conflict_count += 1
                task_id = items[0][0]
                info = task_infos[task_id]
                info["untrusted"] = True
                info["task_problems"].append("RECORD_EXECUTION_CONFLICT")
                incomplete_reasons.append(
                    f"{task_id}:RECORD_EXECUTION_CONFLICT"
                )
                untrusted_details.append({
                    "task_id": task_id,
                    "record_file": f"records/{system_id}/{task_id}/"
                                   f"{items[0][1]}",
                    "problems": ["RECORD_EXECUTION_CONFLICT"],
                })
                continue
            trusted_records[execution] = (items[0][0], first)

        # 只聚合通过校验且无冲突的可信记录。
        task_models: dict[str, int] = {}
        metered_executions: set[str] = set()
        joint_detail_available = True
        joint_known = 0
        joint_total_calls = 0
        for execution, pair in trusted_records.items():
            task_id, record = pair
            metered_executions.add(execution)
            counters = record.get("counters") or {}
            model_calls = counters.get("model_calls", 0)
            task_models[task_id] = task_models.get(task_id, 0) + model_calls
            info = task_infos.get(task_id)
            if info is not None:
                info["executions"].append(execution)
            metering["executions"] += 1
            metering["model_calls"] += model_calls
            metering["tool_calls"] += counters.get("tool_calls", 0)
            metering["execution_count"] += counters.get("execution_count", 0)
            metering["repair_count"] += counters.get("repair_count", 0)
            for name, value in (counters.get("tool_call_counts") or {}).items():
                metering["tool_call_counts"][name] = \
                    metering["tool_call_counts"].get(name, 0) + value
            validation = record.get("validation") or {}
            for name in ("validation_count", "validation_failure_count",
                         "validation_repair_count"):
                value = validation.get(name)
                if _is_plain_int(value) and value >= 0:
                    metering["validation"][name] += value
            elapsed = record.get("elapsed_seconds")
            if _is_plain_number(elapsed) and float(elapsed) >= 0:
                metering["elapsed_seconds"]["sum"] += float(elapsed)
                metering["elapsed_seconds"]["known_count"] += 1
            else:
                metering["elapsed_seconds"]["missing_count"] += 1
            fields = (record.get("usage") or {}).get("fields")
            if not isinstance(fields, dict):
                joint_detail_available = False
                fields = {}
            for name in USAGE_FIELDS:
                item = fields.get(name)
                if not isinstance(item, dict):
                    joint_detail_available = False
                    continue
                known = item.get("known_count")
                missing = item.get("missing_count")
                total = item.get("sum")
                if not _is_plain_int(known) or known < 0 \
                        or not _is_plain_int(missing) or missing < 0:
                    joint_detail_available = False
                    continue
                metering["tokens"][name]["known_count"] += known
                metering["tokens"][name]["missing_count"] += missing
                if known > 0 and _is_plain_int(total) and total >= 0:
                    metering["tokens"][name]["sum"] += total
            requests = record.get("model_requests")
            joint_total_calls += model_calls
            if isinstance(requests, list) and len(requests) == model_calls:
                for entry in requests:
                    usage = entry.get("usage") if isinstance(entry, dict) else None
                    if isinstance(usage, dict) and all(
                        _is_plain_int(usage.get(name))
                        and usage.get(name) >= 0 for name in USAGE_FIELDS
                    ):
                        joint_known += 1
            else:
                joint_detail_available = False

        # 任务级计数、模块统计与新完成口径。
        batch_entries: list[dict] = []
        batch_record: Optional[dict] = None
        batch_scope = {
            "requested_batch_id": batch_id,
            "trusted": False,
            "newly_completed_known": False,
            "note": "",
        }
        if batch_id is None:
            batch_scope["note"] = (
                "未提供明确 batch_id：无法确定本轮/该批次新增完成量，"
                "newly_completed 标记为未知；existing_trusted_completed 为"
                "当前选择范围内的历史/累计可信完成数"
            )
        elif ledger_state != "ok" or ledger is None:
            batch_scope["note"] = (
                "批量台账缺失或不可信，无法确定该批次新增完成量"
            )
        else:
            full_trusted_records = trusted_records
            scope_extra_problems: list[str] = []
            raw_batches = [
                item for item in (ledger.get("batches") or [])
                if isinstance(item, dict)
                and item.get("batch_id") == batch_id
            ]
            if len(raw_batches) == 1:
                scope_tasks: set[str] = set()
                raw_tasks = raw_batches[0].get("task_ids")
                if isinstance(raw_tasks, list):
                    scope_tasks.update(
                        item for item in raw_tasks if is_valid_task_id(item)
                    )
                for entry in ledger.get("entries") or []:
                    if isinstance(entry, dict) \
                            and entry.get("batch_id") == batch_id \
                            and is_valid_task_id(entry.get("task_id")):
                        scope_tasks.add(entry["task_id"])
                missing_scope_tasks = scope_tasks - set(selected)
                if missing_scope_tasks:
                    full_trusted_records, scope_extra_problems = \
                        self._extra_trusted_records(
                            experiment_id, system_id,
                            missing_scope_tasks, trusted_records,
                        )
            batch_record, batch_entries, scope_problems = \
                self._validate_batch_scope(
                    ledger, batch_id, full_trusted_records,
                    scope_extra_problems,
                )
            if scope_problems == ["BATCH_ID_MISSING"]:
                batch_scope["note"] = "指定的 batch_id 不存在于可信批量台账中"
            elif scope_problems:
                batch_scope["review_required"] = True
                batch_scope["problems"] = scope_problems
                batch_scope["note"] = (
                    "批次终态、条目归属、时间、计数或实际执行身份存在矛盾，"
                    "新增完成量未知并需人工复核；独立可信的累计消耗仍保留"
                )
                for code in scope_problems:
                    incomplete_reasons.append(f"BATCH_SCOPE:{code}")
            else:
                assert batch_record is not None
                batch_scope["trusted"] = True
                batch_scope["newly_completed_known"] = True
                batch_scope["batch_status"] = _safe_code(
                    batch_record.get("status")
                )
                batch_scope["started_at"] = (
                    batch_record.get("started_at")
                    if isinstance(batch_record.get("started_at"), str)
                    else None
                )
                batch_scope["finished_at"] = (
                    batch_record.get("finished_at")
                    if isinstance(batch_record.get("finished_at"), str)
                    else None
                )
                batch_scope["note"] = (
                    "依据该批次在可信批量台账中的 COMMITTED 条目与正式记录"
                    "交叉确定新增完成量"
                )

        # 声明条件与可信记录观察值交叉核对（仅披露可证实矛盾）。
        observed_conditions = _observed_conditions(
            [pair[1] for pair in trusted_records.values()]
        )
        declared_scope = ledger.get("scope") \
            if ledger_state == "ok" and isinstance(ledger, dict) else None
        condition_conflicts = _condition_conflicts(
            declared_scope, observed_conditions
        ) if declared_scope is not None else []
        if condition_conflicts:
            incomplete_reasons.append("CONDITION_DECLARED_OBSERVED_MISMATCH")
            batch_scope["condition_conflict"] = True

        # 复用跨子集风险判断：存在运行开始/中断登记等可能已消费依据而
        # 无法核实用量时明确标为不完整，不把仅有 start 推算成精确次数。
        risk_history = self._scan_system_history(experiment_id, system_id)
        risk_by_task = {
            item.get("task_id"): item
            for item in (risk_history.get("risk_tasks") or [])
            if isinstance(item, dict)
        }
        risk_artifacts = risk_history.get("artifacts") or {}
        unverifiable_metering_tasks: list[str] = []
        for task_id in selected:
            risk = risk_by_task.get(task_id)
            if not isinstance(risk, dict):
                continue
            codes = set(risk.get("codes") or [])
            artifact = risk_artifacts.get(task_id) \
                if isinstance(risk_artifacts, dict) else None
            artifact = artifact if isinstance(artifact, dict) else {}
            observed = risk.get("observed_executions") or \
                artifact.get("observed_executions") or []
            execution_evidence = bool(observed) \
                or bool(artifact.get("start_files")) \
                or bool(artifact.get("evidence_files"))
            output_evidence = bool(artifact.get("manifest_present")) \
                or bool(artifact.get("submission_present"))
            if "UNACCOUNTED_RUN_EXECUTION" in codes \
                    or execution_evidence \
                    or ("UNRECONCILED_EVIDENCE" in codes and output_evidence):
                unverifiable_metering_tasks.append(task_id)
                info = task_infos[task_id]
                info["metering_unverifiable"] = True
                info["risk_codes"] = sorted(codes)
                incomplete_reasons.append(
                    f"{task_id}:METERING_UNVERIFIABLE"
                )

        # 合并选中范围内的台账不确定/未绑定依据：运行目录缺失时仍能按题
        # 标明用量不可核实，同时保留其他题独立可信计量，不把预留值当调用。
        ledger_unverifiable_codes: dict[str, set[str]] = {}
        if ledger_state == "ok" and isinstance(ledger, dict):
            selected_set = set(selected)
            for entry in ledger.get("entries") or []:
                if not isinstance(entry, dict):
                    continue
                task_id = entry.get("task_id")
                if task_id not in selected_set:
                    continue
                actual = entry.get("actual")
                execution = entry.get("execution_id")
                trusted_execution = isinstance(execution, str) \
                    and execution in metered_executions
                codes: set[str] = set()
                if entry.get("uncertain") is True:
                    if not (trusted_execution and _is_plain_int(actual)):
                        codes.add("LEDGER_UNCERTAIN_ENTRY")
                elif actual is None:
                    codes.add("LEDGER_ACTUAL_UNKNOWN")
                elif _is_plain_int(actual) and actual > 0:
                    if not trusted_execution:
                        codes.add("LEDGER_UNRECORDED_CALLS")
                if codes:
                    ledger_unverifiable_codes.setdefault(
                        task_id, set()
                    ).update(codes)
        for task_id, codes in ledger_unverifiable_codes.items():
            info = task_infos[task_id]
            info["metering_unverifiable"] = True
            combined = set(info.get("risk_codes") or [])
            combined.update(codes)
            info["risk_codes"] = sorted(combined)
            if task_id not in unverifiable_metering_tasks:
                unverifiable_metering_tasks.append(task_id)
            incomplete_reasons.append(f"{task_id}:METERING_UNVERIFIABLE")

        completed_total = 0
        newly_completed = None
        if batch_scope["trusted"]:
            newly_completed = 0
        task_rows: list[dict] = []
        for task_id in selected:
            info = task_infos[task_id]
            inspected = info["inspected"]
            status = info["status"]
            reason = info["reason"]
            bucket = modules[info["module"]]
            untrusted = info["untrusted"]
            if status == "NOT_STARTED":
                counts["not_started"] += 1
            if status == "FAILED_RECORDED":
                counts["failed_recorded"] += 1
                bucket["failed"] += 1
            elif status in ("BUSY", "INTERRUPTED"):
                counts["busy_or_interrupted"] += 1
                bucket["other"] += 1
            elif status == "NEEDS_REVIEW":
                counts["needs_manual_review"] += 1
                bucket["other"] += 1
            elif status == "COMMITTED":
                if inspected.get("requires_review") is True:
                    counts["needs_manual_review"] += 1
                    bucket["other"] += 1
                else:
                    completed_total += 1
                    bucket["completed"] += 1
            else:
                bucket["other"] += 1
            metering_unverifiable = info.get("metering_unverifiable") is True
            if untrusted or metering_unverifiable:
                counts["untrusted_or_incomplete"] += 1

            newly_flag = False
            if batch_scope["trusted"] and status == "COMMITTED" \
                    and inspected.get("requires_review") is not True \
                    and not untrusted:
                for entry in batch_entries:
                    if entry.get("task_id") != task_id:
                        continue
                    if entry.get("status") != "COMMITTED":
                        continue
                    execution = entry.get("execution_id")
                    if isinstance(execution, str) \
                            and execution in info["executions"]:
                        newly_flag = True
                        break
                if newly_flag:
                    newly_completed += 1

            scan = info["scan"]
            task_rows.append({
                "task_id": task_id,
                "module": info["module"],
                "status": status,
                "reason": reason,
                "requires_review": inspected.get("requires_review") is True,
                "accounting_complete": inspected.get("accounting_complete"),
                "submission_verified": inspected.get("submission_verified"),
                "version_verified": inspected.get("version_verified"),
                "record_count": len(scan["entries"]),
                "records_scan_status": info["inspect_scan"],
                "executions": list(info["executions"]),
                "execution_count_measured": len(info["executions"]),
                "model_calls": None if metering_unverifiable
                else task_models.get(task_id, 0),
                "metering_verifiable": not metering_unverifiable,
                "metering_unverifiable": metering_unverifiable,
                "risk_codes": list(info.get("risk_codes") or []),
                "record_paths": [
                    f"records/{system_id}/{task_id}/{item['filename']}"
                    for item in scan["entries"]
                ],
                "manifest_path": (
                    f"manifests/{system_id}/{task_id}.json"
                    if (inspected.get("inspect") or {}).get("has_manifest")
                    else None
                ),
                "metering_untrusted": untrusted,
                "untrusted_records": info["untrusted_records"],
                "newly_completed": newly_flag,
            })

        counts["completed_trusted_total"] = completed_total
        counts["newly_completed"] = newly_completed
        counts["newly_completed_known"] = bool(
            batch_scope["newly_completed_known"]
        )
        if batch_scope["trusted"] and newly_completed is not None:
            counts["existing_trusted_completed"] = max(
                0, completed_total - newly_completed
            )
        else:
            counts["existing_trusted_completed"] = completed_total

        # 汇总 Token：全部未知时 sum 为 null，真实 0 保留为 0。
        tokens: dict[str, dict] = {}
        for name in USAGE_FIELDS:
            item = metering["tokens"][name]
            known = item["known_count"]
            missing = item["missing_count"]
            denominator = known + missing
            tokens[name] = {
                "sum": item["sum"] if known > 0 else None,
                "known_count": known,
                "missing_count": missing,
                "coverage": round(known / denominator, 6) if denominator else None,
            }
        elapsed = metering["elapsed_seconds"]
        elapsed_denominator = elapsed["known_count"] + elapsed["missing_count"]
        elapsed_summary = {
            "sum": round(elapsed["sum"], 6) if elapsed["known_count"] else None,
            "known_count": elapsed["known_count"],
            "missing_count": elapsed["missing_count"],
            "coverage": round(elapsed["known_count"] / elapsed_denominator, 6)
            if elapsed_denominator else None,
        }
        total_field = tokens["total_tokens"]
        total_tokens_total = total_field["known_count"] \
            + total_field["missing_count"]
        token_coverage = {
            "total_tokens": {
                "known_count": total_field["known_count"],
                "missing_count": total_field["missing_count"],
                "total_count": total_tokens_total,
                "coverage": total_field["coverage"],
                "basis": "record_usage_fields",
            },
            "all_six_fields": (
                {
                    "known_count": joint_known,
                    "missing_count": joint_total_calls - joint_known,
                    "total_count": joint_total_calls,
                    "coverage": round(joint_known / joint_total_calls, 6)
                    if joint_total_calls else None,
                    "basis": "record_model_requests",
                }
                if joint_detail_available
                else {
                    "known_count": None,
                    "missing_count": None,
                    "total_count": joint_total_calls,
                    "coverage": None,
                    "basis": "request_detail_unavailable",
                    "note": "存在截断或缺失请求明细，无法精确计算六字段同时覆盖率，"
                            "不得由边际已知数量猜测交集",
                }
            ),
        }

        # 不可信记录不得污染主统计，但保留统计缺口与不可信明细。
        metering_view = {
            "executions": metering["executions"],
            "model_calls": metering["model_calls"],
            "tool_calls": metering["tool_calls"],
            "tool_call_counts": metering["tool_call_counts"],
            "execution_count": metering["execution_count"],
            "repair_count": metering["repair_count"],
            "validation": metering["validation"],
            "elapsed_seconds": elapsed_summary,
            "tokens": tokens,
            "token_coverage": token_coverage,
            "untrusted_records": untrusted_record_count,
            "execution_conflicts": conflict_count,
            "unverifiable_tasks": sorted(unverifiable_metering_tasks),
            "cost": {
                "estimated_total": None,
                "currency": None,
                "pricing_basis": None,
                "note": "本轮无可信价格或真实账单，费用保持 null",
            },
            "notes": [
                "model_calls 为模型调用次数，不等于 HTTP 请求次数",
                "缓存 Token 已包含于输入，推理 Token 已包含于输出，不重复相加",
                "同一 execution_id 只计量一次；不同运行身份分别计量",
                "主统计仅聚合通过完整性、计量与一致性核验的可信记录；"
                "不可信记录单独列示且不参与求和",
                "六字段同时覆盖率仅在可信请求明细完整时计算，否则为未知",
            ],
        }

        statistics_complete = not incomplete_reasons \
            and counts["untrusted_or_incomplete"] == 0
        cumulative = _cumulative(ledger) if ledger_state == "ok" else _cumulative(None)
        if ledger_state == "invalid":
            statistics_complete = False
            incomplete_reasons.append("BATCH_LEDGER_UNTRUSTED")

        # 台账记录了真实调用但缺少对应正式记录（如封存失败/中断）时不得静默忽略。
        unrecorded = 0
        unrecorded_tasks: list[str] = []
        uncertain_entries = 0
        if ledger_state == "ok":
            selected_set = set(selected)
            for entry in ledger.get("entries") or []:
                if not isinstance(entry, dict) \
                        or entry.get("task_id") not in selected_set:
                    continue
                if entry.get("uncertain") is True:
                    uncertain_entries += 1
                    continue
                actual = entry.get("actual")
                if not _is_plain_int(actual) or actual <= 0:
                    continue
                execution = entry.get("execution_id")
                if isinstance(execution, str) and execution in metered_executions:
                    continue
                unrecorded += actual
                unrecorded_tasks.append(str(entry.get("task_id")))
        if unrecorded > 0:
            statistics_complete = False
            incomplete_reasons.append("BATCH_LEDGER_UNRECORDED_CALLS")
        if uncertain_entries > 0:
            statistics_complete = False
            incomplete_reasons.append("BATCH_METERING_UNCERTAIN")

        return {
            "status": "SUMMARY",
            "read_only": True,
            "exit_code": EXIT_OK if statistics_complete else EXIT_INTEGRITY,
            "reason": None if statistics_complete else "STATISTICS_INCOMPLETE",
            "experiment_id": experiment_id,
            "system_id": system_id,
            "selection": {
                "mode": mode,
                "count": len(selected),
                "task_ids": list(selected),
            },
            "scope": {
                "tasks_version": tasks_version,
                "recorded_scope": (ledger.get("scope") if ledger_state == "ok"
                                   else None),
            },
            "counts": counts,
            "status_distribution": status_distribution,
            "reason_distribution": reason_distribution,
            "modules": modules,
            "metering": metering_view,
            "integrity": {
                "trusted_records": len(trusted_records),
                "untrusted_records": untrusted_record_count,
                "execution_conflicts": conflict_count,
                "untrusted_details": untrusted_details,
                "note": "未通过完整性、计量或一致性核验的记录不进入可信主统计",
            },
            "batch": {
                "ledger_state": ledger_state,
                "confirmed_model_calls": cumulative["confirmed_model_calls"],
                "charged_model_calls": cumulative["charged_model_calls"],
                "entry_count": cumulative["entry_count"],
                "pending_entries": cumulative["pending_entries"],
                "uncertain_entries": uncertain_entries,
                "batch_count": len(ledger.get("batches") or [])
                if ledger_state == "ok" else 0,
                "unrecorded_model_calls": unrecorded,
                "unrecorded_tasks": sorted(set(unrecorded_tasks)),
                "scope": batch_scope,
                "note": "台账已确认但缺少正式记录的调用单独列示，不并入可信计量合计",
            },
            "tasks": task_rows,
            "conditions": {
                "declared": declared_scope
                if isinstance(declared_scope, dict) else None,
                "observed": observed_conditions,
                "conflicts": condition_conflicts,
                "note": "声明值与可信记录观察值分开列示；响应模型别名不当作"
                        "请求模型名不符；仅能发现可证实的记录矛盾，"
                        "不能声称防止所有证据同步改写",
            },
            "condition_conflicts": condition_conflicts,
            "unverifiable_metering_tasks": sorted(
                unverifiable_metering_tasks
            ),
            "statistics_complete": statistics_complete,
            "incomplete_reasons": sorted(set(incomplete_reasons)),
            "requires_manual_handling": not statistics_complete,
            "note": "COMMITTED/STRUCTURE_VALIDATED 仅表示结构与封存通过，不代表金融答案正确、评分通过或复现通过",
        }

    # ==================================================================
    # 任务选择
    # ==================================================================
    def _task_loader(self) -> TaskLoader:
        if self._loader is not None:
            return self._loader
        if self._loader_cache is None:
            self._loader_cache = TaskLoader(self._config)
        return self._loader_cache

    @staticmethod
    def _module_of(loader: TaskLoader, task_id: str) -> str:
        try:
            return str(loader.get_task(task_id).get("module") or "UNKNOWN")
        except (TaskNotFoundError, TaskBankError, OSError, ValueError):
            return "UNKNOWN"

    def _select_task_ids(
        self, options: BatchOptions, loader: TaskLoader
    ) -> tuple[list[str], str]:
        bank_ids = loader.get_task_ids()
        if options.run_all:
            return list(bank_ids), "all"
        selected = list(options.task_ids)
        bank = set(bank_ids)
        if any(task_id not in bank for task_id in selected):
            raise RunnerError("TASK_NOT_IN_BANK", "题号不存在于公开题库")
        return selected, "task_ids"

    # ==================================================================
    # 授权与后端展示
    # ==================================================================
    def _authorized(self, options: BatchOptions) -> bool:
        return bool(options.allow_real_run) or self._injected_authorization

    def _backend_readiness(self, options: BatchOptions) -> dict:
        if self._injected_authorization:
            mode = "injected"
        elif options.allow_real_run:
            mode = "docker"
        else:
            mode = "unavailable"
        docker = options.docker
        docker_state = None
        if docker is not None:
            try:
                valid = bool(getattr(docker, "valid", lambda: False)())
            except Exception:
                valid = False
            docker_state = {
                "provided": True,
                "enabled": bool(getattr(docker, "enabled", False)),
                "valid": valid,
                "image_ref": _safe_text(getattr(docker, "image_ref", ""), 128),
                "expected_image_id_provided": bool(
                    getattr(docker, "expected_image_id", "")
                ),
                "note": "本计划未探测 Docker；镜像身份与可用性需真实环境核验",
            }
        elif options.allow_real_run:
            docker_state = {"provided": False, "valid": False}
        return {
            "mode": mode,
            "real_run_authorized": bool(options.allow_real_run),
            "injected_components": self._injected_authorization,
            "docker": docker_state,
        }

    def _scope(self, options: BatchOptions, tasks_version: str) -> dict:
        return {
            "model": options.model,
            "model_version": options.model_version,
            "code_version": options.code_version,
            "max_model_calls": options.max_model_calls,
            "max_repair_attempts": options.max_repair_attempts,
            "code_execution_timeout": float(options.code_execution_timeout),
            "model_timeout_seconds": float(options.model_timeout_seconds),
            "max_tokens": options.max_tokens,
            "max_total_model_calls": options.max_total_model_calls,
            "tasks_version": tasks_version,
            "backend_fingerprint": _backend_fingerprint(options.docker),
        }

    # ==================================================================
    # 台账
    # ==================================================================
    def _scope_dir(self, experiment_id: str, system_id: str) -> Path:
        return self._state_root / experiment_id / system_id

    def _ledger_path(self, experiment_id: str, system_id: str) -> Path:
        return self._scope_dir(experiment_id, system_id) / "batch_ledger.json"

    def _new_ledger(self, options: BatchOptions, scope: dict) -> dict:
        now = _utc_now()
        return {
            "format_version": BATCH_FORMAT_VERSION,
            "provenance": BATCH_PROVENANCE,
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "scope": scope,
            "batches": [],
            "entries": [],
            "recoveries": [],
            "created_at": now,
            "updated_at": now,
        }

    def _read_ledger(
        self, experiment_id: str, system_id: str
    ) -> tuple[Optional[dict], str]:
        state, payload = _read_json_file(self._ledger_path(experiment_id, system_id))
        if state == "missing":
            return None, "missing"
        if state != "ok" or _ledger_problem(
            payload, experiment_id, system_id
        ) is not None:
            return None, "invalid"
        return payload, "ok"

    def _save_ledger(self, handle: _LockHandle, ledger: dict) -> str:
        """在确认锁所有权与台账身份后原子写入；返回 ok/lost/failed。"""
        if not self._lock_owned(handle):
            return "lost"
        ledger["updated_at"] = _utc_now()
        path = self._ledger_path(
            str(ledger.get("experiment_id")), str(ledger.get("system_id"))
        )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return "failed"
        ok = _atomic_write_json(
            path, ledger, expected_identity=self._ledger_identity
        )
        if not ok:
            if not self._lock_owned(handle):
                return "lost"
            return "failed"
        self._ledger_identity = _file_identity(path)
        if self._ledger_identity is None:
            return "failed"
        if not self._lock_owned(handle):
            return "lost"
        return "ok"

    def _ensure_ledger_identity(self, ledger: dict,
                                options: BatchOptions) -> bool:
        path = self._ledger_path(options.experiment_id, options.system_id)
        current = _file_identity(path)
        if current is None:
            return False
        if self._ledger_identity is not _MISSING_IDENTITY \
                and current != self._ledger_identity:
            return False
        state, payload = _read_json_file(path)
        if state != "ok" or payload != ledger:
            return False
        return True

    def _reconcile_pending(
        self, ledger: dict, options: BatchOptions, history: dict
    ) -> dict:
        """仅在候选副本上恢复真正未启动的 RESERVED 预留，校验通过后提交。"""
        candidate = copy.deepcopy(ledger)
        entries = candidate.get("entries") or []
        pending = [
            entry for entry in entries
            if isinstance(entry, dict)
            and entry.get("actual") is None
            and entry.get("status") == "RESERVED"
            and entry.get("uncertain") is not True
        ]
        if not pending:
            return {"reconciled": 0, "uncertain": False, "warnings": []}
        known_executions = {
            entry.get("execution_id")
            for entry in entries
            if isinstance(entry, dict)
            and isinstance(entry.get("execution_id"), str)
        }
        reconciled = 0
        uncertain = False
        valid_records = history.get("records") or []
        artifacts_map = history.get("artifacts") or {}
        risk_by_task = {
            item.get("task_id"): item
            for item in (history.get("risk_tasks") or [])
            if isinstance(item, dict)
        }

        def safe_unstarted(task_id: str) -> bool:
            artifact = artifacts_map.get(task_id)
            if isinstance(artifact, dict) and (
                artifact.get("has_artifacts")
                or artifact.get("has_run_dir")
                or artifact.get("claim_present")
                or artifact.get("start_files")
                or artifact.get("evidence_files")
                or artifact.get("observed_executions")
                or artifact.get("manifest_present")
                or artifact.get("submission_present")
                or artifact.get("unknown_files")
                or artifact.get("problems")
            ):
                return False
            task_scan = (history.get("by_task") or {}).get(task_id)
            if isinstance(task_scan, dict) and (
                task_scan.get("entries") or task_scan.get("has_files")
            ):
                return False
            if task_id in risk_by_task:
                return False
            return True

        for entry in pending:
            task_id = entry.get("task_id")
            reservation = entry.get("reserved")
            reservation = reservation if _is_plain_int(reservation) \
                and reservation > 0 else 0
            base = {
                "reserved": reservation,
                "lower_bound": None,
                "upper_bound": reservation,
                "budget_charge": reservation,
                "execution_id": entry.get("execution_id"),
                "finished_at": _utc_now(),
            }
            if not is_valid_task_id(task_id):
                entry.update(base)
                entry.update({
                    "actual": None,
                    "uncertain": True,
                    "status": "RECONCILE_INVALID",
                    "metering_basis": "RESERVATION_UPPER_BOUND",
                })
                uncertain = True
                reconciled += 1
                continue
            try:
                inspected = self._runner.inspect_task(
                    experiment_id=options.experiment_id,
                    system_id=options.system_id,
                    task_id=task_id,
                )
                status = inspected.get("status")
            except (RunnerError, TaskBankError, OSError, ValueError, KeyError,
                    TypeError, AttributeError):
                status = None
            fresh = [
                item for item in valid_records
                if item.get("task_id") == task_id
                and item.get("execution_id") not in known_executions
                and _record_after(entry.get("started_at"), item.get("created_at"))
            ]
            if status == "NOT_STARTED" and not fresh \
                    and entry.get("execution_id") is None \
                    and safe_unstarted(task_id):
                # 仅对确属未启动且无任何登记/开始/证据/记录矛盾的预留释放。
                entry.update({
                    "actual": 0,
                    "lower_bound": 0,
                    "upper_bound": 0,
                    "budget_charge": 0,
                    "uncertain": False,
                    "status": "RESERVATION_RELEASED",
                    "metering_basis": "RESERVATION_RELEASED",
                    "finished_at": _utc_now(),
                    "reconcile_note": "NOT_STARTED_WITHOUT_START_EVIDENCE",
                })
                reconciled += 1
                continue
            trusted_fresh = [
                item for item in fresh
                if item.get("accounting_trusted") is True
            ]
            if len(trusted_fresh) == 1:
                record = trusted_fresh[0]
                calls = record.get("model_calls")
                calls = calls if _is_plain_int(calls) and calls >= 0 else 0
                seal = record.get("seal_status")
                status_name = ("COMMITTED" if seal == "COMMITTED"
                               else "FAILED_RECORDED" if seal == "FAILED_RUN"
                               else (_safe_code(seal) or "RECONCILED"))
                entry.update({
                    "actual": calls,
                    "lower_bound": calls,
                    "upper_bound": max(calls, reservation),
                    "budget_charge": calls,
                    "uncertain": calls > reservation,
                    "status": status_name,
                    "execution_id": record.get("execution_id"),
                    "accounting_trusted": True,
                    "metering_basis": "TRUSTED_RECORD_RECONCILED",
                    "finished_at": _utc_now(),
                    "reconcile_note": "RECONCILED_FROM_RECORDS",
                })
                if calls > reservation:
                    uncertain = True
                known_executions.add(record.get("execution_id"))
                reconciled += 1
                continue
            if len(fresh) > 1:
                # 多个未归属记录无法精确对应到单次预留：保守按上限计账。
                calls = sum(
                    item.get("model_calls")
                    if _is_plain_int(item.get("model_calls"))
                    and item.get("model_calls") >= 0 else 0
                    for item in fresh
                )
                entry.update(base)
                entry.update({
                    "actual": None,
                    "upper_bound": max(reservation, calls),
                    "budget_charge": max(reservation, calls),
                    "uncertain": True,
                    "status": "RESERVATION_UNCERTAIN",
                    "metering_basis": "AMBIGUOUS_RECORDS_UPPER_BOUND",
                    "reconcile_note": "MULTIPLE_UNATTRIBUTED_RECORDS",
                })
                uncertain = True
                reconciled += 1
                continue
            # 无法精确恢复：不释放预留，按上限保守计账并标记不确定。
            entry.update(base)
            entry.update({
                "actual": None,
                "upper_bound": reservation,
                "budget_charge": reservation,
                "uncertain": True,
                "status": "RESERVATION_UNCERTAIN",
                "metering_basis": "RESERVATION_UPPER_BOUND",
                "finished_at": _utc_now(),
                "reconcile_note": "UPPER_BOUND_CHARGED",
            })
            uncertain = True
            reconciled += 1
        if reconciled:
            problem = self._ledger_history_problem(candidate, history, options)
            if problem is None:
                problem = self._risk_ledger_problem(candidate, history)
            if problem is not None:
                return {
                    "reconciled": 0,
                    "uncertain": True,
                    "warnings": ["BATCH_RECONCILE_CONTRADICTION"],
                    "error": "BATCH_RECONCILE_CONTRADICTION",
                    "detail": problem,
                }
            candidate.setdefault("recoveries", []).append({
                "reconciled_at": _utc_now(),
                "entries": reconciled,
                "uncertain": uncertain,
            })
        warnings = ["BATCH_RESERVATION_RECONCILED"]
        if uncertain:
            warnings.append("BATCH_METERING_UNCERTAIN")
        return {
            "reconciled": reconciled,
            "uncertain": uncertain,
            "warnings": warnings,
            "ledger": candidate,
        }

    # ==================================================================
    # 真实记录与台账交叉核对
    # ==================================================================
    def _scan_task_records_detailed(
        self, experiment_id: str, system_id: str, task_id: str
    ) -> dict:
        """读取单题记录文件，保留可解析条目并标明任何不可信文件。"""
        directory = Path(self._config.experiments_root) / experiment_id \
            / "records" / system_id / task_id
        result: dict[str, Any] = {
            "status": "empty",
            "entries": [],
            "problems": [],
            "has_files": False,
        }
        try:
            if not os.path.lexists(str(directory)):
                return result
            info = os.lstat(str(directory))
            if stat_module.S_ISLNK(info.st_mode) \
                    or not stat_module.S_ISDIR(info.st_mode):
                result["status"] = "invalid_dir"
                result["problems"].append("RECORD_DIR_INVALID")
                result["has_files"] = True
                return result
            try:
                names = sorted(item.name for item in directory.iterdir())
            except OSError:
                result["status"] = "unreadable"
                result["problems"].append("RECORD_DIR_UNREADABLE")
                result["has_files"] = True
                return result
        except OSError:
            result["status"] = "unreadable"
            result["problems"].append("RECORD_DIR_UNREADABLE")
            result["has_files"] = True
            return result
        if not names:
            return result
        result["has_files"] = True
        if len(names) > MAX_RECORD_SCAN:
            result["status"] = "truncated"
            result["problems"].append("RECORD_SCAN_TRUNCATED")
            return result
        corrupted = False
        for name in names:
            path = directory / name
            if not name.endswith(".json"):
                corrupted = True
                result["problems"].append("RECORD_NON_JSON")
                continue
            identity = _file_identity(path)
            if identity is None:
                corrupted = True
                result["problems"].append("RECORD_FILE_INVALID")
                continue
            raw = _read_regular_bytes(path)
            if raw is None:
                corrupted = True
                result["problems"].append("RECORD_UNREADABLE")
                continue
            try:
                payload = _strict_loads(raw.decode("utf-8"))
            except (ValueError, UnicodeError):
                corrupted = True
                result["problems"].append("RECORD_JSON_INVALID")
                continue
            if not isinstance(payload, dict):
                corrupted = True
                result["problems"].append("RECORD_TYPE")
                continue
            result["entries"].append({
                "filename": name,
                "record": payload,
            })
        result["status"] = "corrupted" if corrupted else "ok"
        return result

    def _scan_system_history(
        self, experiment_id: str, system_id: str
    ) -> dict:
        """扫描同实验同系统全部题号的持久化记录（不只当前子集）。"""
        base = Path(self._config.experiments_root) / experiment_id \
            / "records" / system_id
        history: dict[str, Any] = {
            "state": "ok",
            "has_records_or_files": False,
            "has_valid_records": False,
            "problems": [],
            "records": [],
            "by_execution": {},
            "by_task": {},
            "untrusted_record_count": 0,
        }
        if not os.path.lexists(str(base)):
            return self._finish_history(experiment_id, system_id, history)
        try:
            info = os.lstat(str(base))
        except OSError:
            history["state"] = "unreadable"
            history["problems"].append("RECORDS_ROOT_UNREADABLE")
            return self._finish_history(experiment_id, system_id, history)
        if stat_module.S_ISLNK(info.st_mode) \
                or not stat_module.S_ISDIR(info.st_mode):
            history["state"] = "invalid"
            history["problems"].append("RECORDS_ROOT_INVALID")
            history["has_records_or_files"] = True
            return self._finish_history(experiment_id, system_id, history)
        try:
            names = sorted(item.name for item in base.iterdir())
        except OSError:
            history["state"] = "unreadable"
            history["problems"].append("RECORDS_ROOT_UNREADABLE")
            return self._finish_history(experiment_id, system_id, history)
        if len(names) > MAX_RECORD_SCAN:
            history["state"] = "truncated"
            history["problems"].append("RECORDS_SCAN_TRUNCATED")
            history["has_records_or_files"] = True
            return self._finish_history(experiment_id, system_id, history)
        for name in names:
            path = base / name
            try:
                entry_info = os.lstat(str(path))
                is_real_dir = stat_module.S_ISDIR(entry_info.st_mode) \
                    and not stat_module.S_ISLNK(entry_info.st_mode)
            except OSError:
                is_real_dir = False
            if not is_valid_task_id(name) or not is_real_dir:
                history["state"] = "invalid"
                history["problems"].append("RECORDS_UNKNOWN_ENTRY")
                history["has_records_or_files"] = True
                continue
            scan = self._scan_task_records_detailed(
                experiment_id, system_id, name
            )
            history["by_task"][name] = scan
            if scan["has_files"]:
                history["has_records_or_files"] = True
            for code in scan["problems"]:
                history["problems"].append(f"{name}:{code}")
            if scan["status"] not in ("ok", "empty"):
                history["state"] = "untrusted"
            for item in scan["entries"]:
                filename = item["filename"]
                record = item["record"]
                problems = _record_problems(
                    record, filename=filename,
                    experiment_id=experiment_id,
                    system_id=system_id,
                    task_id=name,
                )
                if problems:
                    history["state"] = "untrusted"
                    history["untrusted_record_count"] += 1
                    for code in problems:
                        history["problems"].append(f"{name}:{code}")
                    continue
                execution = record["execution_id"]
                entry = {
                    "task_id": name,
                    "filename": filename,
                    "execution_id": execution,
                    "model_calls": record["counters"]["model_calls"],
                    "seal_status": record.get("seal_status"),
                    "created_at": record.get("created_at"),
                    "record": record,
                    "accounting_trusted": (
                        (record.get("accounting") or {}).get("trusted") is True
                    ),
                }
                prior = history["by_execution"].get(execution)
                if prior is not None:
                    if not _record_same_content(prior["record"], record):
                        history["state"] = "untrusted"
                        history["problems"].append(
                            f"{name}:RECORD_EXECUTION_CONFLICT"
                        )
                        history["by_execution"][execution] = "CONFLICT"
                        continue
                    # 同身份同内容只保留一份；不得重复计量。
                    continue
                history["by_execution"][execution] = entry
                history["records"].append(entry)
                history["has_valid_records"] = True
        if any(value == "CONFLICT"
               for value in history["by_execution"].values()):
            # 冲突执行身份不得作为任何台账条目的可信依据。
            history["records"] = [
                item for item in history["records"]
                if history["by_execution"].get(item["execution_id"]) is item
            ]
        return self._finish_history(experiment_id, system_id, history)

    def _finish_history(
        self, experiment_id: str, system_id: str, history: dict
    ) -> dict:
        """在记录扫描后核对 7B 运行登记/证据/manifest 与条件观察值。"""
        self._scan_system_evidence(experiment_id, system_id, history)
        self._collect_observed_conditions(history)
        self._assess_history_risk(experiment_id, system_id, history)
        return history

    def _new_artifact_bucket(self) -> dict:
        return {
            "has_artifacts": False,
            "has_run_dir": False,
            "claim_present": False,
            "claim_stage": None,
            "claim_execution_id": None,
            "start_files": [],
            "evidence_files": [],
            "observed_executions": [],
            "manifest_present": False,
            "submission_present": False,
            "unknown_files": [],
            "problems": [],
        }

    def _scan_system_evidence(
        self, experiment_id: str, system_id: str, history: dict
    ) -> None:
        root = Path(self._config.experiments_root) / experiment_id
        artifacts: dict[str, dict] = {}

        def bucket(task_id: str) -> dict:
            item = artifacts.get(task_id)
            if item is None:
                item = self._new_artifact_bucket()
                artifacts[task_id] = item
            return item

        def add_problem(task_id: Optional[str], code: str) -> None:
            if task_id is not None:
                bucket(task_id)["problems"].append(code)
            history["problems"].append(
                f"{task_id}:{code}" if task_id else code
            )
            history["state"] = "untrusted"

        # ---- _runs/<system>/<task>/claim|start|evidence ----
        runs_root = root / "_runs" / system_id
        if os.path.lexists(str(runs_root)):
            history["has_records_or_files"] = True
            try:
                info = os.lstat(str(runs_root))
                if stat_module.S_ISLNK(info.st_mode) \
                        or not stat_module.S_ISDIR(info.st_mode):
                    history["state"] = "invalid"
                    history["problems"].append("RUNS_ROOT_INVALID")
                else:
                    names = sorted(item.name for item in runs_root.iterdir())
                    if len(names) > MAX_RECORD_SCAN:
                        history["state"] = "truncated"
                        history["problems"].append("RUNS_SCAN_TRUNCATED")
                        names = []
                    for name in names:
                        path = runs_root / name
                        try:
                            child = os.lstat(str(path))
                            real_dir = stat_module.S_ISDIR(child.st_mode) \
                                and not stat_module.S_ISLNK(child.st_mode)
                        except OSError:
                            real_dir = False
                        if not is_valid_task_id(name) or not real_dir:
                            history["state"] = "invalid"
                            history["problems"].append(
                                "RUNS_UNKNOWN_ENTRY"
                            )
                            continue
                        item = bucket(name)
                        item["has_artifacts"] = True
                        item["has_run_dir"] = True
                        try:
                            children = sorted(
                                entry.name for entry in path.iterdir()
                            )
                        except OSError:
                            add_problem(name, "RUN_DIR_UNREADABLE")
                            continue
                        for child_name in children:
                            child = path / child_name
                            identity = _file_identity(child)
                            if identity is None:
                                item["unknown_files"].append(child_name)
                                item["problems"].append(
                                    "RUN_ARTIFACT_INVALID"
                                )
                                continue
                            if child_name == "claim.json":
                                state, payload = _read_json_file(child)
                                item["claim_present"] = True
                                if state != "ok" \
                                        or not isinstance(payload, dict) \
                                        or payload.get("experiment_id") \
                                        != experiment_id \
                                        or payload.get("system_id") != system_id \
                                        or payload.get("task_id") != name \
                                        or _safe_code(payload.get("stage")) is None \
                                        or _safe_execution(
                                            payload.get("execution_id")
                                        ) is None:
                                    item["problems"].append("CLAIM_INVALID")
                                    continue
                                item["claim_stage"] = _safe_code(
                                    payload.get("stage")
                                )
                                item["claim_execution_id"] = \
                                    payload.get("execution_id")
                                if item["claim_execution_id"] not in \
                                        item["observed_executions"]:
                                    item["observed_executions"].append(
                                        item["claim_execution_id"]
                                    )
                                continue
                            if child_name.startswith("start_") \
                                    and child_name.endswith(".json"):
                                state, payload = _read_json_file(child)
                                expected_id = child_name[len("start_"):-5]
                                if state != "ok" \
                                        or not isinstance(payload, dict) \
                                        or payload.get("kind") != "run_start" \
                                        or payload.get("experiment_id") \
                                        != experiment_id \
                                        or payload.get("system_id") != system_id \
                                        or payload.get("task_id") != name \
                                        or payload.get("execution_id") \
                                        != expected_id \
                                        or _safe_execution(expected_id) is None:
                                    item["problems"].append(
                                        "START_MARKER_INVALID"
                                    )
                                    item["start_files"].append(child_name)
                                    continue
                                item["start_files"].append(child_name)
                                if expected_id not in item["observed_executions"]:
                                    item["observed_executions"].append(
                                        expected_id
                                    )
                                continue
                            if child_name.startswith("evidence_") \
                                    and child_name.endswith(".json"):
                                state, payload = _read_json_file(child)
                                expected_id = child_name[len("evidence_"):-5]
                                if state != "ok" \
                                        or not isinstance(payload, dict) \
                                        or payload.get("kind") != "interrupt_evidence" \
                                        or payload.get("experiment_id") \
                                        != experiment_id \
                                        or payload.get("system_id") != system_id \
                                        or payload.get("task_id") != name \
                                        or payload.get("execution_id") \
                                        != expected_id \
                                        or _safe_execution(expected_id) is None:
                                    item["problems"].append(
                                        "EVIDENCE_INVALID"
                                    )
                                    item["evidence_files"].append(child_name)
                                    continue
                                item["evidence_files"].append(child_name)
                                if expected_id not in item["observed_executions"]:
                                    item["observed_executions"].append(
                                        expected_id
                                    )
                                continue
                            item["unknown_files"].append(child_name)
                            item["problems"].append("RUN_ARTIFACT_UNKNOWN")
            except OSError:
                history["state"] = "unreadable"
                history["problems"].append("RUNS_ROOT_UNREADABLE")

        # ---- manifests/<system>/<task>.json ----
        manifests_root = root / "manifests" / system_id
        if os.path.lexists(str(manifests_root)):
            history["has_records_or_files"] = True
            try:
                info = os.lstat(str(manifests_root))
                if stat_module.S_ISLNK(info.st_mode) \
                        or not stat_module.S_ISDIR(info.st_mode):
                    history["state"] = "invalid"
                    history["problems"].append("MANIFESTS_ROOT_INVALID")
                else:
                    names = sorted(
                        item.name for item in manifests_root.iterdir()
                    )
                    if len(names) > MAX_RECORD_SCAN:
                        history["state"] = "truncated"
                        history["problems"].append(
                            "MANIFESTS_SCAN_TRUNCATED"
                        )
                    for name in names:
                        path = manifests_root / name
                        if not name.endswith(".json"):
                            history["state"] = "invalid"
                            history["problems"].append(
                                "MANIFEST_UNKNOWN_ENTRY"
                            )
                            continue
                        task_id = name[:-5]
                        if not is_valid_task_id(task_id) \
                                or _file_identity(path) is None:
                            history["state"] = "invalid"
                            history["problems"].append(
                                "MANIFEST_NAME_INVALID"
                            )
                            continue
                        state, payload = _read_json_file(path)
                        item = bucket(task_id)
                        item["has_artifacts"] = True
                        item["manifest_present"] = True
                        if state != "ok" or not isinstance(payload, dict) \
                                or payload.get("task_id") != task_id:
                            add_problem(task_id, "MANIFEST_INVALID")
            except OSError:
                history["state"] = "unreadable"
                history["problems"].append("MANIFESTS_ROOT_UNREADABLE")

        # ---- submissions/<system>/<task> ----
        submissions_root = root / "submissions" / system_id
        if os.path.lexists(str(submissions_root)):
            history["has_records_or_files"] = True
            try:
                info = os.lstat(str(submissions_root))
                if stat_module.S_ISLNK(info.st_mode) \
                        or not stat_module.S_ISDIR(info.st_mode):
                    history["state"] = "invalid"
                    history["problems"].append("SUBMISSIONS_ROOT_INVALID")
                else:
                    names = sorted(
                        item.name for item in submissions_root.iterdir()
                    )
                    if len(names) > MAX_RECORD_SCAN:
                        history["state"] = "truncated"
                        history["problems"].append(
                            "SUBMISSIONS_SCAN_TRUNCATED"
                        )
                    for name in names:
                        path = submissions_root / name
                        try:
                            child = os.lstat(str(path))
                            real_dir = stat_module.S_ISDIR(child.st_mode) \
                                and not stat_module.S_ISLNK(child.st_mode)
                        except OSError:
                            real_dir = False
                        if not is_valid_task_id(name):
                            history["state"] = "invalid"
                            history["problems"].append(
                                "SUBMISSIONS_UNKNOWN_ENTRY"
                            )
                            continue
                        item = bucket(name)
                        item["has_artifacts"] = True
                        item["submission_present"] = True
                        if not real_dir:
                            add_problem(name, "SUBMISSION_ENTRY_INVALID")
            except OSError:
                history["state"] = "unreadable"
                history["problems"].append("SUBMISSIONS_ROOT_UNREADABLE")

        if artifacts:
            history["has_records_or_files"] = True
        history["artifacts"] = artifacts
        history["inspections"] = {}
        history["risk_tasks"] = []

    def _collect_observed_conditions(self, history: dict) -> None:
        records = [
            item.get("record") for item in (history.get("records") or [])
            if isinstance(item, dict)
        ]
        history["observed_conditions"] = _observed_conditions(records)

    def _condition_conflicts(self, scope: dict, history: dict) -> list[dict]:
        return _condition_conflicts(
            scope, history.get("observed_conditions") or {}
        )

    def _condition_conflict_result(
        self, options: BatchOptions, scope: dict, history: dict,
        conflicts: list[dict], warnings: Optional[list[str]] = None,
        *, batch_id: Optional[str] = None, task_ids: Optional[list[str]] = None,
        mode: Optional[str] = None,
    ) -> dict:
        merged = list(warnings or [])
        merged.append("BATCH_CONDITION_OBSERVED_MISMATCH")
        return {
            "status": "NEEDS_REVIEW",
            "exit_code": EXIT_INTEGRITY,
            "reason": "BATCH_CONDITION_OBSERVED_MISMATCH",
            "detail": "批量声明条件与可信记录观察值存在可证实矛盾，"
                      "已停止后续付费执行并保留原始证据",
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "batch_id": batch_id,
            "selection": {
                "mode": mode or "task_ids",
                "count": len(task_ids or []),
                "task_ids": list(task_ids or []),
                "run_order": list(task_ids or []),
            },
            "read_only": False,
            "stop_batch": True,
            "requires_review": True,
            "requires_manual_handling": True,
            "tasks": [],
            "counts": {
                "ran": 0, "committed": 0, "failed": 0,
                "seal_failed": 0, "skipped_committed": 0,
                "skipped_failed": 0, "busy": 0, "manual": 1,
                "budget_stopped": 0,
            },
            "session": {"model_calls": 0, "elapsed_seconds": 0.0},
            "warnings": merged,
            "conditions": {
                "declared": dict(scope),
                "observed": history.get("observed_conditions") or {},
                "conflicts": conflicts,
            },
        }

    def _extra_trusted_records(
        self, experiment_id: str, system_id: str,
        task_ids: set[str], existing: dict[str, tuple[str, dict]],
    ) -> tuple[dict[str, tuple[str, dict]], list[str]]:
        """为整批归属核验补扫同实验同系统、批次范围内未选中题的记录。"""
        records = dict(existing)
        problems: list[str] = []
        for task_id in sorted(task_ids):
            scan = self._scan_task_records_detailed(
                experiment_id, system_id, task_id
            )
            if scan["status"] not in ("ok", "empty"):
                problems.append("BATCH_SCOPE_RECORD_SCAN_UNTRUSTED")
                continue
            for item in scan["entries"]:
                record = item["record"]
                if _record_problems(
                    record, filename=item["filename"],
                    experiment_id=experiment_id,
                    system_id=system_id,
                    task_id=task_id,
                ):
                    problems.append("BATCH_SCOPE_RECORD_UNTRUSTED")
                    continue
                execution = record["execution_id"]
                prior = records.get(execution)
                if prior is not None:
                    prior_task, prior_record = prior
                    if prior_task != task_id \
                            or not _record_same_content(
                                prior_record, record
                            ):
                        problems.append("BATCH_SCOPE_EXECUTION_CONFLICT")
                    continue
                records[execution] = (task_id, record)
        return records, sorted(set(problems))

    def _validate_batch_scope(
        self, ledger: dict, batch_id: str,
        trusted_records: dict[str, tuple[str, dict]],
        extra_problems: Optional[list[str]] = None,
    ) -> tuple[Optional[dict], list[dict], list[str]]:
        """核验批次终态、条目归属、时间、计数与实际执行身份。"""
        problems: list[str] = []
        batches = [
            item for item in (ledger.get("batches") or [])
            if isinstance(item, dict)
        ]
        matched = [item for item in batches if item.get("batch_id") == batch_id]
        if not matched:
            return None, [], ["BATCH_ID_MISSING"]
        if len(matched) > 1:
            return None, [], ["BATCH_ID_DUPLICATE"]
        batch_record = matched[0]
        if batch_record.get("status") not in (
            "BATCH_COMPLETED", "BATCH_STOPPED", "BATCH_BUDGET_STOPPED",
            "BATCH_INTERRUPTED",
        ) or batch_record.get("finished_at") is None \
                or batch_record.get("finalized") is False:
            problems.append("BATCH_NOT_FINALIZED")
        batch_start = _parse_stamp(batch_record.get("started_at"))
        batch_end = _parse_stamp(batch_record.get("finished_at"))
        if batch_start is None or batch_end is None or batch_end < batch_start:
            problems.append("BATCH_TIME_INVALID")
        task_scope = batch_record.get("task_ids")
        if not isinstance(task_scope, list) or not task_scope \
                or any(not is_valid_task_id(item) for item in task_scope) \
                or len(set(task_scope)) != len(task_scope):
            problems.append("BATCH_TASK_SCOPE_INVALID")
            task_scope = []
        declared_calls = batch_record.get("model_calls")
        if not _is_plain_int(declared_calls) or declared_calls < 0:
            problems.append("BATCH_MODEL_CALLS_INVALID")
        batch_counters = batch_record.get("counters")
        if not isinstance(batch_counters, dict) \
                or not _is_plain_int(batch_counters.get("ran")) \
                or batch_counters.get("ran") < 0:
            problems.append("BATCH_COUNTERS_INVALID")

        entries = [
            entry for entry in (ledger.get("entries") or [])
            if isinstance(entry, dict)
            and entry.get("batch_id") == batch_id
        ]
        actual_sum = 0
        for entry in entries:
            task_id = entry.get("task_id")
            if not is_valid_task_id(task_id) or task_id not in task_scope:
                problems.append("BATCH_ENTRY_TASK_OUT_OF_SCOPE")
                continue
            entry_start = _parse_stamp(entry.get("started_at"))
            entry_end = _parse_stamp(entry.get("finished_at"))
            if batch_start is not None and batch_end is not None:
                if entry_start is None or entry_end is None \
                        or entry_start < batch_start or entry_end > batch_end \
                        or entry_end < entry_start:
                    problems.append("BATCH_ENTRY_TIME_MISMATCH")
            actual = entry.get("actual")
            uncertain = entry.get("uncertain") is True
            if _is_plain_int(actual):
                actual_sum += actual
            lower = entry.get("lower_bound")
            upper = entry.get("upper_bound")
            charge = entry.get("budget_charge")
            if _is_plain_int(actual) and _is_plain_int(lower) and lower > actual:
                problems.append("BATCH_ENTRY_BOUNDS")
            if _is_plain_int(actual) and _is_plain_int(upper) and upper < actual:
                problems.append("BATCH_ENTRY_BOUNDS")
            if _is_plain_int(actual) and _is_plain_int(charge) \
                    and not uncertain and charge < actual:
                problems.append("BATCH_ENTRY_CHARGE")
            status = entry.get("status")
            execution = entry.get("execution_id")
            if status in ("COMMITTED", "FAILED_RECORDED") \
                    or (_is_plain_int(actual) and actual > 0 and not uncertain):
                if not isinstance(execution, str) \
                        or execution not in trusted_records:
                    problems.append("BATCH_ENTRY_EXECUTION_UNVERIFIED")
                    continue
                record_task, record = trusted_records[execution]
                if record_task != task_id:
                    problems.append("BATCH_ENTRY_EXECUTION_TASK_MISMATCH")
                record_calls = (record.get("counters") or {}).get("model_calls")
                if _is_plain_int(actual) and not uncertain \
                        and actual != record_calls:
                    problems.append("BATCH_ENTRY_CALL_MISMATCH")
                seal = record.get("seal_status")
                if status == "COMMITTED" and seal != "COMMITTED":
                    problems.append("BATCH_ENTRY_STATUS_MISMATCH")
                if status == "FAILED_RECORDED" and seal != "FAILED_RUN":
                    problems.append("BATCH_ENTRY_STATUS_MISMATCH")
            elif execution is not None:
                if not isinstance(execution, str) \
                        or _safe_execution(execution) is None:
                    problems.append("BATCH_ENTRY_EXECUTION_INVALID")
        if _is_plain_int(declared_calls) and actual_sum != declared_calls:
            problems.append("BATCH_MODEL_CALLS_MISMATCH")
        if isinstance(batch_counters, dict) \
                and _is_plain_int(batch_counters.get("ran")) \
                and batch_counters.get("ran") != len(entries):
            problems.append("BATCH_COUNTERS_MISMATCH")
        # 同批次条目时间应落在批次窗口内，且批次内不得出现重复 entry_id。
        entry_ids = [
            entry.get("entry_id") for entry in entries
        ]
        if len(set(entry_ids)) != len(entry_ids):
            problems.append("BATCH_ENTRY_DUPLICATE")
        if extra_problems:
            problems.extend(extra_problems)
        return batch_record, entries, sorted(set(problems))

    def _risk_ledger_problem(
        self, ledger: dict, history: dict
    ) -> Optional[str]:
        entries = [
            entry for entry in (ledger.get("entries") or [])
            if isinstance(entry, dict)
        ]
        for risk in history.get("risk_tasks") or []:
            task_id = risk.get("task_id")
            task_entries = [
                entry for entry in entries
                if entry.get("task_id") == task_id
            ]
            if not task_entries:
                return f"BATCH_LEDGER_RISK_UNTRACKED:{task_id}"
            covered = any(
                entry.get("actual") is None
                or entry.get("uncertain") is True
                for entry in task_entries
            )
            if not covered:
                return f"BATCH_LEDGER_RISK_UNCOVERED:{task_id}"
        return None

    def _history_blockers(
        self, options: BatchOptions, ledger: Optional[dict],
        ledger_state: str, history: dict,
    ) -> list[str]:
        blockers: list[str] = []
        if history.get("state") != "ok" or history.get("problems"):
            code = ("BATCH_RECORDS_UNTRUSTED"
                    if history.get("state") == "untrusted"
                    else "BATCH_RECORDS_SCAN_INCOMPLETE")
            blockers.append(code)
        if ledger_state == "missing" and history.get("has_records_or_files"):
            blockers.append("BATCH_LEDGER_MISSING_WITH_HISTORY")
        if ledger_state == "ok" and ledger is not None:
            problem = self._ledger_history_problem(ledger, history, options)
            if problem is not None:
                blockers.append(f"BATCH_LEDGER_RECORD_MISMATCH:{problem}")
            risk_problem = self._risk_ledger_problem(ledger, history)
            if risk_problem is not None:
                blockers.append(risk_problem)
        if ledger_state == "missing" and history.get("risk_tasks"):
            blockers.append("BATCH_RISK_EVIDENCE_PRESENT")
        for risk in history.get("risk_tasks") or []:
            codes = ",".join(risk.get("codes") or [])
            blockers.append(
                f"BATCH_RISK_EVIDENCE:{risk.get('task_id')}:{codes}"
            )
        return blockers

    def _assess_history_risk(
        self, experiment_id: str, system_id: str, history: dict
    ) -> None:
        """复用 7B inspect 对全部既有题号做风险核对与正向确认。"""
        artifacts = history.get("artifacts") or {}
        task_ids = set(artifacts.keys())
        for task_id, scan in (history.get("by_task") or {}).items():
            if scan.get("has_files"):
                task_ids.add(task_id)
        if not task_ids:
            return
        unknown_root = history["state"] in ("invalid", "unreadable", "truncated")
        if unknown_root:
            return
        for task_id in sorted(task_ids):
            item = artifacts.get(task_id) or self._new_artifact_bucket()
            try:
                inspected = self._runner.inspect_task(
                    experiment_id=experiment_id,
                    system_id=system_id,
                    task_id=task_id,
                )
            except (RunnerError, TaskBankError, OSError, ValueError, KeyError,
                    TypeError, AttributeError):
                history["state"] = "untrusted"
                history["problems"].append(f"{task_id}:INSPECT_FAILED")
                history["risk_tasks"].append({
                    "task_id": task_id,
                    "status": "INSPECT_FAILED",
                    "reason": None,
                    "codes": ["INSPECT_FAILED"],
                    "observed_executions": sorted(
                        item.get("observed_executions") or []
                    ),
                })
                continue
            history["inspections"][task_id] = inspected
            status = str(inspected.get("status") or "NEEDS_REVIEW")
            reason = inspected.get("reason")
            records_for_task = [
                rec for rec in history.get("records") or []
                if rec.get("task_id") == task_id
            ]
            record_executions = {
                rec.get("execution_id") for rec in records_for_task
            }
            observed = set(item.get("observed_executions") or [])
            seals = {rec.get("seal_status") for rec in records_for_task}
            committed_record = "COMMITTED" in seals
            failed_record = "FAILED_RUN" in seals
            has_record = bool(records_for_task)
            codes: list[str] = []
            if item.get("problems"):
                codes.append("RUN_ARTIFACT_INVALID")
            if item.get("unknown_files"):
                codes.append("RUN_ARTIFACT_UNKNOWN")
            if observed and not observed.issubset(record_executions):
                codes.append("UNACCOUNTED_RUN_EXECUTION")
            if has_record:
                if committed_record:
                    if not item.get("manifest_present") \
                            or not item.get("submission_present"):
                        codes.append("OUTPUT_INCOMPLETE")
                elif failed_record:
                    if item.get("manifest_present") \
                            or item.get("submission_present"):
                        codes.append("OUTPUT_CONFLICT")
                known_state = status in ("COMMITTED", "FAILED_RECORDED")
                version_only_review = (
                    status == "NEEDS_REVIEW"
                    and reason == "PUBLIC_TASK_DIGEST_MISMATCH"
                    and committed_record
                )
                if not known_state and not version_only_review:
                    codes.append("STATE_UNVERIFIED")
                if not known_state and not version_only_review \
                        and committed_record:
                    codes.append("RECORD_STATE_MISMATCH")
            else:
                if item.get("has_artifacts") or observed \
                        or item.get("manifest_present") \
                        or item.get("submission_present"):
                    codes.append("UNRECONCILED_EVIDENCE")
                elif status != "NOT_STARTED":
                    codes.append("STATE_UNRECORDED")
            if codes:
                history["risk_tasks"].append({
                    "task_id": task_id,
                    "status": status,
                    "reason": reason if isinstance(reason, str) else None,
                    "codes": sorted(set(codes)),
                    "observed_executions": sorted(observed),
                })

    def _history_gate(
        self, options: BatchOptions, ledger: Optional[dict],
        ledger_state: str, history: dict, warnings: list[str],
    ) -> Optional[dict]:
        if history["state"] != "ok" or history["problems"]:
            code = ("BATCH_RECORDS_UNTRUSTED"
                    if history["state"] == "untrusted"
                    else "BATCH_RECORDS_SCAN_INCOMPLETE")
            return self._manual_result(
                code,
                "存在损坏、冲突、重复或无法确认的运行记录，"
                "无法可靠确认历史消耗，已拒绝新增消费并标记人工复核",
                read_only=False, warnings=warnings,
            )
        if ledger_state == "missing" and history["has_records_or_files"]:
            return self._manual_result(
                "BATCH_LEDGER_MISSING_WITH_HISTORY",
                "存在既有运行记录但批量台账缺失，无法可靠重建历史消耗与运行条件，"
                "已拒绝新增消费并标记人工复核",
                read_only=False, warnings=warnings,
            )
        if ledger_state == "ok" and ledger is not None:
            problem = self._ledger_history_problem(ledger, history, options)
            if problem is not None:
                return self._manual_result(
                    "BATCH_LEDGER_RECORD_MISMATCH",
                    f"批量台账与真实运行记录不一致：{problem}",
                    read_only=False, warnings=warnings,
                )
            risk_problem = self._risk_ledger_problem(ledger, history)
            if risk_problem is not None:
                reason = ("BATCH_LEDGER_RISK_UNTRACKED"
                          if risk_problem.startswith(
                              "BATCH_LEDGER_RISK_UNTRACKED"
                          )
                          else "BATCH_LEDGER_RISK_MISMATCH")
                return self._manual_result(
                    reason,
                    f"同实验同系统存在未由台账安全覆盖的运行风险：{risk_problem}",
                    read_only=False, warnings=warnings,
                )
        elif history.get("risk_tasks") and ledger_state != "ok":
            return self._manual_result(
                "BATCH_RISK_EVIDENCE_UNRECONCILED",
                "存在运行登记、开始依据、备用证据或输出等无法对账的风险依据，"
                "已拒绝新增消费并标记人工复核",
                read_only=False, warnings=warnings,
            )
        return None

    def _released_reservation_allowed(
        self, entry: dict, entries: list[Any], history: dict,
    ) -> bool:
        """安全释放的未启动预留，仅允许由同题更晚可信条目解释后续记录。"""
        if entry.get("status") != "RESERVATION_RELEASED":
            return False
        if entry.get("metering_basis") != "RESERVATION_RELEASED":
            return False
        if entry.get("uncertain") is not False:
            return False
        if entry.get("execution_id") is not None:
            return False
        if entry.get("actual") != 0 or entry.get("lower_bound") != 0 \
                or entry.get("upper_bound") != 0 \
                or entry.get("budget_charge") != 0:
            return False
        task_id = entry.get("task_id")
        started = entry.get("started_at")
        finished = entry.get("finished_at")
        start_dt = _parse_stamp(started)
        finish_dt = _parse_stamp(finished)
        if start_dt is None or finish_dt is None or finish_dt < start_dt:
            return False
        task_scan = (history.get("by_task") or {}).get(task_id)
        raw_entries = task_scan.get("entries") if isinstance(task_scan, dict) \
            else []
        if not raw_entries:
            return True
        valid_records = {
            item.get("execution_id"): item
            for item in (history.get("records") or [])
            if isinstance(item, dict) and item.get("task_id") == task_id
        }
        other_entries = [
            item for item in entries
            if isinstance(item, dict) and item is not entry
            and item.get("task_id") == task_id
        ]
        later_entries = []
        for item in other_entries:
            started_dt = _parse_stamp(item.get("started_at"))
            if started_dt is not None and started_dt >= finish_dt:
                later_entries.append(item)
        explained: set[str] = set()
        for raw in raw_entries:
            record = raw.get("record") if isinstance(raw, dict) else None
            if not isinstance(record, dict):
                return False
            execution = record.get("execution_id")
            if not isinstance(execution, str) or execution not in valid_records:
                return False
            valid_item = valid_records[execution]
            if valid_item.get("filename") != raw.get("filename"):
                return False
            created_raw = valid_item.get("created_at")
            created_dt = _parse_stamp(created_raw)
            if created_dt is None:
                return False
            if isinstance(created_raw, str) and "." in created_raw:
                # 原始值含微秒：按已知精度严格判先后。
                if created_dt < finish_dt:
                    return False
            else:
                # 整秒 UTC 仅表示该秒内某一时刻：只有记录所在秒严格早于
                # 释放所在秒才冲突，同秒内不据此判为更早。
                if (finish_dt - created_dt).total_seconds() >= 1.0:
                    return False
            calls = valid_item.get("model_calls")
            matched = False
            for later in later_entries:
                if later.get("execution_id") != execution:
                    continue
                if later.get("status") not in ("COMMITTED", "FAILED_RECORDED"):
                    continue
                if later.get("uncertain") is True \
                        or later.get("accounting_trusted") is not True:
                    continue
                if later.get("actual") != calls:
                    continue
                later_finished_dt = _parse_stamp(later.get("finished_at"))
                later_started_dt = _parse_stamp(later.get("started_at"))
                if later_finished_dt is None or later_started_dt is None \
                        or later_finished_dt < later_started_dt:
                    continue
                matched = True
                break
            if not matched:
                return False
            explained.add(execution)
        return len(explained) == len(valid_records)

    def _zero_call_entry_allowed(
        self, entry: dict, entries: list[Any], history: dict,
    ) -> bool:
        """仅放行契约明确、未启动且无矛盾运行依据的零调用失败条目。"""
        if entry.get("status") not in ("PREFLIGHT_FAILED", "CONTRACT_INVALID"):
            return False
        if entry.get("metering_basis") != "ZERO_CALL_CONFIRMED":
            return False
        if entry.get("uncertain") is not False:
            return False
        if entry.get("execution_id") is not None:
            return False
        if entry.get("actual") != 0 or entry.get("lower_bound") != 0 \
                or entry.get("upper_bound") != 0 \
                or entry.get("budget_charge") != 0:
            return False
        task_id = entry.get("task_id")
        finished = entry.get("finished_at")
        if not isinstance(finished, str) or _parse_stamp(finished) is None:
            return False
        task_records = [
            item for item in (history.get("records") or [])
            if isinstance(item, dict) and item.get("task_id") == task_id
        ]
        other_entries = [item for item in entries
                         if isinstance(item, dict) and item is not entry]
        later_entries = [
            item for item in other_entries
            if item.get("task_id") == task_id
            and isinstance(item.get("started_at"), str)
            and _record_after(finished, item.get("started_at"))
        ]
        claimed_by_other = {
            item.get("execution_id") for item in other_entries
            if isinstance(item.get("execution_id"), str)
        }
        # 零调用条目之前/之后存在未由其他条目解释的正式记录：证据矛盾。
        for record in task_records:
            execution = record.get("execution_id")
            if execution in claimed_by_other:
                continue
            if not _record_after(finished, record.get("created_at")):
                return False
        artifact = (history.get("artifacts") or {}).get(task_id) \
            if isinstance(history.get("artifacts"), dict) else None
        if isinstance(artifact, dict) and (
            artifact.get("has_artifacts")
            or artifact.get("has_run_dir")
            or artifact.get("claim_present")
            or artifact.get("start_files")
            or artifact.get("evidence_files")
            or artifact.get("manifest_present")
            or artifact.get("submission_present")
            or artifact.get("unknown_files")
            or artifact.get("problems")
        ):
            # 仅允许后续合法条目的执行依据解释该题运行痕迹；否则视为
            # BUSY/登记异常/证据不足或无法确认未启动。
            if not later_entries:
                return False
            observed = set(artifact.get("observed_executions") or [])
            if not observed:
                return False
            if any(execution not in claimed_by_other for execution in observed):
                return False
        return True

    def _ledger_history_problem(
        self, ledger: dict, history: dict, options: BatchOptions
    ) -> Optional[str]:
        entries = ledger.get("entries") or []
        by_execution = history["by_execution"]
        claimed: set[str] = set()
        pending_tasks: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                return "LEDGER_ENTRY"
            task_id = entry.get("task_id")
            execution = entry.get("execution_id")
            actual = entry.get("actual")
            status = entry.get("status")
            lower = entry.get("lower_bound")
            upper = entry.get("upper_bound")
            charge = entry.get("budget_charge")
            if _is_plain_int(actual) and _is_plain_int(lower) \
                    and lower > actual:
                return "ENTRY_BOUND_MISMATCH"
            if _is_plain_int(actual) and _is_plain_int(upper) \
                    and upper < actual:
                return "ENTRY_BOUND_MISMATCH"
            if _is_plain_int(lower) and _is_plain_int(upper) \
                    and upper < lower:
                return "ENTRY_BOUND_MISMATCH"
            if _is_plain_int(actual) and _is_plain_int(charge) \
                    and entry.get("uncertain") is not True \
                    and charge < actual:
                return "ENTRY_CHARGE_MISMATCH"
            if actual is None and status == "RESERVED":
                pending_tasks.add(str(task_id))
            if execution is not None:
                if not isinstance(execution, str) \
                        or _safe_execution(execution) is None:
                    return "ENTRY_EXECUTION_INVALID"
                claimed.add(execution)
                record = by_execution.get(execution)
                if record == "CONFLICT":
                    return "ENTRY_EXECUTION_MISSING"
                if record is None:
                    # 中断/异常等已标记不确定且未确认实际用量的条目，
                    # 可能只有运行开始依据而没有正式记录，按预留上限保守保留。
                    if entry.get("uncertain") is True and actual is None:
                        continue
                    return "ENTRY_EXECUTION_MISSING"
                if record.get("task_id") != task_id:
                    return "ENTRY_TASK_MISMATCH"
                if not entry.get("uncertain") is True and _is_plain_int(actual):
                    if actual != record.get("model_calls"):
                        return "ENTRY_CALL_MISMATCH"
                if status == "COMMITTED" \
                        and record.get("seal_status") != "COMMITTED":
                    return "ENTRY_STATUS_MISMATCH"
                if status == "FAILED_RECORDED" \
                        and record.get("seal_status") != "FAILED_RUN":
                    return "ENTRY_STATUS_MISMATCH"
                lower = entry.get("lower_bound")
                if _is_plain_int(lower) and _is_plain_int(actual) \
                        and actual < lower:
                    return "ENTRY_BOUND_MISMATCH"
                charge = entry.get("budget_charge")
                if _is_plain_int(charge) and _is_plain_int(actual) \
                        and charge < actual:
                    return "ENTRY_CHARGE_MISMATCH"
                if _is_plain_int(charge) and charge < record.get("model_calls", 0) \
                        and entry.get("uncertain") is not True:
                    return "ENTRY_CHARGE_UNDERCOUNT"
            else:
                if actual is not None and actual != 0:
                    return "ENTRY_EXECUTION_MISSING"
                if actual == 0 and status not in (
                    "RESERVED", "RESERVATION_RELEASED", "RECONCILE_INVALID",
                    "RESERVATION_UNCERTAIN",
                ):
                    if not self._zero_call_entry_allowed(
                        entry, entries, history
                    ):
                        return "ENTRY_ZERO_CALL_UNVERIFIED"
                    continue
                if status == "RESERVATION_RELEASED":
                    if not self._released_reservation_allowed(
                        entry, entries, history
                    ):
                        task_scan = history["by_task"].get(str(task_id))
                        if task_scan and task_scan["entries"]:
                            return "ENTRY_RECORD_UNLINKED"
                        return "ENTRY_RESERVATION_UNVERIFIED"
                    continue
                if status == "RESERVED" or actual is None:
                    continue
                # 已释放/结束但无执行身份：该题不得存在真实记录。
                task_scan = history["by_task"].get(str(task_id))
                if task_scan and task_scan["entries"]:
                    return "ENTRY_RECORD_UNLINKED"
        for record in history["records"]:
            execution = record["execution_id"]
            if execution in claimed:
                continue
            # 仅允许崩溃后残留的 RESERVED 预留与未归属记录对应，
            # 由随后 _reconcile_pending 按真实记录精确恢复。
            if record["task_id"] in pending_tasks:
                continue
            return "RECORD_UNTRACKED"
        return None

    # ==================================================================
    # 批量锁
    # ==================================================================
    def _acquire_lock(self, options: BatchOptions) -> dict:
        scope_dir = self._scope_dir(options.experiment_id, options.system_id)
        try:
            if scope_dir.is_symlink():
                return {
                    "state": "busy", "owner": None,
                    "reason": "BATCH_LOCK_ACTIVE",
                    "detail": "批量状态目录被重定向，未调用模型",
                }
            scope_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            return {
                "state": "busy", "owner": None,
                "reason": "BATCH_STATE_UNAVAILABLE",
                "detail": "批量状态目录不可创建，未调用模型",
            }
        if scope_dir.is_symlink():
            return {
                "state": "busy", "owner": None,
                "reason": "BATCH_LOCK_ACTIVE",
                "detail": "批量状态目录被重定向，未调用模型",
            }
        path = scope_dir / "batch.lock"
        now = _utc_now()
        if os.path.lexists(str(path)):
            if path.is_symlink() or not path.is_file():
                return {
                    "state": "busy", "owner": None,
                    "reason": "BATCH_LOCK_ACTIVE",
                    "detail": "同一实验与系统存在无法确认的互斥资源，未调用模型",
                    "warnings": ["BATCH_LOCK_ACTIVE"],
                }
            state, existing = _read_json_file(path)
            if state == "ok" and _lock_fresh(existing):
                return {
                    "state": "busy",
                    "owner": _lock_owner(existing),
                    "reason": "BATCH_LOCK_ACTIVE",
                    "detail": "同一实验与系统已有批量运行持有互斥锁，未调用模型",
                    "warnings": ["BATCH_LOCK_ACTIVE"],
                }
            # 仅凭 TTL 无法证明旧实例已停止：拒绝静默接管，保守要求人工处理。
            code = ("BATCH_LOCK_STALE" if state == "ok"
                    else "BATCH_LOCK_UNVERIFIED")
            return {
                "state": "busy",
                "owner": _lock_owner(existing) if state == "ok" else None,
                "reason": code,
                "detail": "存在过期或无法确认归属的批量锁，无法证明原实例已停止，"
                          "已保守拒绝新增消费并要求人工处理",
                "requires_manual": True,
                "warnings": [code],
            }
        token = uuid.uuid4().hex
        payload = {
            "format_version": BATCH_FORMAT_VERSION,
            "provenance": BATCH_PROVENANCE,
            "kind": "batch_lock",
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "token": token,
            "pid": os.getpid(),
            "model": options.model,
            "created_at": now,
            "updated_at": now,
        }
        if not _atomic_create_json(path, payload):
            state, existing = _read_json_file(path)
            return {
                "state": "busy",
                "owner": _lock_owner(existing) if state == "ok" else None,
                "reason": "BATCH_LOCK_ACTIVE",
                "detail": "批量互斥锁竞争失败或无法确认归属，未调用模型",
                "warnings": ["BATCH_LOCK_ACTIVE"],
            }
        identity = _file_identity(path)
        state, readback = _read_json_file(path)
        if identity is None or state != "ok" or not isinstance(readback, dict) \
                or readback.get("token") != token \
                or readback.get("experiment_id") != options.experiment_id \
                or readback.get("system_id") != options.system_id:
            _unlink_owned(path, identity)
            return {
                "state": "busy", "owner": None,
                "reason": "BATCH_LOCK_UNVERIFIED",
                "detail": "批量互斥锁写入回读校验失败，未调用模型",
                "requires_manual": True,
                "warnings": ["BATCH_LOCK_UNVERIFIED"],
            }
        return {
            "state": "acquired",
            "handle": _LockHandle(
                path=path, token=token, identity=identity,
                experiment_id=options.experiment_id,
                system_id=options.system_id,
            ),
            "recovery": None,
        }

    def _lock_owned(self, handle: _LockHandle) -> bool:
        if handle is None:
            return False
        identity = _file_identity(handle.path)
        if identity is None or identity != handle.identity:
            return False
        state, payload = _read_json_file(handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return False
        if payload.get("token") != handle.token:
            return False
        if payload.get("experiment_id") != handle.experiment_id \
                or payload.get("system_id") != handle.system_id:
            return False
        return True

    def _heartbeat(self, handle: _LockHandle) -> bool:
        """更新锁心跳并复核所有权与文件身份；失败必须保守停止。"""
        if not self._lock_owned(handle):
            return False
        state, payload = _read_json_file(handle.path)
        if state != "ok" or not isinstance(payload, dict) \
                or payload.get("token") != handle.token:
            return False
        payload = dict(payload)
        payload["updated_at"] = _utc_now()
        try:
            data = _json_bytes(payload)
        except (TypeError, ValueError):
            return False
        descriptor: Optional[int] = None
        try:
            descriptor = os.open(
                str(handle.path),
                os.O_RDWR | getattr(os, "O_BINARY", 0),
            )
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino) != handle.identity:
                return False
            os.lseek(descriptor, 0, os.SEEK_SET)
            os.ftruncate(descriptor, 0)
            view = memoryview(data)
            offset = 0
            while offset < len(data):
                written = os.write(descriptor, view[offset:])
                if written <= 0:
                    raise OSError("short lock write")
                offset += written
            os.fsync(descriptor)
        except OSError:
            return False
        finally:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        if _file_identity(handle.path) != handle.identity:
            return False
        read_state, readback = _read_json_file(handle.path)
        return read_state == "ok" and readback == payload

    def _release_lock(self, handle: Optional[_LockHandle]) -> None:
        if handle is None or not self._lock_owned(handle):
            return
        # 删除前再次确认身份与令牌，避免误删被替换的锁。
        if _file_identity(handle.path) != handle.identity:
            return
        try:
            os.unlink(str(handle.path))
        except OSError:
            pass

    # ==================================================================
    # 运行记录读取（只读）
    # ==================================================================
    def _task_record_for_result(
        self, options: BatchOptions, task_id: str,
        execution_id: Optional[str],
    ) -> Optional[dict]:
        """读取本次可信运行结果对应的已验证记录，用于系统性故障分类。"""
        if not isinstance(execution_id, str) \
                or _safe_execution(execution_id) is None:
            return None
        scan = self._scan_task_records_detailed(
            options.experiment_id, options.system_id, task_id
        )
        if scan["status"] not in ("ok", "empty"):
            return None
        matches: list[dict] = []
        for item in scan["entries"]:
            record = item["record"]
            if record.get("execution_id") != execution_id:
                continue
            problems = _record_problems(
                record, filename=item["filename"],
                experiment_id=options.experiment_id,
                system_id=options.system_id,
                task_id=task_id,
            )
            if problems:
                return None
            matches.append(record)
        if not matches:
            return None
        first = matches[0]
        if any(not _record_same_content(first, other) for other in matches[1:]):
            return None
        return first

    # ==================================================================
    # 结果构造
    # ==================================================================
    def _contract_invalid(
        self, code: str, *, read_only: bool, detail: str = "批量参数不合法，未调用模型"
    ) -> dict:
        return {
            "status": "CONTRACT_INVALID",
            "exit_code": EXIT_USAGE,
            "reason": code,
            "detail": detail,
            "read_only": read_only,
            "tasks": [],
            "warnings": ["INVALID_ARGUMENT"],
            "requires_review": True,
            "requires_manual_handling": False,
            "stop_batch": False,
        }

    def _preflight_failed(
        self, reason: str, detail: str, *, read_only: bool
    ) -> dict:
        return {
            "status": "PREFLIGHT_FAILED",
            "exit_code": EXIT_PREFLIGHT,
            "reason": reason,
            "detail": detail,
            "read_only": read_only,
            "tasks": [],
            "warnings": [reason],
            "requires_review": False,
            "requires_manual_handling": False,
            "stop_batch": False,
        }

    def _manual_result(
        self, reason: str, detail: str, *, read_only: bool,
        warnings: Optional[list[str]] = None,
    ) -> dict:
        merged = list(warnings or [])
        merged.append(reason)
        return {
            "status": "NEEDS_REVIEW",
            "exit_code": EXIT_INTEGRITY,
            "reason": reason,
            "detail": detail,
            "read_only": read_only,
            "tasks": [],
            "counts": {
                "ran": 0, "committed": 0, "failed": 0,
                "seal_failed": 0, "skipped_committed": 0,
                "skipped_failed": 0, "busy": 0, "manual": 1,
                "budget_stopped": 0,
            },
            "session": {"model_calls": 0, "elapsed_seconds": 0.0},
            "warnings": merged,
            "requires_review": True,
            "requires_manual_handling": True,
            "stop_batch": True,
        }

    def _ledger_failure(
        self, options: BatchOptions, warnings: list[str]
    ) -> dict:
        merged = list(warnings) + ["BATCH_LEDGER_WRITE_FAILED"]
        return {
            "status": "NEEDS_REVIEW",
            "exit_code": EXIT_INTEGRITY,
            "reason": "BATCH_LEDGER_WRITE_FAILED",
            "detail": "批量台账无法可靠持久化，已停止后续付费执行",
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "read_only": False,
            "tasks": [],
            "warnings": merged,
            "requires_review": True,
            "requires_manual_handling": True,
            "stop_batch": True,
        }


# ---------------------------------------------------------------------------
# 状态判定
# ---------------------------------------------------------------------------
def _disposition(inspected: dict) -> tuple[str, Optional[str], str]:
    """按 7B 综合状态给出批量动作（既不重跑已付费题，也不争抢进行中题）。"""
    status = inspected.get("status") if isinstance(inspected, dict) else None
    reason = inspected.get("reason")
    if status == "COMMITTED":
        if inspected.get("submission_verified") is not True:
            return (ACTION_SKIP_MANUAL, "SUBMISSION_UNVERIFIED",
                    "已存在正式答卷但磁盘完整性未通过，禁止自动重跑")
        if inspected.get("version_verified") is not True:
            return (ACTION_SKIP_MANUAL, "PUBLIC_TASK_VERSION_UNVERIFIED",
                    "已存在正式答卷但当前公开任务版本未验证，禁止自动重跑")
        if inspected.get("requires_review") is True:
            return (ACTION_SKIP_MANUAL, reason or "COMMITTED_REQUIRES_REVIEW",
                    "已存在正式答卷但需要人工复核，禁止自动重跑")
        if inspected.get("accounting_complete") is not True:
            return (ACTION_SKIP_MANUAL, "ACCOUNTING_INCOMPLETE",
                    "已存在正式答卷但计量不完整，禁止作为可信成功汇总")
        return (ACTION_SKIP_COMMITTED, None,
                "已有通过完整性与当前版本核验的正式答卷，未新增模型调用")
    if status == "NOT_STARTED":
        return (ACTION_RUN, None, "尚未开始，符合条件后允许调用 TaskRunner.run")
    if status == "FAILED_RECORDED":
        return (ACTION_SKIP_FAILED, reason or "EXISTING_FAILED_RUN",
                "已存在失败运行记录，保留证据且不自动重跑")
    if status == "BUSY":
        return (ACTION_SKIP_BUSY, reason or "RUN_IN_PROGRESS",
                "同一题号已有运行在进行，本批量不争抢、不重复运行")
    if status == "INTERRUPTED":
        return (ACTION_SKIP_MANUAL, reason or "EXISTING_INTERRUPTED",
                "存在中断依据，禁止自动重跑，需人工复核")
    if status == "NEEDS_REVIEW":
        return (ACTION_SKIP_MANUAL, reason or "EXISTING_NEEDS_REVIEW",
                "既有状态需要人工复核，禁止自动重跑或覆盖")
    return (ACTION_SKIP_MANUAL, reason or "UNEXPECTED_STATUS",
            "无法确认既有状态，按需人工处理对待")


def _systemic_stop(result: dict, record: Optional[dict] = None) -> Optional[dict]:
    """区分普通单题失败与必须停止后续付费执行的系统性故障。"""
    status = result.get("status")
    if result.get("stop_batch") is True:
        return {"reason": _safe_code(result.get("reason"))
                or "STOP_BATCH_REQUESTED"}
    if result.get("requires_manual_handling") is True:
        return {"reason": _safe_code(result.get("reason"))
                or "REQUIRES_MANUAL_HANDLING"}
    if result.get("accounting_trusted") is False:
        return {"reason": "ACCOUNTING_UNTRUSTED"}
    if status in _STOP_STATUSES:
        return {"reason": _safe_code(result.get("reason")) or str(status)}
    if status == "FAILED_RECORDED":
        summary = result.get("record") if isinstance(result.get("record"), dict) else {}
        category = summary.get("category") or result.get("reason")
        if isinstance(record, dict):
            category = record.get("outcome_category") or category
        if category == "INFRASTRUCTURE":
            return {"reason": "INFRASTRUCTURE_FAILURE",
                    "warning": "BATCH_INFRASTRUCTURE_FAILURE"}
        if category == "MODEL_FAILURE" or (
            isinstance(record, dict) and record.get("run_status") == "MODEL_ERROR"
        ) or result.get("reason") == "MODEL_FAILURE":
            if not isinstance(record, dict):
                return {"reason": "MODEL_FAILURE_RECORD_UNVERIFIED",
                        "warning": "BATCH_SYSTEMIC_FAILURE_UNVERIFIED"}
            requests = record.get("model_requests")
            if not isinstance(requests, list):
                return {"reason": "MODEL_FAILURE_RECORD_UNVERIFIED",
                        "warning": "BATCH_SYSTEMIC_FAILURE_UNVERIFIED"}
            hits: list[str] = []
            for item in requests:
                if not isinstance(item, dict):
                    continue
                token = item.get("status")
                if isinstance(token, str) and token in _SYSTEMIC_MODEL_STATUSES:
                    hits.append(token)
            if hits:
                return {
                    "reason": "BATCH_SYSTEMIC_MODEL_FAILURE",
                    "warning": "BATCH_SYSTEMIC_MODEL_FAILURE",
                    "model_status": _safe_code(hits[0]),
                }
            # 普通模型请求错误/结构失败等：计量可信时按原规则继续。
            return None
    return None


def _apply_result_to_entry(
    entry: dict, result: Any, options: BatchOptions, *,
    unexpected: bool = False,
) -> None:
    """把运行结果写入台账条目：区分可信实际值、下界、未知与预留上限。"""
    reserved = entry.get("reserved")
    reserved = reserved if _is_plain_int(reserved) else options.max_model_calls
    status = _safe_code(result.get("status")) if isinstance(result, dict) else None
    status = status or "UNKNOWN"
    raw_calls = result.get("model_calls") if isinstance(result, dict) else None
    calls_known = raw_calls if _is_plain_int(raw_calls) and raw_calls >= 0 else None
    trusted_flag = result.get("accounting_trusted") if isinstance(result, dict) \
        else None
    actual: Optional[int] = None
    lower: Optional[int] = None
    upper = reserved
    charge = reserved
    uncertain = True
    basis = "RESERVATION_UPPER_BOUND"
    if unexpected:
        basis = "EXCEPTION_UPPER_BOUND"
    elif status in ("COMMITTED", "FAILED_RECORDED") \
            and trusted_flag is True and calls_known is not None:
        actual = calls_known
        lower = calls_known
        upper = max(calls_known, reserved)
        charge = calls_known
        uncertain = False
        basis = "TRUSTED_RESULT"
    elif status in _ZERO_CALL_STATUSES and trusted_flag is not True:
        # Runner 合同明确这些状态尚未产生任何模型调用。
        actual = 0
        lower = 0
        upper = 0
        charge = 0
        uncertain = False
        basis = "ZERO_CALL_CONFIRMED"
    else:
        # 中断/异常/封存失败等：默认 0 不可当成已确认零消费。
        lower = calls_known if calls_known is not None and calls_known > 0 else None
        upper = max(reserved, lower or 0)
        charge = upper
        uncertain = True
        if status == "INTERRUPTED":
            basis = "INTERRUPTED_UNKNOWN_UPPER_BOUND"
        elif lower is not None:
            basis = "KNOWN_LOWER_BOUND_UPPER_CHARGED"
    entry["actual"] = actual
    entry["lower_bound"] = lower
    entry["upper_bound"] = max(upper, actual or 0, lower or 0)
    entry["budget_charge"] = charge
    entry["uncertain"] = uncertain
    entry["metering_basis"] = basis
    entry["status"] = status
    entry["reason"] = _safe_code(result.get("reason")) \
        if isinstance(result, dict) else None
    entry["execution_id"] = _safe_execution(result.get("execution_id")) \
        if isinstance(result, dict) else None
    entry["accounting_trusted"] = trusted_flag \
        if isinstance(trusted_flag, bool) else None
    entry["finished_at"] = _utc_now()


def _report(
    task_id: str, action: str, status: str, reason: Any, detail: str,
    model_calls: int, *, duration: float = 0.0,
) -> dict:
    return {
        "task_id": task_id,
        "action": action,
        "status": status,
        "reason": _safe_code(reason) if reason is not None else None,
        "detail": detail,
        "model_calls": model_calls if _is_plain_int(model_calls) else 0,
        "duration_seconds": round(float(duration), 6),
    }


def _inspect_execution_id(inspected: dict) -> Optional[str]:
    registry = inspected.get("registry")
    if isinstance(registry, dict):
        execution = _safe_execution(registry.get("execution_id"))
        if execution:
            return execution
    claims = inspected.get("inspect")
    if isinstance(claims, dict):
        return _safe_execution(claims.get("execution_id"))
    return None


def _safe_execution(value: Any) -> Optional[str]:
    if isinstance(value, str) and value and len(value) <= 128 \
            and _SAFE_CODE_RE.fullmatch(value) is not None:
        return value
    return None


# ---------------------------------------------------------------------------
# 台账结构
# ---------------------------------------------------------------------------
def _ledger_problem(ledger: Any, experiment_id: str, system_id: str) -> Optional[str]:
    if not isinstance(ledger, dict):
        return "LEDGER_TYPE"
    if ledger.get("format_version") != BATCH_FORMAT_VERSION:
        return "LEDGER_VERSION"
    if ledger.get("experiment_id") != experiment_id:
        return "LEDGER_EXPERIMENT"
    if ledger.get("system_id") != system_id:
        return "LEDGER_SYSTEM"
    if not isinstance(ledger.get("scope"), dict):
        return "LEDGER_SCOPE"
    entries = ledger.get("entries")
    batches = ledger.get("batches", [])
    if not isinstance(entries, list) or not isinstance(batches, list):
        return "LEDGER_LISTS"
    if len(entries) > MAX_LEDGER_ENTRIES or len(batches) > MAX_LEDGER_BATCHES:
        return "LEDGER_OVERFLOW"
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return "LEDGER_ENTRY"
        entry_id = entry.get("entry_id")
        if not isinstance(entry_id, str) or not entry_id or entry_id in seen:
            return "LEDGER_ENTRY_ID"
        seen.add(entry_id)
        if not is_valid_task_id(entry.get("task_id")):
            return "LEDGER_ENTRY_TASK"
        reserved = entry.get("reserved")
        if not _is_plain_int(reserved) or reserved <= 0:
            return "LEDGER_ENTRY_RESERVED"
        actual = entry.get("actual")
        if actual is not None and (not _is_plain_int(actual) or actual < 0):
            return "LEDGER_ENTRY_ACTUAL"
        if "uncertain" in entry and not isinstance(entry.get("uncertain"), bool):
            return "LEDGER_ENTRY_UNCERTAIN"
        if not isinstance(entry.get("status"), str):
            return "LEDGER_ENTRY_STATUS"
        batch_id = entry.get("batch_id")
        if batch_id is not None and not isinstance(batch_id, str):
            return "LEDGER_ENTRY_BATCH"
        execution = entry.get("execution_id")
        if execution is not None and _safe_execution(execution) is None:
            return "LEDGER_ENTRY_EXECUTION"
        lower = entry.get("lower_bound")
        upper = entry.get("upper_bound")
        charge = entry.get("budget_charge")
        for label, value in (("lower", lower), ("upper", upper),
                             ("charge", charge)):
            if value is not None and (not _is_plain_int(value) or value < 0):
                return f"LEDGER_ENTRY_{label.upper()}"
    batch_seen: set[str] = set()
    for batch in batches:
        if not isinstance(batch, dict):
            return "LEDGER_BATCH"
        batch_id = batch.get("batch_id")
        if not isinstance(batch_id, str) or not batch_id:
            return "LEDGER_BATCH_ID"
        if batch_id in batch_seen:
            return "LEDGER_BATCH_DUPLICATE"
        batch_seen.add(batch_id)
    if not isinstance(ledger.get("created_at"), str):
        return "LEDGER_CREATED"
    return None


def _cumulative(ledger: Optional[dict]) -> dict:
    if not isinstance(ledger, dict):
        return {
            "confirmed_model_calls": 0, "charged_model_calls": 0,
            "pending_entries": 0, "uncertain_entries": 0, "entry_count": 0,
        }
    confirmed = 0
    charged = 0
    pending = 0
    uncertain = 0
    entries = ledger.get("entries") or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        reserved = entry.get("reserved")
        reserved = reserved if _is_plain_int(reserved) and reserved > 0 else 0
        actual = entry.get("actual")
        is_uncertain = entry.get("uncertain") is True
        if actual is None:
            pending += 1
            uncertain += 1
        elif _is_plain_int(actual) and actual >= 0:
            confirmed += actual
            if is_uncertain:
                uncertain += 1
        charge = entry.get("budget_charge")
        if not _is_plain_int(charge) or charge < 0:
            if actual is None:
                charge = reserved
            elif is_uncertain:
                charge = max(actual if _is_plain_int(actual) else 0, reserved)
            else:
                charge = actual if _is_plain_int(actual) else reserved
        if is_uncertain:
            charge = max(charge, reserved)
        charged += charge
    return {
        "confirmed_model_calls": confirmed,
        "charged_model_calls": charged,
        "pending_entries": pending,
        "uncertain_entries": uncertain,
        "entry_count": len(entries),
    }


def _scope_mismatch(existing: Any, current: dict) -> Optional[str]:
    if not isinstance(existing, dict):
        return "scope"
    for key in (
        "model", "model_version", "code_version", "max_model_calls",
        "max_repair_attempts", "model_timeout_seconds", "max_tokens",
        "max_total_model_calls", "tasks_version", "backend_fingerprint",
    ):
        if existing.get(key) != current.get(key):
            return key
    for key in ("code_execution_timeout",):
        left, right = existing.get(key), current.get(key)
        if not (_is_plain_number(left) and _is_plain_number(right)):
            if left != right:
                return key
        elif float(left) != float(right):
            return key
    return None


def _backend_fingerprint(docker: Any) -> Optional[str]:
    if docker is None:
        return None
    try:
        payload = {
            "enabled": bool(getattr(docker, "enabled", False)),
            "image_ref": str(getattr(docker, "image_ref", "")),
            "expected_image_id": str(getattr(docker, "expected_image_id", "")),
            "expected_image_digest": str(
                getattr(docker, "expected_image_digest", "")
            ),
        }
        data = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(data).hexdigest()


def _lock_fresh(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    stamp = _parse_stamp(payload.get("updated_at")) \
        or _parse_stamp(payload.get("created_at"))
    if stamp is None:
        return False
    age = (datetime.now(timezone.utc) - stamp).total_seconds()
    # 允许轻微时钟偏差：仅当明显超过心跳有效期才视为残留锁。
    return -60.0 <= age < BATCH_LOCK_TTL_SECONDS


def _lock_owner(payload: Any) -> Optional[dict]:
    if not isinstance(payload, dict):
        return None
    pid = payload.get("pid")
    return {
        "pid": pid if _is_plain_int(pid) else None,
        "model": _safe_text(payload.get("model"), 128),
        "created_at": payload.get("created_at")
        if isinstance(payload.get("created_at"), str) else None,
        "updated_at": payload.get("updated_at")
        if isinstance(payload.get("updated_at"), str) else None,
    }


def _new_batch_id() -> str:
    return f"batch_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}_" \
           f"{uuid.uuid4().hex[:8]}"


def _batch_detail(status: str, counters: dict) -> str:
    if status == "BATCH_BUDGET_STOPPED":
        return "批量总模型调用预算不足，已按计划停止且未降低单题预算"
    if status == "BATCH_INTERRUPTED":
        return "批量运行被中断，已保存进度，重启后按真实状态恢复"
    if status == "BATCH_STOPPED":
        return "遇到系统性故障或需人工复核状态，已停止后续付费执行"
    return (
        f"批量完成：新运行 {counters['ran']} 题，"
        f"已有可信结果 {counters['skipped_committed']} 题"
    )


# ---------------------------------------------------------------------------
# 记录完整性/计量校验（逐条验证，不可信记录绝不进入可信主统计）
# ---------------------------------------------------------------------------
def _hex_digest_problem(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return True
    return any(ch not in "0123456789abcdefABCDEF" for ch in value)


def _record_problems(
    record: Any, *, filename: str, experiment_id: str,
    system_id: str, task_id: str,
) -> list[str]:
    """完整校验单条持久化记录的字段类型、结构与用量一致性。"""
    problems: list[str] = []
    if not isinstance(record, dict):
        return ["RECORD_TYPE"]
    if record.get("format_version") != RECORD_FORMAT_VERSION:
        problems.append("RECORD_VERSION")
    if record.get("record_type") != "run":
        problems.append("RECORD_TYPE")
    if record.get("experiment_id") != experiment_id:
        problems.append("RECORD_EXPERIMENT")
    if record.get("system_id") != system_id:
        problems.append("RECORD_SYSTEM")
    if record.get("task_id") != task_id:
        problems.append("RECORD_TASK")
    record_id = record.get("record_id")
    if not isinstance(record_id, str) or _safe_code(record_id) is None \
            or filename != f"{record_id}.json":
        problems.append("RECORD_ID")
    execution = record.get("execution_id")
    if _safe_execution(execution) is None:
        problems.append("RECORD_EXECUTION")
    if _safe_code(record.get("seal_status")) is None:
        problems.append("RECORD_SEAL")
    if _hex_digest_problem(record.get("result_digest")):
        problems.append("RECORD_DIGEST")

    counters = record.get("counters")
    counters_ok = isinstance(counters, dict)
    model_calls: Optional[int] = None
    if not counters_ok:
        problems.append("RECORD_COUNTERS")
    else:
        for field in ("model_calls", "tool_calls", "execution_count",
                      "repair_count"):
            value = counters.get(field)
            if not _is_plain_int(value) or value < 0:
                counters_ok = False
                problems.append("RECORD_COUNTERS")
                break
        if counters_ok:
            model_calls = counters["model_calls"]
        counts = counters.get("tool_call_counts")
        if counts is not None:
            if not isinstance(counts, dict):
                problems.append("RECORD_TOOL_COUNTS")
            else:
                for name, value in counts.items():
                    if _safe_code(name) is None \
                            or not _is_plain_int(value) or value < 0:
                        problems.append("RECORD_TOOL_COUNTS")

    validation = record.get("validation")
    if not isinstance(validation, dict):
        problems.append("RECORD_VALIDATION")
    else:
        for name in ("validation_count", "validation_failure_count",
                     "validation_repair_count"):
            value = validation.get(name)
            if not _is_plain_int(value) or value < 0:
                problems.append("RECORD_VALIDATION")

    elapsed = record.get("elapsed_seconds")
    if elapsed is not None:
        if not _is_plain_number(elapsed) or float(elapsed) < 0 \
                or float(elapsed) != float(elapsed) \
                or float(elapsed) in (float("inf"), float("-inf")):
            problems.append("RECORD_ELAPSED")

    accounting = record.get("accounting")
    if not isinstance(accounting, dict) \
            or accounting.get("trusted") is not True \
            or accounting.get("issue") is not None:
        problems.append("RECORD_ACCOUNTING_UNTRUSTED")

    usage = record.get("usage")
    usage_ok = isinstance(usage, dict)
    fields_ok = False
    fields: dict[str, dict] = {}
    calls_total: Optional[int] = None
    complete_calls: Optional[int] = None
    if not usage_ok:
        problems.append("RECORD_USAGE")
    else:
        total_calls = usage.get("calls_total")
        complete = usage.get("calls_with_complete_usage")
        flag_all = usage.get("all_usage_complete")
        flag_fields = usage.get("all_fields_known_for_all_calls")
        raw_fields = usage.get("fields")
        if not _is_plain_int(total_calls) or total_calls < 0:
            problems.append("RECORD_USAGE_CALLS_TOTAL")
            usage_ok = False
        else:
            calls_total = total_calls
        if not _is_plain_int(complete) or complete < 0 \
                or (calls_total is not None and complete > calls_total):
            problems.append("RECORD_USAGE_COMPLETE_CALLS")
            usage_ok = False
        else:
            complete_calls = complete
        if not isinstance(flag_all, bool) or not isinstance(flag_fields, bool):
            problems.append("RECORD_USAGE_FLAGS")
            usage_ok = False
        if not isinstance(raw_fields, dict) \
                or set(raw_fields.keys()) != set(USAGE_FIELDS):
            problems.append("RECORD_USAGE_FIELDS")
            usage_ok = False
        else:
            fields_ok = True
            known_min: Optional[int] = None
            for name in USAGE_FIELDS:
                item = raw_fields.get(name)
                if not isinstance(item, dict) \
                        or any(key not in item
                               for key in ("sum", "known_count",
                                           "missing_count")):
                    problems.append("RECORD_USAGE_FIELD")
                    fields_ok = False
                    continue
                known = item.get("known_count")
                missing = item.get("missing_count")
                total = item.get("sum")
                if not _is_plain_int(known) or known < 0 \
                        or not _is_plain_int(missing) or missing < 0:
                    problems.append("RECORD_USAGE_COUNTS")
                    fields_ok = False
                    continue
                if total is not None \
                        and (not _is_plain_int(total) or total < 0):
                    problems.append("RECORD_USAGE_SUM")
                    fields_ok = False
                    continue
                if known == 0 and total is not None:
                    problems.append("RECORD_USAGE_SUM_WITHOUT_KNOWN")
                    fields_ok = False
                    continue
                if known > 0 and total is None:
                    problems.append("RECORD_USAGE_SUM_MISSING")
                    fields_ok = False
                    continue
                if calls_total is not None and known + missing != calls_total:
                    problems.append("RECORD_USAGE_COUNT_SUM")
                    fields_ok = False
                    continue
                fields[name] = {
                    "sum": total, "known_count": known,
                    "missing_count": missing,
                }
                known_min = known if known_min is None \
                    else min(known_min, known)
            if fields_ok and calls_total is not None \
                    and complete_calls is not None:
                if known_min is not None and complete_calls > known_min:
                    problems.append("RECORD_USAGE_COMPLETE_EXCEEDS")
                expect_all = calls_total > 0 and complete_calls == calls_total
                if flag_all is not expect_all:
                    problems.append("RECORD_USAGE_FLAG_INCONSISTENT")
                expect_fields = calls_total > 0 and all(
                    fields[name]["known_count"] == calls_total
                    for name in USAGE_FIELDS
                )
                if flag_fields is not expect_fields:
                    problems.append("RECORD_USAGE_FLAG_INCONSISTENT")
        if counters_ok and calls_total is not None \
                and model_calls is not None and model_calls != calls_total:
            problems.append("RECORD_USAGE_CALLS_MISMATCH")

    requests = record.get("model_requests")
    requests_ok = isinstance(requests, list)
    if not requests_ok:
        problems.append("RECORD_REQUESTS")
    elif calls_total is not None:
        expected_len = min(calls_total, 256)
        if len(requests) != expected_len:
            problems.append("RECORD_REQUESTS_COUNT")
            requests_ok = False
        else:
            parsed: list[dict] = []
            for entry in requests:
                if not isinstance(entry, dict):
                    problems.append("RECORD_REQUESTS_INVALID")
                    requests_ok = False
                    break
                entry_usage = entry.get("usage")
                if not isinstance(entry_usage, dict) \
                        or any(name not in entry_usage
                               for name in USAGE_FIELDS):
                    problems.append("RECORD_REQUESTS_USAGE")
                    requests_ok = False
                    break
                ok = True
                for name in USAGE_FIELDS:
                    value = entry_usage.get(name)
                    if value is not None and (
                        not _is_plain_int(value) or value < 0
                    ):
                        ok = False
                        break
                if not ok:
                    problems.append("RECORD_REQUESTS_USAGE")
                    requests_ok = False
                    break
                parsed.append(entry_usage)
            if requests_ok and len(requests) == calls_total \
                    and fields_ok and complete_calls is not None:
                for name in USAGE_FIELDS:
                    values = [
                        usage_row[name] for usage_row in parsed
                        if usage_row.get(name) is not None
                    ]
                    item = fields[name]
                    if len(values) != item["known_count"]:
                        problems.append("RECORD_REQUESTS_KNOWN_MISMATCH")
                        continue
                    if values:
                        if sum(values) != item["sum"]:
                            problems.append("RECORD_REQUESTS_SUM_MISMATCH")
                    elif item["sum"] is not None:
                        problems.append("RECORD_REQUESTS_SUM_MISMATCH")
                complete_seen = sum(
                    1 for usage_row in parsed
                    if all(_is_plain_int(usage_row.get(name))
                           and usage_row.get(name) >= 0
                           for name in USAGE_FIELDS)
                )
                if complete_seen != complete_calls:
                    problems.append("RECORD_REQUESTS_COMPLETE_MISMATCH")
    # 去重保持稳定顺序。
    return sorted(set(problems), key=problems.index) if problems else []


def _observed_conditions(records: list[Any]) -> dict:
    """从可信记录提取观察值；响应模型别名只单列，不当作请求名不符。"""
    models: set[str] = set()
    requested_models: set[str] = set()
    response_models: set[str] = set()
    budgets: list[dict] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        environment = record.get("environment")
        metadata = environment.get("run_metadata") \
            if isinstance(environment, dict) else None
        fields = metadata.get("fields") \
            if isinstance(metadata, dict) else None
        if isinstance(fields, dict):
            name = _safe_text(fields.get("model_name"), 128)
            if name is not None:
                models.add(name)
            response = _safe_text(fields.get("model_version"), 128)
            if response is not None:
                response_models.add(response)
        record_budgets = record.get("budgets")
        if isinstance(record_budgets, dict):
            calls_total = record_budgets.get("model_calls_total")
            repairs_total = record_budgets.get("repair_attempts_total")
            budgets.append({
                "model_calls_total": calls_total
                if _is_plain_int(calls_total) and calls_total > 0 else None,
                "repair_attempts_total": repairs_total
                if _is_plain_int(repairs_total) and repairs_total >= 0
                else None,
            })
        requests = record.get("model_requests")
        if isinstance(requests, list):
            for request in requests:
                if not isinstance(request, dict):
                    continue
                req = _safe_text(request.get("requested_model"), 128)
                if req is not None:
                    requested_models.add(req)
                resp = _safe_text(request.get("response_model"), 128)
                if resp is not None:
                    response_models.add(resp)
    return {
        "model_names": sorted(models),
        "requested_models": sorted(requested_models),
        "response_models": sorted(response_models),
        "budgets": budgets,
    }


def _condition_conflicts(declared_scope: Any, observed: dict) -> list[dict]:
    """比较声明固定条件与可信记录观察值，仅报可证实矛盾。"""
    conflicts: list[dict] = []
    if not isinstance(declared_scope, dict):
        return conflicts
    declared_model = declared_scope.get("model")
    observed_models = set(observed.get("model_names") or []) \
        | set(observed.get("requested_models") or [])
    if observed_models and isinstance(declared_model, str):
        outliers = sorted(
            name for name in observed_models if name != declared_model
        )
        if outliers:
            conflicts.append({
                "field": "model",
                "declared": declared_model,
                "observed": sorted(observed_models),
                "outliers": outliers,
                "source": "trusted_records_requested_model",
                "response_models_ignored": sorted(
                    observed.get("response_models") or []
                ),
            })
    budgets = observed.get("budgets") or []
    observed_calls = sorted({
        item.get("model_calls_total") for item in budgets
        if isinstance(item, dict)
        and _is_plain_int(item.get("model_calls_total"))
    })
    declared_calls = declared_scope.get("max_model_calls")
    if observed_calls and _is_plain_int(declared_calls) \
            and any(value != declared_calls for value in observed_calls):
        conflicts.append({
            "field": "max_model_calls",
            "declared": declared_calls,
            "observed": observed_calls,
            "source": "trusted_records_budgets",
        })
    observed_repairs = sorted({
        item.get("repair_attempts_total") for item in budgets
        if isinstance(item, dict)
        and _is_plain_int(item.get("repair_attempts_total"))
    })
    declared_repairs = declared_scope.get("max_repair_attempts")
    if observed_repairs and _is_plain_int(declared_repairs) \
            and any(value != declared_repairs for value in observed_repairs):
        conflicts.append({
            "field": "max_repair_attempts",
            "declared": declared_repairs,
            "observed": observed_repairs,
            "source": "trusted_records_budgets",
        })
    return conflicts


def _record_same_content(left: dict, right: dict) -> bool:
    keys = (
        "format_version", "experiment_id", "system_id", "task_id",
        "execution_id", "run_status", "seal_status", "outcome_category",
        "result_digest", "counters", "validation", "usage",
        "model_requests", "elapsed_seconds", "accounting", "artifacts",
        "public_task",
    )
    try:
        left_bytes = _json_bytes(
            {key: left.get(key) for key in keys}
        )
        right_bytes = _json_bytes(
            {key: right.get(key) for key in keys}
        )
    except (TypeError, ValueError):
        return False
    return left_bytes == right_bytes


def _record_after(started_at: Any, created_at: Any) -> bool:
    if not isinstance(started_at, str) or not isinstance(created_at, str):
        return True
    return created_at >= started_at
