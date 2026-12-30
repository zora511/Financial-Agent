"""任务 7B：单题运行编排、运行前检查、运行身份预登记与防重复付费。

职责边界：
- 只做编排：运行条件检查、独占运行资格、execution_id 预登记、Harness 调用与
  Recorder 封存衔接；不重新实现工具、执行器、模型客户端、Harness、Schema
  校验、Token 统计或答卷封存。
- 导入与构造均不联网、不探测 Docker、不读写实验目录、不调用模型。
- 默认拒绝真实付费运行：未显式授权且未注入可信客户端时不产生任何模型请求。

可靠性要点：
- 输入摘要以工作区准备完成时的固定基准为准，之后任何变化都拒绝启动模型；
  运行元数据使用同一固定摘要，不在工作区清理后重新读取。
- 运行预登记带独立 claim_id 与文件身份（dev/ino），每次更新前核对所有权、
  前置阶段与不可变字段，绝不覆盖他人的合法 JSON。
- run / inspect / verify 共用同一套综合判定，区分"磁盘答卷完整"与
  "符合当前公开任务版本及本次运行登记"。
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import platform
import re
import stat
import tempfile
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .config import AgentConfig
from .executor import ExecutionBackend
from .harness import AgentHarness
from .recorder import (
    SUCCESS_STATUS,
    ExperimentRecorder,
    RecorderError,
)
from .task_loader import TaskBankError, TaskLoader, TaskNotFoundError, is_valid_task_id
from .workspace import WorkspaceError, WorkspaceManager

__all__ = [
    "CheckOptions",
    "RunnerError",
    "RunOptions",
    "TaskRunner",
    "RUN_FORMAT_VERSION",
    "EXIT_OK",
    "EXIT_USAGE",
    "EXIT_PREFLIGHT",
    "EXIT_BUSY",
    "EXIT_RUN_FAILED",
    "EXIT_SEAL_FAILED",
    "EXIT_INTEGRITY",
    "EXIT_CODE_HELP",
    "visible_public_task",
]

# 运行预登记文件格式版本。
RUN_FORMAT_VERSION = "7B.2"
# 7B 运行记录来源标记（写入 run_metadata.notes，用于区分历史 7A 记录）。
RUNNER_PROVENANCE = "RUNNER_7B_V1"
# 运行预登记目录名（独立于 submissions/records/manifests/_locks/_staging）。
RUN_REGISTRY_DIRNAME = "_runs"
# 视为"仍在进行"的运行阶段。
_ACTIVE_STAGES = frozenset({"REGISTERED", "RUNNING"})
# 全部合法运行阶段。
_KNOWN_CLAIM_STAGES = frozenset({
    "REGISTERED", "RUNNING", "RESULT_PERSISTED", "RECORD_FAILED", "ABORTED",
})
# 运行资格新鲜期：超过该时长仍未进入终态，视为中断待人工处理。
RUN_CLAIM_TTL_SECONDS = 900.0
# 标识符规范（与实验记录保持一致的安全字符集）。
_ID_TOKEN_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
# 可信 execution_id 规范（由本模块生成）。
_EXECUTION_ID_RE = re.compile(r"\Arun_[0-9]{8}T[0-9]{12}Z_[0-9a-f]{16}\Z")
# 需要人工复核的运行状态。
_REVIEW_STATUSES = frozenset({
    "NEEDS_REVIEW", "INTERRUPTED", "SEAL_FAILED", "CONTRACT_INVALID",
})
_O_BINARY = getattr(os, "O_BINARY", 0)

# 明显凭据形态（避免敏感值进入预登记、记录或输出）。
_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)bearer\s+\S+"),
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)(api[_-]?key|secret|passwd|password|token)\s*[:=]\s*\S+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"[A-Fa-f0-9]{40,}"),
)

# ---------------------------------------------------------------------------
# 退出码合同（供 7C 程序稳定调用）
# ---------------------------------------------------------------------------
EXIT_OK = 0            # 正常完成或已存在有效结果
EXIT_USAGE = 2         # 参数错误
EXIT_PREFLIGHT = 3     # 运行条件不足
EXIT_BUSY = 4          # 已有运行或待恢复
EXIT_RUN_FAILED = 5    # 模型/执行失败（已保存真实失败记录）
EXIT_SEAL_FAILED = 6   # 核验或封存失败
EXIT_INTEGRITY = 7     # 完整性或计量异常

EXIT_CODE_HELP: tuple[tuple[int, str], ...] = (
    (EXIT_OK, "正常完成或已存在有效结果"),
    (EXIT_USAGE, "参数错误"),
    (EXIT_PREFLIGHT, "运行条件不足（未产生任何模型调用）"),
    (EXIT_BUSY, "已有运行在进行、已中断或需人工处理"),
    (EXIT_RUN_FAILED, "模型或执行失败（已保存真实失败记录）"),
    (EXIT_SEAL_FAILED, "结构核验或答卷封存失败"),
    (EXIT_INTEGRITY, "完整性或计量异常"),
)

# 运行状态到退出码的固定映射。
_EXIT_BY_STATUS = {
    "COMMITTED": EXIT_OK,
    "ALREADY_COMMITTED": EXIT_OK,
    "PREFLIGHT_FAILED": EXIT_PREFLIGHT,
    "NOT_STARTED": EXIT_PREFLIGHT,
    "BUSY": EXIT_BUSY,
    "RUNNING": EXIT_BUSY,
    "INTERRUPTED": EXIT_BUSY,
    "NEEDS_REVIEW": EXIT_INTEGRITY,
    "FAILED_RECORDED": EXIT_RUN_FAILED,
    "SEAL_FAILED": EXIT_SEAL_FAILED,
    "CONTRACT_INVALID": EXIT_USAGE,
}

# 检查项状态。
CHECK_PASSED = "passed"
CHECK_FAILED = "failed"
CHECK_NOT_CHECKED = "not_checked"
CHECK_NEEDS_REAL_ENV = "needs_real_environment"


class RunnerError(ValueError):
    """运行参数或编排条件不合法时抛出（附带稳定错误码）。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_digest(payload: Any) -> str:
    """对载荷做规范化 JSON 摘要（键序无关、UTF-8、无多余空白）。"""
    text = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def visible_public_task(public_task: Any) -> dict:
    """返回工作区投放后的公开任务形式（输入路径只保留文件名）。

    与 WorkspaceManager 的投放形式保持一致，用于在不创建工作区时也能比较
    已封存版本与当前题库版本；两种载荷不得混用。
    """
    if not isinstance(public_task, dict):
        raise RunnerError("PUBLIC_TASK_INVALID", "公开任务必须是字典")
    visible = copy.deepcopy(public_task)
    task = visible.get("task")
    if not isinstance(task, dict):
        raise RunnerError("PUBLIC_TASK_INVALID", "公开任务缺少 task 对象")
    inputs = task.get("inputs")
    if isinstance(inputs, list):
        for item in inputs:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                item["path"] = item["path"].replace("\\", "/").rsplit("/", 1)[-1]
    return visible


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_credential_shape(text: str) -> bool:
    """判断文本是否明显像凭据（密钥、Bearer、长随机串等）。"""
    return any(pattern.search(text) is not None for pattern in _CREDENTIAL_PATTERNS)


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _validate_token(value: Any, label: str) -> str:
    if not isinstance(value, str) or _ID_TOKEN_RE.fullmatch(value) is None:
        raise RunnerError(
            "INVALID_IDENTIFIER",
            f"{label} 必须是 1-64 位字母、数字、下划线、点或短横线",
        )
    if _has_control_chars(value) or _has_credential_shape(value):
        raise RunnerError("INVALID_IDENTIFIER", f"{label} 含不允许的敏感或控制字符")
    return value


def _validate_model_name(model: Any) -> str:
    if not isinstance(model, str) or not model.strip():
        raise RunnerError("MODEL_REQUIRED", "必须显式指定模型 ID")
    if model != model.strip() or len(model) > 128 or _has_control_chars(model) \
            or any(ch.isspace() for ch in model):
        raise RunnerError("MODEL_INVALID", "模型 ID 格式非法")
    if _has_credential_shape(model):
        raise RunnerError("MODEL_INVALID", "模型 ID 不得包含凭据形态内容")
    return model


def _validate_optional_label(value: Any, label: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 128 \
            or _has_control_chars(value) or value != value.strip() \
            or any(ch.isspace() for ch in value):
        raise RunnerError("INVALID_LABEL", f"{label} 格式非法")
    if _has_credential_shape(value):
        raise RunnerError("INVALID_LABEL", f"{label} 不得包含凭据形态内容")
    return value


def _validate_budgets(
    max_model_calls: Any, max_repair_attempts: Any, code_execution_timeout: Any
) -> None:
    if not _is_plain_int(max_model_calls) or max_model_calls <= 0:
        raise RunnerError("INVALID_BUDGET", "max_model_calls 必须为正整数")
    if not _is_plain_int(max_repair_attempts) or max_repair_attempts < 0:
        raise RunnerError("INVALID_BUDGET", "max_repair_attempts 必须为非负整数")
    if isinstance(code_execution_timeout, bool) \
            or not isinstance(code_execution_timeout, (int, float)) \
            or not math.isfinite(float(code_execution_timeout)) \
            or float(code_execution_timeout) <= 0:
        raise RunnerError("INVALID_BUDGET", "code_execution_timeout 必须为有限正数")


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, indent=2, sort_keys=True,
    ).encode("utf-8") + b"\n"


def _created_identity(descriptor: Optional[int]) -> Optional[tuple[int, int]]:
    """通过可信 os.fstat 记录本轮创建的普通文件身份。"""
    if descriptor is None:
        return None
    try:
        info = os.fstat(descriptor)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return (int(info.st_dev), int(info.st_ino))


def _remove_if_own(path: Path, identity: Optional[tuple[int, int]]) -> bool:
    """仅在确认路径仍是本轮创建的文件时才清理，否则保留现场。"""
    if identity is None:
        return False
    current = _file_identity(path)
    if current is None or current != identity:
        return False
    try:
        os.unlink(str(path))
    except OSError:
        return False
    return True


def _write_exclusive_bytes(path: Path, data: bytes) -> bool:
    """独占创建 → 完整写入 → fsync → 回读逐字节校验。

    任何失败只清理仍属于本轮创建的文件；同名替换、目录、链接或身份不可确认
    一律保留现场并安全失败。
    """
    if os.path.lexists(str(path)):
        return False
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(
            str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY + _O_BINARY, 0o600
        )
    except OSError:
        return False
    identity = _created_identity(descriptor)
    written = False
    try:
        offset = 0
        while offset < len(data):
            chunk = os.write(descriptor, data[offset:])
            if not isinstance(chunk, int) or chunk <= 0:
                break
            offset += chunk
        if offset == len(data):
            os.fsync(descriptor)
            written = True
    except OSError:
        written = False
    finally:
        try:
            os.close(descriptor)
        except OSError:
            written = False
    if not written:
        _remove_if_own(path, identity)
        return False
    try:
        with open(path, "rb") as handle:
            readback = handle.read()
    except OSError:
        readback = None
    if readback != data or _file_identity(path) != identity:
        # 内容不一致或身份已被替换：绝不认领，只清理仍属于本轮的文件。
        _remove_if_own(path, identity)
        return False
    return True


def _safe_read_json(path: Path) -> tuple[str, Any]:
    """读取 JSON，返回 (state, payload)：ok / missing / unreadable。"""
    try:
        if not path.is_file():
            return "missing", None
        with open(path, "rb") as handle:
            raw = handle.read()
        return "ok", json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeError):
        return "unreadable", None


def _is_reparse_point(path: Path) -> bool:
    try:
        if os.path.islink(str(path)):
            return True
        st = os.lstat(str(path))
    except OSError:
        return False
    attributes = getattr(st, "st_file_attributes", 0)
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(flag) and bool(attributes & flag)


def _file_identity(path: Path) -> Optional[tuple[int, int]]:
    """返回普通文件的 (st_dev, st_ino)，链接、重定向或不可访问时返回 None。"""
    try:
        if _is_reparse_point(path):
            return None
        info = os.stat(str(path), follow_symlinks=False)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return (int(info.st_dev), int(info.st_ino))


def _real_dir_matches(path: Path) -> bool:
    try:
        lexical = os.path.abspath(path)
        real = os.path.realpath(path)
    except OSError:
        return False
    return os.path.normcase(lexical) == os.path.normcase(real)


def _is_within(path: Path, root: Path) -> bool:
    try:
        Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
        return True
    except (ValueError, OSError):
        return False


# ---------------------------------------------------------------------------
# 参数对象
# ---------------------------------------------------------------------------
@dataclass
class RunOptions:
    """单题运行参数（全部由可信控制端显式提供）。"""

    experiment_id: str
    system_id: str
    task_id: str
    model: str
    max_model_calls: int = 12
    max_repair_attempts: int = 3
    code_execution_timeout: float = 120.0
    model_timeout_seconds: float = 60.0
    max_tokens: int = 2048
    allow_real_run: bool = False
    docker: Any = None
    model_version: Optional[str] = None
    code_version: Optional[str] = None

    def validated(self) -> "RunOptions":
        """校验标识符、预算、标签与运行开关；不合法时抛出 RunnerError。"""
        _validate_token(self.experiment_id, "experiment_id")
        _validate_token(self.system_id, "system_id")
        if not is_valid_task_id(self.task_id):
            raise RunnerError("INVALID_TASK_ID", "task_id 必须为大写 Q 加三位数字")
        _validate_model_name(self.model)
        _validate_optional_label(self.model_version, "model_version")
        _validate_optional_label(self.code_version, "code_version")
        _validate_budgets(
            self.max_model_calls, self.max_repair_attempts,
            self.code_execution_timeout,
        )
        if isinstance(self.model_timeout_seconds, bool) \
                or not isinstance(self.model_timeout_seconds, (int, float)) \
                or not math.isfinite(float(self.model_timeout_seconds)) \
                or not 0 < float(self.model_timeout_seconds) <= 300:
            raise RunnerError(
                "INVALID_BUDGET", "model_timeout_seconds 必须是 (0, 300] 内的有限数值"
            )
        if not _is_plain_int(self.max_tokens) \
                or self.max_tokens <= 0 or self.max_tokens > 65536:
            raise RunnerError("INVALID_BUDGET", "max_tokens 必须是 [1, 65536] 内的整数")
        if not isinstance(self.allow_real_run, bool):
            raise RunnerError("INVALID_FLAG", "allow_real_run 必须是布尔值")
        if self.docker is not None and not hasattr(self.docker, "valid"):
            raise RunnerError("INVALID_BACKEND", "docker 配置对象不符合合同")
        return self


@dataclass
class CheckOptions:
    """运行前检查参数；未提供项标记为尚未检查。"""

    task_id: Optional[str] = None
    experiment_id: Optional[str] = None
    system_id: Optional[str] = None
    model: Optional[str] = None
    max_model_calls: Optional[int] = None
    max_repair_attempts: Optional[int] = None
    code_execution_timeout: Optional[float] = None
    docker: Any = None
    probe_workspace: bool = False


@dataclass(frozen=True)
class _Target:
    experiment_id: str
    system_id: str
    task_id: str


@dataclass
class _EvidenceResult:
    """Runner 构造的受控证据结果（不携带任何候选产物）。"""

    report: dict
    artifacts: dict


@dataclass
class _ClaimHandle:
    """本轮独占取得的运行预登记所有权依据。"""

    path: Path
    claim_id: str
    experiment_id: str
    system_id: str
    task_id: str
    stage: str = "REGISTERED"
    execution_id: Optional[str] = None
    identity: Optional[tuple[int, int]] = None
    model: Optional[str] = None
    budgets: Optional[dict] = None
    public_task_digest: Optional[str] = None
    input_digest: Optional[str] = None


class _GuardedBackend(ExecutionBackend):
    """执行前后做轻量登记检查的受控后端包装层（不改变可用性分类）。"""

    def __init__(self, inner: Any, sentinel: "_RunSentinel") -> None:
        self._inner = inner
        self._sentinel = sentinel
        self.run_calls = 0

    @property
    def available(self):
        # 登记异常必须立即在 Harness 的既有运行检查中终止：
        # 位置在模型请求记账之后、决策解析与工具/执行调度之前。
        if self._sentinel.anomaly is not None:
            return False
        try:
            if self._sentinel.evaluate(full=False) is not None:
                return False
        except Exception:
            return False
        try:
            return self._inner.available
        except Exception:
            return False

    def run(self, snapshot, limits):
        reason = self._sentinel.evaluate(full=False)
        if reason:
            # 极端竞态下的兜底：登记已异常则不再执行候选代码。
            return {
                "status": "BACKEND_ERROR",
                "exit_code": -1,
                "timed_out": False,
                "stdout_truncated": False,
                "stderr_truncated": False,
            }
        self.run_calls += 1
        result = self._inner.run(snapshot, limits)
        self._sentinel.evaluate(full=False)
        return result


class _RunSentinel:
    """本轮可信预期的不可变依据与调用前检查回调。"""

    def __init__(
        self, runner: "TaskRunner", handle: "_ClaimHandle", ws: Any, *,
        public_digest: str, input_digest: str, options: RunOptions,
        execution_id: str,
    ) -> None:
        self._runner = runner
        self._handle = handle
        self._ws = ws
        self._public_digest = public_digest
        self._input_digest = input_digest
        # 可信预期直接来自本轮控制端已持有的原始信息，绝不从可变化的 claim 回填。
        self.expected: dict[str, Any] = {
            "claim_id": handle.claim_id,
            "experiment_id": handle.experiment_id,
            "system_id": handle.system_id,
            "task_id": handle.task_id,
            "execution_id": execution_id,
            "model": options.model,
            "budgets": _budget_summary(options),
            "public_task_digest": public_digest,
            "input_digest": input_digest,
        }
        self.anomaly: Optional[str] = None
        self.started = False
        self.full_checks = 0
        self.light_checks = 0

    def prime(self) -> bool:
        """回读验证登记，但只用控制端预期值比对，不采纳磁盘值作为基准。"""
        if self._runner._claim_intact(self._handle) is not None:
            return False
        state, payload = self._runner._read_claim_payload(self._handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return False
        if payload.get("stage") != "RUNNING":
            return False
        return all(payload.get(key) == value
                   for key, value in self.expected.items())

    def evaluate(self, *, full: bool) -> Optional[str]:
        if full:
            self.full_checks += 1
        else:
            self.light_checks += 1
        reason = self._runner._sentinel_check(
            self._handle, self._ws, expected=self.expected,
            public_digest=self._public_digest,
            input_digest=self._input_digest,
            full=full,
        )
        self.note(reason)
        return reason

    def note(self, reason: Optional[str]) -> None:
        if reason and self.anomaly is None:
            self.anomaly = reason

    def before_model_call(self) -> Optional[str]:
        """供 Harness 调用的可信检查：返回 None 通过，返回安全码则拒绝。"""
        reason = self.evaluate(full=not self.started)
        if reason:
            return reason
        self.started = True
        return None


# ---------------------------------------------------------------------------
# 单题编排
# ---------------------------------------------------------------------------
class TaskRunner:
    """单题运行编排器。

    依赖均可注入：任务库、工作区管理器、Recorder 工厂、模型客户端与执行后端。
    注入的客户端/后端视为可信控制端对象；未注入时必须显式授权才能构造真实
    LLMClient 与 DockerBackend。
    """

    def __init__(
        self,
        config: AgentConfig,
        *,
        loader: Optional[TaskLoader] = None,
        workspace_manager: Any = None,
        recorder_factory: Optional[Callable[[str, str], ExperimentRecorder]] = None,
        llm_client: Any = None,
        backend: Any = None,
    ) -> None:
        if not isinstance(config, AgentConfig):
            raise TypeError("config 必须是 AgentConfig 实例")
        self._config = config
        self._loader = loader
        self._loader_cache: Optional[TaskLoader] = None
        self._workspace_manager = workspace_manager
        # 自定义工厂仍按 (experiment_id, system_id) 调用；其预算合同由注入方负责，
        # 必须与本轮 RunOptions 一致。默认工厂按本轮实际预算构造 Recorder。
        self._recorder_factory = recorder_factory
        self._llm_client = llm_client
        self._backend = backend

    # -- 共享依赖 ------------------------------------------------------
    def _task_loader(self) -> TaskLoader:
        if self._loader is not None:
            return self._loader
        if self._loader_cache is None:
            self._loader_cache = TaskLoader(self._config)
        return self._loader_cache

    def _recorder(
        self, experiment_id: str, system_id: str,
        *, config: Optional[AgentConfig] = None,
    ) -> ExperimentRecorder:
        if self._recorder_factory is not None:
            return self._recorder_factory(experiment_id, system_id)
        return ExperimentRecorder(
            config if config is not None else self._config,
            experiment_id=experiment_id, system_id=system_id,
        )

    def _run_config(self, options: RunOptions) -> AgentConfig:
        return replace(
            self._config,
            max_model_calls=options.max_model_calls,
            max_repair_attempts=options.max_repair_attempts,
            code_execution_timeout=float(options.code_execution_timeout),
        )

    # ==================================================================
    # list
    # ==================================================================
    def list_tasks(self) -> dict:
        """列出题库真实题号与公开元信息（不创建目录、不初始化模型）。"""
        loader = self._task_loader()
        items = []
        for task_id in loader.get_task_ids():
            task = loader.get_task(task_id)
            items.append({
                "task_id": task_id,
                "module": task.get("module"),
                "title": task.get("title"),
                "input_count": len(task.get("inputs") or []),
                "output_count": len(task.get("outputs") or []),
            })
        return {
            "status": "LISTED",
            "count": len(items),
            "tasks_version": loader.version,
            "tasks": items,
            "exit_code": EXIT_OK,
        }

    # ==================================================================
    # check
    # ==================================================================
    def check(self, options: Optional[CheckOptions] = None) -> dict:
        """离线运行前检查；不联网、不探测 Docker、不调用模型。"""
        options = options or CheckOptions()
        checks: list[dict] = []

        def add(name: str, state: str, detail: str) -> None:
            checks.append({"name": name, "state": state, "detail": detail})

        # 1. 项目配置有效性。
        if isinstance(self._config, AgentConfig):
            add("project_config", CHECK_PASSED, "配置对象结构有效")
        else:  # pragma: no cover - 构造处已限制类型
            add("project_config", CHECK_FAILED, "配置对象无效")

        # 2. 公开题库可加载。
        loader: Optional[TaskLoader] = None
        try:
            loader = self._task_loader()
            add("task_bank", CHECK_PASSED, f"题库可加载，共 {loader.count} 题")
        except TaskBankError:
            add("task_bank", CHECK_FAILED, "题库不可加载（结构或编码异常）")
        except (OSError, ValueError):
            add("task_bank", CHECK_FAILED, "题库不可读取")

        # 3/4. 指定题号存在性与公开任务结构。
        public_task = None
        if options.task_id is None:
            add("task_id", CHECK_NOT_CHECKED, "未指定题号")
            add("public_task_structure", CHECK_NOT_CHECKED, "未指定题号")
        elif not is_valid_task_id(options.task_id):
            add("task_id", CHECK_FAILED, "题号格式非法")
            add("public_task_structure", CHECK_NOT_CHECKED, "题号非法")
        elif loader is None:
            add("task_id", CHECK_NOT_CHECKED, "题库不可用")
            add("public_task_structure", CHECK_NOT_CHECKED, "题库不可用")
        else:
            try:
                public_task = loader.build_public_task(options.task_id)
                add("task_id", CHECK_PASSED, "题号存在")
            except TaskNotFoundError:
                add("task_id", CHECK_FAILED, "题号不存在于公开题库")
            except (OSError, ValueError):
                add("task_id", CHECK_FAILED, "题号解析失败")
            if public_task is None:
                add("public_task_structure", CHECK_NOT_CHECKED, "题号不可用")
            else:
                problem = _public_task_problem(public_task, options.task_id)
                if problem:
                    add("public_task_structure", CHECK_FAILED, problem)
                else:
                    add("public_task_structure", CHECK_PASSED, "公开任务结构有效")

        # 5. 预算参数。
        budgets = (
            options.max_model_calls, options.max_repair_attempts,
            options.code_execution_timeout,
        )
        if budgets == (None, None, None):
            add("budgets", CHECK_NOT_CHECKED, "未指定预算参数")
        else:
            try:
                _validate_budgets(
                    _DEFAULT_MAX_CALLS if options.max_model_calls is None
                    else options.max_model_calls,
                    _DEFAULT_MAX_REPAIRS if options.max_repair_attempts is None
                    else options.max_repair_attempts,
                    _DEFAULT_TIMEOUT if options.code_execution_timeout is None
                    else options.code_execution_timeout,
                )
                add("budgets", CHECK_PASSED, "预算参数合法")
            except RunnerError:
                add("budgets", CHECK_FAILED, "预算参数非法（类型、正数或有限性）")

        # 6. 模型配置。
        if options.model is None:
            add("model_config", CHECK_NOT_CHECKED, "未指定模型")
        else:
            try:
                _validate_model_name(options.model)
                add("model_config", CHECK_PASSED, "模型 ID 合法")
            except RunnerError:
                add("model_config", CHECK_FAILED, "模型 ID 非法或含敏感形态内容")

        # 7. 可信后端配置完整性（真实可用性需真实环境确认）。
        if options.docker is None:
            add("backend_config", CHECK_NOT_CHECKED, "未提供可信后端配置")
            add("backend_availability", CHECK_NEEDS_REAL_ENV, "需真实 Docker 环境确认")
        elif not bool(getattr(options.docker, "enabled", False)):
            add("backend_config", CHECK_NOT_CHECKED, "后端处于禁用状态")
            add("backend_availability", CHECK_NEEDS_REAL_ENV, "后端禁用，需真实环境确认")
        elif not bool(getattr(options.docker, "valid", lambda: False)()):
            add("backend_config", CHECK_FAILED, "后端配置不完整或非法")
            add("backend_availability", CHECK_NEEDS_REAL_ENV, "配置非法，未执行探测")
        else:
            add("backend_config", CHECK_PASSED, "后端配置结构完整")
            add("backend_availability", CHECK_NEEDS_REAL_ENV, "需真实 Docker 环境确认")

        # 8. 实验目标身份。
        identities = (options.experiment_id, options.system_id, options.task_id)
        if any(item is None for item in identities):
            add("experiment_identity", CHECK_NOT_CHECKED,
                "实验目标身份不完整，未检查")
        else:
            try:
                _validate_token(options.experiment_id, "experiment_id")
                _validate_token(options.system_id, "system_id")
                if not is_valid_task_id(options.task_id):
                    raise RunnerError("INVALID_TASK_ID", "题号格式非法")
                add("experiment_identity", CHECK_PASSED, "实验目标身份合法")
            except RunnerError:
                add("experiment_identity", CHECK_FAILED, "实验目标身份非法")

        # 9. 既有实验状态。
        if options.experiment_id is None or options.system_id is None \
                or options.task_id is None:
            add("experiment_state", CHECK_NOT_CHECKED, "未指定完整的实验目标身份")
        else:
            try:
                recorder = self._recorder(options.experiment_id, options.system_id)
                state = recorder.inspect(options.task_id)
                claim_state, _claim = self._read_claim(
                    options.experiment_id, options.system_id, options.task_id
                )
                allowed = _start_allowed(state.get("status"), claim_state)
                if allowed is True:
                    add("experiment_state", CHECK_PASSED, "既有状态允许启动")
                elif allowed is False:
                    add("experiment_state", CHECK_FAILED, "既有状态不允许启动")
                else:
                    add("experiment_state", CHECK_NOT_CHECKED, "既有状态无法确认")
            except (RecorderError, OSError, ValueError):
                add("experiment_state", CHECK_FAILED, "既有状态不可读取")

        # 10. 可选：真实临时工作区投放检查。
        if options.probe_workspace and options.task_id is not None and public_task:
            checks.append(self._probe_workspace(options.task_id, public_task))
        else:
            add("workspace_probe", CHECK_NOT_CHECKED, "未请求工作区投放检查")

        failed = [item for item in checks if item["state"] == CHECK_FAILED]
        status = "FAILED" if failed else "PASSED"
        return {
            "status": status,
            "checks": checks,
            "failed_count": len(failed),
            "exit_code": EXIT_PREFLIGHT if failed else EXIT_OK,
            "note": "离线检查不代表真实 API 已认证、Docker 已可用或答题已成功",
        }

    def _probe_workspace(self, task_id: str, public_task: dict) -> dict:
        try:
            manager = self._workspace_manager or WorkspaceManager(
                self._config, self._task_loader()
            )
            workspace = manager.prepare(public_task, temporary=True)
            with workspace as ws:
                directory = getattr(ws, "directory", None)
                names = sorted(getattr(ws, "input_filenames", []) or [])
                if directory is None or not names:
                    return {
                        "name": "workspace_probe", "state": CHECK_FAILED,
                        "detail": "工作区未正常投放输入",
                    }
                for name in names:
                    if os.path.basename(name) != name:
                        return {
                            "name": "workspace_probe", "state": CHECK_FAILED,
                            "detail": "投放文件名不符合合同",
                        }
            residual = bool(directory is not None and Path(directory).exists())
            if residual:
                return {
                    "name": "workspace_probe", "state": CHECK_FAILED,
                    "detail": "临时工作区未清理",
                }
            return {
                "name": "workspace_probe", "state": CHECK_PASSED,
                "detail": f"{task_id} 授权输入可正常投放并已清理",
            }
        except (WorkspaceError, OSError):
            return {
                "name": "workspace_probe", "state": CHECK_FAILED,
                "detail": "授权输入投放失败",
            }

    # ==================================================================
    # 综合判定（run / inspect / verify 共用）
    # ==================================================================
    def _visible_or_none(self, task_id: str) -> Optional[dict]:
        try:
            return visible_public_task(
                self._task_loader().build_public_task(task_id)
            )
        except (TaskNotFoundError, TaskBankError, OSError, ValueError, RunnerError):
            return None

    def _task_records(
        self, experiment_id: str, system_id: str, task_id: str
    ) -> tuple[list[dict], str]:
        directory = (
            Path(self._config.experiments_root) / experiment_id
            / "records" / system_id / task_id
        )
        try:
            if not directory.is_dir():
                return [], "missing"
            entries = sorted(directory.glob("*.json"))
        except OSError:
            return [], "unreadable"
        records: list[dict] = []
        unreadable = False
        for path in entries:
            if path.is_symlink():
                unreadable = True
                continue
            try:
                payload = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError, UnicodeError):
                unreadable = True
                continue
            if isinstance(payload, dict):
                records.append(payload)
            else:
                unreadable = True
        return records, "unreadable" if unreadable else "ok"

    def _claim_record_issue(
        self, claim: dict, records: list[dict]
    ) -> tuple[Optional[str], Optional[dict], bool]:
        """核对运行预登记与正式记录的关键依据。

        返回 (异常码, 匹配记录, 是否真实可解释的终态更新失败)。
        任何非法阶段、非法字段、执行身份不匹配都判为需要人工复核。
        """
        execution = claim.get("execution_id")
        if not isinstance(execution, str) \
                or _EXECUTION_ID_RE.fullmatch(execution) is None:
            return "RUN_REGISTRATION_INCOMPLETE", None, False
        stage = claim.get("stage")
        if not isinstance(stage, str) or stage not in _KNOWN_CLAIM_STAGES:
            return "RUN_REGISTRATION_STAGE", None, False
        for key in ("claim_id", "experiment_id", "system_id", "task_id"):
            if not isinstance(claim.get(key), str) or not claim[key]:
                return "RUN_REGISTRATION_INCOMPLETE", None, False
        model = claim.get("model")
        if not isinstance(model, str) or not model.strip() \
                or _has_control_chars(model) or _has_credential_shape(model):
            return "RUN_REGISTRATION_INCOMPLETE", None, False
        budgets = claim.get("budgets")
        if not _claim_budgets_valid(budgets):
            return "RUN_REGISTRATION_INCOMPLETE", None, False
        public_digest = claim.get("public_task_digest")
        input_digest = claim.get("input_digest")
        if not _is_sha256(public_digest) or not _is_sha256(input_digest):
            return "RUN_REGISTRATION_INCOMPLETE", None, False

        matched = [
            item for item in records
            if isinstance(item, dict) and item.get("execution_id") == execution
        ]
        record = matched[0] if matched else None
        if record is None:
            if stage in ("RESULT_PERSISTED", "RUNNING"):
                # 已有其他正式记录时，运行身份不匹配必须触发复核。
                if records:
                    return "RUN_REGISTRATION_RECORD_MISMATCH", None, False
                if stage == "RESULT_PERSISTED":
                    return "RUN_REGISTRATION_RECORD_MISSING", None, False
                return None, None, False
            # RECORD_FAILED / ABORTED / REGISTERED：存在任何正式记录即矛盾。
            if records:
                return "RUN_REGISTRATION_RECORD_MISMATCH", None, False
            return None, None, False

        for key in ("experiment_id", "system_id", "task_id"):
            if claim.get(key) != record.get(key):
                return "RUN_REGISTRATION_RECORD_MISMATCH", record, False
        public = record.get("public_task")
        record_digest = public.get("digest") if isinstance(public, dict) else None
        if record_digest != public_digest:
            return "RUN_REGISTRATION_RECORD_MISMATCH", record, False
        record_input = _record_input_digest(record)
        if record_input != input_digest:
            return "RUN_REGISTRATION_RECORD_MISMATCH", record, False
        requested_models = {
            entry.get("requested_model")
            for entry in (record.get("model_requests") or [])
            if isinstance(entry, dict)
            and isinstance(entry.get("requested_model"), str)
        }
        if requested_models and model not in requested_models:
            return "RUN_REGISTRATION_RECORD_MISMATCH", record, False
        if not _record_budget_consistent(claim, record):
            return "RUN_REGISTRATION_RECORD_MISMATCH", record, False

        if stage == "RESULT_PERSISTED":
            return None, record, False
        if stage == "RUNNING":
            # 唯一可解释的终态更新失败：身份与全部不可变依据一致。
            return None, record, True
        # ABORTED / RECORD_FAILED / REGISTERED 已有正式记录：阶段矛盾。
        return "RUN_REGISTRATION_RECORD_MISMATCH", record, False

    def _assess(self, recorder: ExperimentRecorder, target: _Target,
                visible_expected: Optional[dict],
                *, skip_claim: bool = False) -> dict:
        """统一判定：磁盘答卷完整性 + 当前版本 + 7B 运行预登记一致性。"""
        inspected = recorder.inspect(target.task_id)
        record_status = inspected.get("status")
        verified: Optional[dict] = None
        disk_verified = False
        version_verified: Optional[bool] = None
        verify_reason: Optional[str] = None
        if record_status == "COMMITTED":
            if visible_expected is not None:
                verified = recorder.verify(target.task_id,
                                          public_task=visible_expected)
                verify_reason = verified.get("reason")
                if verify_reason == "PUBLIC_TASK_DIGEST_MISMATCH":
                    version_verified = False
                    disk_verified = recorder.verify(target.task_id).get(
                        "status") == "VERIFIED"
                else:
                    disk_verified = verified.get("status") == "VERIFIED"
                    version_verified = disk_verified
            else:
                verified = recorder.verify(target.task_id)
                verify_reason = verified.get("reason")
                disk_verified = verified.get("status") == "VERIFIED"
                version_verified = None

        claim_state, claim = (
            ("missing", None) if skip_claim else self._read_claim(
                target.experiment_id, target.system_id, target.task_id
            )
        )
        records, _records_state = self._task_records(
            target.experiment_id, target.system_id, target.task_id
        )
        registration = "absent"
        registration_issue: Optional[str] = None
        final_update_failed = False
        matched_record: Optional[dict] = None
        if claim_state == "unreadable":
            registration = "corrupted"
            registration_issue = "RUN_REGISTRATION_UNREADABLE"
        elif claim_state == "ok" and isinstance(claim, dict):
            issue, matched_record, final_update_failed = self._claim_record_issue(
                claim, records
            )
            if issue:
                registration = "mismatch"
                registration_issue = issue
            else:
                registration = "ok"
        provenance = _record_provenance(records)
        anomaly_recorded = _record_has_anomaly(records)
        evidence_files = self._evidence_files(target)
        start_files = self._start_files(target)
        if registration == "absent" and provenance == "7b":
            # 明确带 7B 来源标记的记录缺少运行登记：不得当作历史 7A 兼容。
            registration = "missing"
            registration_issue = "RUN_REGISTRATION_MISSING"

        status = "NOT_STARTED"
        reason: Optional[str] = None
        detail = "尚未开始"
        if record_status == "COMMITTED":
            if not disk_verified:
                status, reason = "NEEDS_REVIEW", verify_reason or "VERIFY_FAILED"
                detail = "已存在正式答卷，但磁盘完整性复核未通过"
            elif version_verified is False:
                status, reason = "NEEDS_REVIEW", "PUBLIC_TASK_DIGEST_MISMATCH"
                detail = "已存在正式答卷，但当前公开任务版本与封存版本不一致"
            elif version_verified is None:
                status, reason = "NEEDS_REVIEW", "PUBLIC_TASK_VERSION_UNVERIFIED"
                detail = "无法加载当前公开任务，不能宣称当前任务版本已验证成功"
            elif registration == "corrupted":
                status, reason = "NEEDS_REVIEW", registration_issue
                detail = "7B 运行预登记不可解析，需人工处理"
            elif registration == "mismatch":
                status, reason = "NEEDS_REVIEW", registration_issue
                detail = "运行预登记与正式记录的关键依据不一致，需人工处理"
            elif registration == "missing":
                status, reason = "NEEDS_REVIEW", registration_issue
                detail = "7B 运行记录存在但预登记缺失，需人工复核，禁止自动重跑"
            else:
                status = "COMMITTED"
                detail = "正式答卷存在且通过完整性与当前版本验证"
                if final_update_failed:
                    registration = "final_update_failed"
        elif record_status == "FAILED_ONLY":
            if registration in ("corrupted", "mismatch", "missing"):
                status, reason = "NEEDS_REVIEW", registration_issue
                detail = "存在失败记录，但运行预登记异常，需人工处理"
            else:
                status, reason = "FAILED_RECORDED", "EXISTING_FAILED_RUN"
                detail = "已存在失败运行记录，未发布正式答卷"
        elif record_status == "CORRUPTED":
            status, reason = "NEEDS_REVIEW", "RECORDS_INTEGRITY"
            detail = "运行记录损坏、待恢复或计量不可信"
        elif record_status in ("INCOMPLETE", "CONFLICT", "BUSY"):
            status, reason = "INTERRUPTED", f"EXISTING_{record_status}"
            detail = "实验资料不完整或正在处理"
        else:
            if claim_state == "unreadable":
                status, reason = "NEEDS_REVIEW", "RUN_REGISTRATION_UNREADABLE"
                detail = "运行预登记不可解析，需人工处理"
            elif claim_state == "ok" and isinstance(claim, dict):
                stage = claim.get("stage")
                if stage in _ACTIVE_STAGES:
                    if _claim_fresh(claim):
                        status, reason = "BUSY", "RUN_IN_PROGRESS"
                        detail = "同一题号已有运行正在使用运行资格"
                    else:
                        status, reason = "INTERRUPTED", "STALE_RUN_REGISTRATION"
                        detail = "存在未正常完成的运行预登记，禁止自动重新调用模型"
                elif stage == "RESULT_PERSISTED":
                    status, reason = ("NEEDS_REVIEW",
                                      "RUN_REGISTRATION_RECORD_MISSING")
                    detail = "运行预登记声称已提交但缺少对应正式记录"
                else:
                    status, reason = "NEEDS_REVIEW", str(
                        stage or "RUN_REGISTRATION_STATE")
                    detail = "存在历史运行预登记但无正式结果，需人工确认"
            else:
                status = "NOT_STARTED"

        # 登记异常证据（记录标记或独立中断文件）必须持续触发复核。
        if evidence_files and claim_state != "ok" and status in (
            "COMMITTED", "FAILED_RECORDED", "NOT_STARTED",
        ):
            status, reason = "NEEDS_REVIEW", "RUN_GUARD_EVIDENCE"
            detail = "存在独立中断证据，需人工复核后处理，禁止自动重新运行"
        if anomaly_recorded and status in ("COMMITTED", "FAILED_RECORDED"):
            status, reason = "NEEDS_REVIEW", "RUN_GUARD_ANOMALY_RECORDED"
            detail = "存在登记异常运行证据，不得作为可信成功供后续汇总"
        if start_files and claim_state != "ok" and not records \
                and status == "NOT_STARTED":
            status, reason = "NEEDS_REVIEW", "RUN_START_MARKER_ONLY"
            detail = "存在运行开始依据但缺少预登记与正式记录，禁止自动重新运行"

        return {
            "status": status,
            "reason": reason,
            "detail": detail,
            "inspect": inspected,
            "verify": verified,
            "claim_state": claim_state,
            "claim": claim,
            "registration": registration,
            "registration_issue": registration_issue,
            "provenance": provenance,
            "anomaly_recorded": anomaly_recorded,
            "evidence_files": evidence_files,
            "start_files": start_files,
            "disk_verified": disk_verified,
            "version_verified": version_verified,
            "matched_record": matched_record,
            "records_state": _records_state,
        }

    # ==================================================================
    # inspect / verify
    # ==================================================================
    def inspect_task(
        self, *, experiment_id: str, system_id: str, task_id: str
    ) -> dict:
        """只读综合状态：Recorder.inspect + 运行预登记一致性。"""
        _validate_token(experiment_id, "experiment_id")
        _validate_token(system_id, "system_id")
        if not is_valid_task_id(task_id):
            raise RunnerError("INVALID_TASK_ID", "task_id 必须为大写 Q 加三位数字")
        target = _Target(experiment_id, system_id, task_id)
        recorder = self._recorder(experiment_id, system_id)
        assessment = self._assess(recorder, target, self._visible_or_none(task_id))
        return {
            "status": assessment["status"],
            "exit_code": _EXIT_BY_STATUS.get(assessment["status"], EXIT_INTEGRITY),
            "experiment_id": experiment_id,
            "system_id": system_id,
            "task_id": task_id,
            "reason": assessment["reason"],
            "detail": assessment["detail"],
            "requires_review": assessment["status"] in _REVIEW_STATUSES
            or assessment["registration"] in ("corrupted", "mismatch", "missing"),
            "accounting_complete": assessment["inspect"].get("accounting_complete"),
            "record_scan_status": assessment["inspect"].get("record_scan_status"),
            "submission_verified": assessment["disk_verified"],
            "version_verified": assessment["version_verified"],
            "registration": assessment["registration"],
            "registration_issue": assessment["registration_issue"],
            "provenance": assessment["provenance"],
            "inspect": assessment["inspect"],
            "verify": assessment["verify"],
            "registry": _claim_summary(assessment["claim_state"],
                                       assessment["claim"]),
            "read_only": True,
        }

    def verify_task(
        self, *, experiment_id: str, system_id: str, task_id: str
    ) -> dict:
        """复用 Recorder.verify，并核对当前版本与 7B 运行预登记。"""
        _validate_token(experiment_id, "experiment_id")
        _validate_token(system_id, "system_id")
        if not is_valid_task_id(task_id):
            raise RunnerError("INVALID_TASK_ID", "task_id 必须为大写 Q 加三位数字")
        target = _Target(experiment_id, system_id, task_id)
        recorder = self._recorder(experiment_id, system_id)
        assessment = self._assess(recorder, target, self._visible_or_none(task_id))
        verified = assessment["verify"] or {}
        return {
            "status": assessment["status"],
            "verify_status": verified.get("status"),
            "verify_reason": verified.get("reason"),
            "submission_verified": assessment["disk_verified"],
            "version_verified": assessment["version_verified"],
            "registration": assessment["registration"],
            "registration_issue": assessment["registration_issue"],
            "provenance": assessment["provenance"],
            "exit_code": _EXIT_BY_STATUS.get(assessment["status"], EXIT_INTEGRITY),
            "experiment_id": experiment_id,
            "system_id": system_id,
            "task_id": task_id,
            "detail": assessment["detail"],
            "requires_review": assessment["status"] in _REVIEW_STATUSES
            or assessment["registration"] in ("corrupted", "mismatch", "missing"),
            "verify": verified,
            "read_only": True,
        }

    # ==================================================================
    # run
    # ==================================================================
    def run(self, options: RunOptions) -> dict:
        """执行一次单题运行编排；返回结构化结果（含 exit_code）。"""
        try:
            options = options.validated()
        except RunnerError as exc:
            return self._invalid_argument(exc)

        loader = self._task_loader()
        # 本轮唯一有效运行配置：Harness 与默认 Recorder 共用同一组预算参数。
        run_config = self._run_config(options)
        recorder = self._recorder(options.experiment_id, options.system_id,
                                  config=run_config)
        target = _Target(options.experiment_id, options.system_id, options.task_id)

        try:
            public_task = loader.build_public_task(options.task_id)
            visible_expected = visible_public_task(public_task)
        except (TaskNotFoundError, TaskBankError, OSError, ValueError, RunnerError):
            assessment = self._assess(recorder, target, None)
            if assessment["status"] == "NOT_STARTED":
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="PUBLIC_TASK_UNAVAILABLE",
                    detail="公开任务不可加载，未调用模型",
                    exit_code=EXIT_PREFLIGHT,
                )
            return self._run_from_assessment(assessment, options)

        # 1) 既有状态（不创建任何目录）。
        assessment = self._assess(recorder, target, visible_expected)
        if assessment["status"] != "NOT_STARTED":
            return self._run_from_assessment(assessment, options)

        # 2) 运行条件与组件（默认拒绝真实付费运行）。
        components = self._components(options)
        if not components["ok"]:
            return self._result(
                "PREFLIGHT_FAILED", options, reason=components["reason"],
                detail=components["detail"], exit_code=EXIT_PREFLIGHT,
            )

        # 3) 取得独占运行资格。
        acquired = self._acquire_claim(options)
        if acquired["state"] != "acquired":
            return acquired["result"]
        handle: _ClaimHandle = acquired["handle"]

        # 4) 取得资格后再次核对既有状态，防止并发通过第一次检查。
        #    此时运行预登记归本轮所有，不再作为"他人运行"判断。
        second = self._assess(recorder, target, visible_expected,
                              skip_claim=True)
        if second["status"] != "NOT_STARTED":
            self._update_claim(handle, stage="ABORTED",
                               reason="STATE_CHANGED_AFTER_CLAIM")
            return self._run_from_assessment(second, options)

        manager = self._workspace_manager or WorkspaceManager(self._config, loader)
        try:
            workspace_ctx = manager.prepare(public_task, temporary=True)
            ws = workspace_ctx.__enter__()
        except (WorkspaceError, OSError, RecorderError, ValueError):
            self._update_claim(handle, stage="ABORTED",
                               reason="WORKSPACE_PREPARE_FAILED")
            return self._result(
                "PREFLIGHT_FAILED", options, reason="WORKSPACE_PREPARE_FAILED",
                detail="临时工作区准备失败，未调用模型", exit_code=EXIT_PREFLIGHT,
            )

        cleanup_warning: Optional[str] = None
        execution_id: Optional[str] = None
        input_digest: Optional[str] = None
        public_digest: Optional[str] = None
        result: Any = None
        sentinel: Optional[_RunSentinel] = None
        try:
            trusted = getattr(ws, "public_task", None)
            problem = _trusted_task_problem(trusted, options.task_id)
            if problem is None and _canonical_digest(trusted) != \
                    _canonical_digest(visible_expected):
                problem = "工作区公开任务与可信题库投放转换结果不一致"
            if problem:
                self._update_claim(handle, stage="ABORTED",
                                   reason="TRUSTED_TASK_MISMATCH")
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="TRUSTED_TASK_MISMATCH",
                    detail=problem, exit_code=EXIT_PREFLIGHT,
                    warnings=["TRUSTED_TASK_MISMATCH"],
                )

            # 5) 输入摘要：以工作区准备完成时的固定基准为准。
            input_digest = self._input_digest(ws)
            if not _is_sha256(input_digest):
                self._update_claim(handle, stage="ABORTED",
                                   reason="INPUT_DIGEST_UNAVAILABLE")
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="INPUT_DIGEST_UNAVAILABLE",
                    detail="无法计算或读取稳定的输入摘要，未调用模型",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["INPUT_DIGEST_UNAVAILABLE"],
                )
            public_digest = _canonical_digest(trusted)

            # 6) 首次可能产生费用的调用之前：绑定 execution_id 并持久化。
            execution_id = self._new_execution_id()
            if not self._bind_claim(
                handle, execution_id, public_digest, input_digest, options,
            ):
                self._update_claim(handle, stage="ABORTED",
                                   reason="RUN_REGISTRATION_UNVERIFIED")
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="RUN_REGISTRATION_UNVERIFIED",
                    detail="运行预登记未能可靠持久化，禁止调用模型",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                    warnings=["RUN_REGISTRATION_UNVERIFIED"],
                )
            if not self._update_claim(handle, stage="RUNNING"):
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="RUN_REGISTRATION_UPDATE_FAILED",
                    detail="运行预登记状态未能可靠持久化，未调用模型",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                    warnings=["RUN_REGISTRATION_UPDATE_FAILED"],
                )
            # 6b) 独立运行开始依据：写入并回读成功后才允许产生费用。
            if not self._write_start_marker(
                options, execution_id, public_digest, input_digest,
            ):
                self._update_claim(handle, stage="ABORTED",
                                   reason="RUN_START_MARKER_FAILED")
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason="RUN_START_MARKER_FAILED",
                    detail="运行开始依据未能可靠持久化，禁止调用模型",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                    warnings=["RUN_START_MARKER_FAILED"],
                )

            # 7) 调用前的最终前置条件检查与持续完整性哨兵。
            if getattr(components["backend"], "available", None) is not True:
                self._update_claim(handle, stage="ABORTED",
                                   reason="BACKEND_UNAVAILABLE")
                return self._result(
                    "PREFLIGHT_FAILED", options, reason="BACKEND_UNAVAILABLE",
                    detail="执行后端不可用，未调用模型",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                )

            sentinel = _RunSentinel(
                self, handle, ws, public_digest=public_digest,
                input_digest=input_digest, options=options,
                execution_id=execution_id,
            )
            if not sentinel.prime():
                issue = self._claim_intact(handle) or "RUN_REGISTRATION_UNVERIFIED"
                return self._result(
                    "PREFLIGHT_FAILED", options,
                    reason=issue,
                    detail="本轮运行预登记与可信预期不一致，未调用模型",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                    warnings=[issue],
                )
            guarded_backend = _GuardedBackend(components["backend"], sentinel)
            harness = AgentHarness(
                run_config, components["client"], backend=guarded_backend,
                before_model_call=sentinel.before_model_call,
            )
            result = harness.run_validated(ws)
        except (Exception, KeyboardInterrupt):
            self._update_claim(handle, stage="RECORD_FAILED",
                               reason="RUN_INTERRUPTED")
            return self._result(
                "INTERRUPTED", options, reason="RUN_INTERRUPTED",
                detail="运行在模型调用阶段中断，需人工确认后处理",
                exit_code=EXIT_BUSY, execution_id=execution_id,
            )
        finally:
            try:
                workspace_ctx.__exit__(None, None, None)
            except (Exception, KeyboardInterrupt):
                cleanup_warning = "WORKSPACE_CLEANUP_FAILED"

        if result is None:  # pragma: no cover - 上面已覆盖
            return self._result(
                "INTERRUPTED", options, reason="RUN_INTERRUPTED",
                detail="运行未返回结果", exit_code=EXIT_BUSY,
                execution_id=execution_id,
            )

        # 8) 保存前构造元数据，然后在真正写入前做最终登记检查。
        metadata = self._run_metadata(options, result, components["backend"],
                                      input_digest)
        post_issue = sentinel.anomaly or sentinel.evaluate(full=False)
        if post_issue is None:
            post_issue = self._claim_intact(handle)
        if post_issue is not None:
            if _model_calls(result) == 0 \
                    and getattr(result, "report", {}).get("status") != SUCCESS_STATUS:
                self._update_claim(handle, stage="ABORTED", reason=post_issue)
                return self._result(
                    "PREFLIGHT_FAILED", options, reason=post_issue,
                    detail="首次模型调用前的前置检查未通过，未产生模型调用",
                    exit_code=EXIT_PREFLIGHT, execution_id=execution_id,
                    warnings=[post_issue],
                )
            return self._persist_anomaly_evidence(
                options, recorder, trusted, result, execution_id,
                post_issue, input_digest, cleanup_warning,
            )

        try:
            record_out = recorder.record(
                trusted, result, execution_id=execution_id,
                run_metadata=metadata,
            )
        except Exception:
            self._update_claim(handle, stage="RECORD_FAILED",
                               reason="RECORDER_UNAVAILABLE")
            return self._result(
                "INTERRUPTED", options, reason="RECORD_FAILED",
                detail="模型已调用但运行记录未能保存，保留预登记待人工处理",
                exit_code=EXIT_INTEGRITY, execution_id=execution_id,
                model_calls=_model_calls(result),
                usage=_usage_summary(result),
            )

        outcome = self._classify_record(
            record_out, recorder, options, execution_id, result,
            cleanup_warning,
        )
        stage = "RESULT_PERSISTED" if outcome["status"] in (
            "COMMITTED", "NEEDS_REVIEW", "FAILED_RECORDED",
        ) else "RECORD_FAILED"
        if sentinel is not None and sentinel.anomaly is not None:
            # 登记异常必须保持，不得被后续状态更新覆盖。
            outcome.setdefault("warnings", []).append(sentinel.anomaly)
            outcome["requires_review"] = True
            return outcome
        if not self._update_claim(handle, stage=stage,
                                  status=outcome["status"]):
            outcome.setdefault("warnings", []).append(
                "RUN_REGISTRATION_UPDATE_FAILED"
            )
            outcome["requires_review"] = True
        return outcome

    # ------------------------------------------------------------------
    # 异常证据持久化
    # ------------------------------------------------------------------
    def _anomaly_failure_report(self, result: Any, issue: str) -> dict:
        """把真实成功结果转成受控失败副本：保留全部真实计量，清空产物。"""
        report = getattr(result, "report", None)
        baseline = copy.deepcopy(report) if isinstance(report, dict) else {}
        baseline["status"] = "INTERNAL_ERROR"
        baseline["reason"] = issue
        codes = baseline.get("needs_review")
        merged = list(codes) if isinstance(codes, list) else []
        if "RUN_REGISTRATION_ANOMALY" not in merged:
            merged.append("RUN_REGISTRATION_ANOMALY")
        baseline["needs_review"] = merged
        return baseline

    def _record_evidence(
        self, recorder: ExperimentRecorder, trusted: Any, evidence: Any,
        execution_id: str, options: RunOptions, input_digest: Optional[str],
        marker: str,
    ) -> Optional[dict]:
        metadata = self._run_metadata(options, evidence, self._backend,
                                      input_digest)
        metadata["notes"] = f"{RUNNER_PROVENANCE} {marker}"
        try:
            record_out = recorder.record(
                trusted, evidence, execution_id=execution_id,
                run_metadata=metadata,
            )
        except Exception:
            return None
        if not isinstance(record_out, dict):
            return None
        if record_out.get("status") not in ("RECORDED", "FAILURE_RECORDED"):
            return record_out
        return record_out

    def _persist_anomaly_evidence(
        self, options: RunOptions, recorder: ExperimentRecorder, trusted: Any,
        result: Any, execution_id: str, issue: str,
        input_digest: Optional[str], cleanup_warning: Optional[str],
    ) -> dict:
        """Harness 已完成后发现登记异常：保留真实计量，禁止发布答卷。"""
        report = getattr(result, "report", None)
        status = report.get("status") if isinstance(report, dict) else None
        if status == SUCCESS_STATUS:
            evidence = _EvidenceResult(
                report=self._anomaly_failure_report(result, issue),
                artifacts={},
            )
        else:
            evidence = result
        record_out = self._record_evidence(
            recorder, trusted, evidence, execution_id, options, input_digest,
            "RUN_GUARD_REGISTRATION",
        )
        if record_out is None or record_out.get("status") not in (
            "RECORDED", "FAILURE_RECORDED",
        ):
            saved = self._write_interrupt_evidence(
                options, execution_id, issue, evidence,
            )
            warnings = [issue, "RUN_GUARD_REGISTRATION"]
            if saved:
                warnings.append("EVIDENCE_RECORD_FAILED")
                return self._result(
                    "INTERRUPTED", options, reason="EVIDENCE_RECORD_FAILED",
                    detail="正式异常记录未能保存；已写入并回读独立中断依据，"
                           "需立即人工处理且不得自动重跑",
                    exit_code=EXIT_INTEGRITY, execution_id=execution_id,
                    warnings=warnings, evidence_saved="interrupt",
                    model_calls=_model_calls(result),
                    usage=_usage_summary(result),
                    requires_manual_handling=True,
                )
            warnings.append("EVIDENCE_NOT_PERSISTED")
            return self._result(
                "INTERRUPTED", options, reason="EVIDENCE_NOT_PERSISTED",
                detail="正式异常记录与独立中断依据均未保存，"
                       "仅运行开始依据可能阻止重跑，必须立即人工处理",
                exit_code=EXIT_INTEGRITY, execution_id=execution_id,
                warnings=warnings, evidence_saved="none",
                model_calls=_model_calls(result),
                usage=_usage_summary(result),
                requires_manual_handling=True, stop_batch=True,
            )
        warnings = [issue, "RUN_GUARD_REGISTRATION"]
        if cleanup_warning:
            warnings.append(cleanup_warning)
        return self._result(
            "NEEDS_REVIEW", options, reason=issue,
            detail="运行期间预登记完整性异常；已持久化真实计量证据，未发布正式答卷",
            exit_code=EXIT_INTEGRITY, execution_id=execution_id,
            record=_record_summary(record_out), warnings=warnings,
            model_calls=_model_calls(result), usage=_usage_summary(result),
            evidence_saved="record",
        )

    def _write_interrupt_evidence(
        self, options: RunOptions, execution_id: str, issue: str, result: Any,
    ) -> bool:
        """Recorder 也无法写入时保留独立中断依据（完整写入并回读校验）。"""
        path = self._registry_dir(
            options.experiment_id, options.system_id, options.task_id
        ) / f"evidence_{execution_id}.json"
        if os.path.lexists(str(path)):
            return False
        report = getattr(result, "report", None) or {}
        payload = {
            "format_version": RUN_FORMAT_VERSION,
            "provenance": RUNNER_PROVENANCE,
            "kind": "interrupt_evidence",
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "task_id": options.task_id,
            "execution_id": execution_id,
            "issue": issue,
            "model": options.model,
            "budgets": _budget_summary(options),
            "counters": {
                "model_calls": report.get("model_calls"),
                "execution_count": report.get("execution_count"),
                "tool_calls": report.get("tool_calls"),
                "repair_count": report.get("repair_count"),
            },
            "usage": _usage_summary(result),
            "created_at": _utc_now(),
        }
        data = _json_bytes(payload)
        return _write_exclusive_bytes(path, data)

    def _start_marker_path(self, options: RunOptions, execution_id: str) -> Path:
        return self._registry_dir(
            options.experiment_id, options.system_id, options.task_id
        ) / f"start_{execution_id}.json"

    def _write_start_marker(
        self, options: RunOptions, execution_id: str, public_digest: str,
        input_digest: str,
    ) -> bool:
        """首次可能产生费用前写入独立、轻量的运行开始依据并回读校验。"""
        path = self._start_marker_path(options, execution_id)
        if os.path.lexists(str(path)):
            return False
        payload = {
            "format_version": RUN_FORMAT_VERSION,
            "provenance": RUNNER_PROVENANCE,
            "kind": "run_start",
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "task_id": options.task_id,
            "execution_id": execution_id,
            "model": options.model,
            "budgets": _budget_summary(options),
            "public_task_digest": public_digest,
            "input_digest": input_digest,
            "created_at": _utc_now(),
        }
        data = _json_bytes(payload)
        return _write_exclusive_bytes(path, data)

    def _evidence_files(self, target: _Target) -> list[str]:
        return self._registry_files(target, "evidence_*.json")

    def _start_files(self, target: _Target) -> list[str]:
        return self._registry_files(target, "start_*.json")

    def _registry_files(self, target: _Target, pattern: str) -> list[str]:
        directory = self._registry_dir(
            target.experiment_id, target.system_id, target.task_id
        )
        try:
            if not directory.is_dir():
                return []
            return sorted(path.name for path in directory.glob(pattern))
        except OSError:
            return []

    # ------------------------------------------------------------------
    # run 内部
    # ------------------------------------------------------------------
    def _run_from_assessment(self, assessment: dict, options: RunOptions) -> dict:
        status = assessment["status"]
        reason = assessment.get("reason")
        detail = assessment.get("detail", "")
        claim = assessment.get("claim")
        execution_id = claim.get("execution_id") if isinstance(claim, dict) else None
        matched = assessment.get("matched_record")
        if execution_id is None and isinstance(matched, dict):
            execution_id = matched.get("execution_id")
        if status == "COMMITTED":
            warnings: list[str] = []
            if assessment.get("registration") == "final_update_failed":
                warnings.append("RUN_REGISTRATION_UPDATE_FAILED")
            return self._result(
                "ALREADY_COMMITTED", options,
                detail="已存在通过完整性验证的正式答卷，未调用模型",
                exit_code=EXIT_OK, warnings=warnings, model_calls=0,
            )
        if status == "BUSY":
            return self._result("BUSY", options, reason=reason, detail=detail,
                                exit_code=EXIT_BUSY, execution_id=execution_id)
        if status == "INTERRUPTED":
            return self._result("INTERRUPTED", options, reason=reason,
                                detail=detail, exit_code=EXIT_BUSY,
                                execution_id=execution_id)
        if status == "FAILED_RECORDED":
            return self._result("FAILED_RECORDED", options, reason=reason,
                                detail=detail, exit_code=EXIT_RUN_FAILED,
                                execution_id=execution_id)
        if status == "NEEDS_REVIEW":
            warnings = []
            if assessment.get("registration") in (
                "corrupted", "mismatch", "missing",
            ):
                warnings.append("RUN_REGISTRATION_ANOMALY")
            return self._result("NEEDS_REVIEW", options, reason=reason,
                                detail=detail, exit_code=EXIT_INTEGRITY,
                                warnings=warnings, execution_id=execution_id)
        return self._result("PREFLIGHT_FAILED", options, reason=reason,
                            detail=detail, exit_code=EXIT_PREFLIGHT,
                            execution_id=execution_id)

    def _components(self, options: RunOptions) -> dict:
        from .docker_backend import DockerBackend
        from .llm import LLMClient, LLMConfig

        client = self._llm_client
        backend = self._backend
        if client is None:
            if not options.allow_real_run:
                return {
                    "ok": False, "reason": "REAL_RUN_NOT_AUTHORIZED",
                    "detail": "未显式授权真实运行，已拒绝产生真实模型请求",
                }
            try:
                config = LLMConfig(
                    model=options.model,
                    timeout_seconds=float(options.model_timeout_seconds),
                    max_tokens=options.max_tokens,
                )
            except ValueError:
                return {
                    "ok": False, "reason": "MODEL_CONFIG_INVALID",
                    "detail": "模型配置非法，未调用模型",
                }
            client = LLMClient(config)
        if backend is None:
            if not options.allow_real_run:
                return {
                    "ok": False, "reason": "BACKEND_NOT_CONFIGURED",
                    "detail": "未配置隔离执行后端，已拒绝运行",
                }
            docker = options.docker
            if docker is None or not bool(getattr(docker, "valid", lambda: False)()) \
                    or not bool(getattr(docker, "enabled", False)):
                return {
                    "ok": False, "reason": "BACKEND_CONFIG_INCOMPLETE",
                    "detail": "缺少可信且已验证的后端配置，未调用模型",
                }
            backend = DockerBackend(docker)
        if getattr(backend, "available", None) is not True:
            return {
                "ok": False, "reason": "BACKEND_UNAVAILABLE",
                "detail": "隔离执行后端不可用，未调用模型",
            }
        return {"ok": True, "client": client, "backend": backend}

    def _classify_record(
        self,
        record_out: Any,
        recorder: ExperimentRecorder,
        options: RunOptions,
        execution_id: str,
        result: Any,
        cleanup_warning: Optional[str],
    ) -> dict:
        if not isinstance(record_out, dict):
            return self._result(
                "SEAL_FAILED", options, reason="RECORD_OUTPUT_INVALID",
                detail="运行记录返回值不符合合同", exit_code=EXIT_SEAL_FAILED,
                execution_id=execution_id, model_calls=_model_calls(result),
            )
        record_status = record_out.get("status")
        accounting = record_out.get("accounting_trusted")
        warnings: list[str] = []
        if cleanup_warning:
            warnings.append(cleanup_warning)
        recorded_cleanup = record_out.get("cleanup_warnings")
        if isinstance(recorded_cleanup, dict) and recorded_cleanup:
            warnings.append("RECORD_CLEANUP_WARNING")
        summary = _record_summary(record_out)

        if record_status in ("RECORDED", "ALREADY_RECORDED"):
            verified = self._verify_current(recorder, options, summary)
            if verified.get("status") != "VERIFIED":
                return self._result(
                    "NEEDS_REVIEW", options,
                    reason=(verified.get("reason") or "VERIFY_FAILED"),
                    detail="答卷已写入但完整性复核未通过",
                    exit_code=EXIT_INTEGRITY, execution_id=execution_id,
                    record=summary, warnings=warnings, verified=verified,
                    model_calls=_model_calls(result),
                )
            if accounting is False:
                return self._result(
                    "NEEDS_REVIEW", options, reason="ACCOUNTING_UNTRUSTED",
                    detail="答卷已提交，但本次计量不可信，未纳入可信费用统计",
                    exit_code=EXIT_INTEGRITY, execution_id=execution_id,
                    record=summary, warnings=warnings, verified=verified,
                    model_calls=_model_calls(result), committed=True,
                )
            if warnings or record_out.get("requires_review") is True:
                return self._result(
                    "COMMITTED", options, reason=None,
                    detail="答卷已提交并通过完整性验证，存在清理警告",
                    exit_code=EXIT_OK, execution_id=execution_id,
                    record=summary, warnings=warnings, verified=verified,
                    model_calls=_model_calls(result), committed=True,
                )
            return self._result(
                "COMMITTED", options,
                detail="结构核验通过并已可靠提交（不代表金融计算正确）",
                exit_code=EXIT_OK, execution_id=execution_id,
                record=summary, warnings=warnings, verified=verified,
                model_calls=_model_calls(result), committed=True,
            )
        if record_status == "FAILURE_RECORDED":
            return self._result(
                "FAILED_RECORDED", options,
                reason=str(record_out.get("category") or "RUN_FAILED"),
                detail="运行失败并已保存真实失败记录，未发布正式答卷",
                exit_code=EXIT_RUN_FAILED, execution_id=execution_id,
                record=summary, warnings=warnings,
                model_calls=_model_calls(result),
            )
        if record_status == "CONTRACT_INVALID":
            return self._result(
                "SEAL_FAILED", options,
                reason=str(record_out.get("reason") or "CONTRACT_INVALID"),
                detail="结果不符合记录合同，未写入任何正式文件",
                exit_code=EXIT_SEAL_FAILED, execution_id=execution_id,
                record=summary, warnings=warnings,
                model_calls=_model_calls(result),
            )
        return self._result(
            "NEEDS_REVIEW", options,
            reason=str(record_status or "RECORD_STATE_UNKNOWN"),
            detail="记录状态需要人工确认",
            exit_code=EXIT_INTEGRITY, execution_id=execution_id,
            record=summary, warnings=warnings,
            model_calls=_model_calls(result),
        )

    def _verify_current(self, recorder: ExperimentRecorder,
                        options: RunOptions, summary: dict) -> dict:
        visible = self._visible_or_none(options.task_id)
        if visible is None:
            return recorder.verify(options.task_id)
        return recorder.verify(options.task_id, public_task=visible)

    def _run_metadata(
        self, options: RunOptions, result: Any, backend: Any,
        input_digest: Optional[str],
    ) -> dict:
        report = getattr(result, "report", None)
        metadata: dict[str, Any] = {"model_name": options.model}
        response_models: set[str] = set()
        if isinstance(report, dict):
            for entry in report.get("model_requests") or []:
                if isinstance(entry, dict) and isinstance(
                    entry.get("response_model"), str
                ):
                    response_models.add(entry["response_model"])
        if len(response_models) == 1:
            metadata["model_version"] = _clean_label(next(iter(response_models)))
        elif options.model_version:
            metadata["model_version"] = options.model_version
        identity = getattr(backend, "image_identity", None)
        if isinstance(identity, dict):
            image_id = identity.get("image_id")
            image_digest = identity.get("image_digest")
            if isinstance(image_id, str) and image_id:
                metadata["image_id"] = _clean_label(image_id)
            if isinstance(image_digest, str) and image_digest:
                metadata["image_digest"] = _clean_label(image_digest)
        if _is_sha256(input_digest):
            metadata["input_digest"] = input_digest
        metadata["environment_version"] = f"python-{platform.python_version()}"
        if options.code_version:
            metadata["code_version"] = options.code_version
        # 稳定来源标记：用于重启后区分 7B 记录与历史 7A 记录。
        metadata["notes"] = RUNNER_PROVENANCE
        return metadata

    def _input_digest(self, ws: Any) -> Optional[str]:
        """计算工作区实际投放输入的摘要（仅文件名、大小与内容摘要）。"""
        directory = getattr(ws, "directory", None)
        names = getattr(ws, "input_filenames", None)
        if not isinstance(names, list):
            sources = getattr(ws, "input_sources", None)
            if isinstance(sources, list):
                names = [
                    entry.get("filename") for entry in sources
                    if isinstance(entry, dict)
                ]
        if directory is None or not isinstance(names, list) or not names:
            return None
        entries = []
        for name in sorted(names):
            if not isinstance(name, str) or os.path.basename(name) != name:
                return None
            path = Path(directory) / name
            identity = _file_identity(path)
            if identity is None:
                return None
            try:
                data = path.read_bytes()
            except OSError:
                return None
            if not data:
                return None
            entries.append({
                "name": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
        if not entries:
            return None
        return _canonical_digest(entries)

    @staticmethod
    def _new_execution_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        return f"run_{stamp}_{uuid.uuid4().hex[:16]}"

    # ------------------------------------------------------------------
    # 运行时前置检查
    # ------------------------------------------------------------------
    def _sentinel_check(
        self, handle: _ClaimHandle, ws: Any, *,
        expected: dict, public_digest: str, input_digest: str, full: bool,
    ) -> Optional[str]:
        """运行期预登记检查：轻量核对登记字段，全量额外复核输入摘要。"""
        issue = self._claim_intact(handle)
        if issue:
            return issue
        state, payload = self._read_claim_payload(handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return "RUN_REGISTRATION_UNREADABLE"
        if not isinstance(expected, dict) or not expected:
            return "RUN_REGISTRATION_UNVERIFIED"
        for key, value in expected.items():
            if payload.get(key) != value:
                return "RUN_REGISTRATION_TAMPERED"
        if payload.get("stage") != "RUNNING":
            return "RUN_REGISTRATION_STAGE"
        if not full:
            return None
        trusted = getattr(ws, "public_task", None)
        try:
            if _canonical_digest(trusted) != public_digest:
                return "TRUSTED_TASK_MISMATCH"
        except (TypeError, ValueError):
            return "TRUSTED_TASK_MISMATCH"
        current = self._input_digest(ws)
        if current != input_digest:
            return "INPUT_CHANGED_BEFORE_MODEL"
        if getattr(ws, "active", None) is not True:
            return "WORKSPACE_CLOSED"
        return None

    # ------------------------------------------------------------------
    # 运行预登记
    # ------------------------------------------------------------------
    def _registry_dir(self, experiment_id: str, system_id: str, task_id: str) -> Path:
        return (
            Path(self._config.experiments_root) / experiment_id
            / RUN_REGISTRY_DIRNAME / system_id / task_id
        )

    def _claim_path(
        self, experiment_id: str, system_id: str, task_id: str
    ) -> Path:
        return self._registry_dir(experiment_id, system_id, task_id) / "claim.json"

    def _read_claim(
        self, experiment_id: str, system_id: str, task_id: str
    ) -> tuple[str, Optional[dict]]:
        return self._read_claim_payload(
            self._claim_path(experiment_id, system_id, task_id)
        )

    def _read_claim_payload(self, path: Path) -> tuple[str, Optional[dict]]:
        state, payload = _safe_read_json(path)
        if state == "ok" and not isinstance(payload, dict):
            return "unreadable", None
        return state, payload

    def _claim_intact(
        self, handle: _ClaimHandle, *, verify_stage: bool = True
    ) -> Optional[str]:
        """核对本轮所有权：路径归属、文件身份、claim_id、阶段与身份字段。"""
        identity = _file_identity(handle.path)
        if identity is None:
            return "RUN_REGISTRATION_MISSING"
        if handle.identity is not None and identity != handle.identity:
            return "RUN_REGISTRATION_IDENTITY_CHANGED"
        state, payload = self._read_claim_payload(handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return "RUN_REGISTRATION_UNREADABLE"
        if payload.get("claim_id") != handle.claim_id:
            return "RUN_REGISTRATION_TAMPERED"
        if payload.get("experiment_id") != handle.experiment_id \
                or payload.get("system_id") != handle.system_id \
                or payload.get("task_id") != handle.task_id:
            return "RUN_REGISTRATION_TAMPERED"
        if payload.get("execution_id") != handle.execution_id:
            return "RUN_REGISTRATION_TAMPERED"
        if handle.execution_id is not None:
            if handle.model is not None and payload.get("model") != handle.model:
                return "RUN_REGISTRATION_TAMPERED"
            if handle.budgets is not None \
                    and payload.get("budgets") != handle.budgets:
                return "RUN_REGISTRATION_TAMPERED"
            if handle.public_task_digest is not None \
                    and payload.get("public_task_digest") != handle.public_task_digest:
                return "RUN_REGISTRATION_TAMPERED"
            if handle.input_digest is not None \
                    and payload.get("input_digest") != handle.input_digest:
                return "RUN_REGISTRATION_TAMPERED"
        if verify_stage and payload.get("stage") != handle.stage:
            return "RUN_REGISTRATION_STAGE"
        return None

    def _update_claim(self, handle: _ClaimHandle, **fields: Any) -> bool:
        """仅在所有权、文件身份与前置阶段一致时原子更新并回读校验。"""
        issue = self._claim_intact(handle)
        if issue:
            return False
        state, payload = self._read_claim_payload(handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return False
        payload = dict(payload)
        payload.update(fields)
        payload["updated_at"] = _utc_now()
        new_stage = str(payload.get("stage"))
        temporary: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                "wb", delete=False, dir=str(handle.path.parent), prefix="claim_",
                suffix=".tmp",
            ) as stream:
                temporary = stream.name
                stream.write(_json_bytes(payload))
            os.replace(temporary, str(handle.path))
            temporary = None
        except OSError:
            return False
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
        read_state, readback = self._read_claim_payload(handle.path)
        if read_state != "ok" or not isinstance(readback, dict):
            return False
        for key in ("claim_id", "experiment_id", "system_id", "task_id",
                    "execution_id", "stage", "model"):
            if readback.get(key) != payload.get(key):
                return False
        new_identity = _file_identity(handle.path)
        if new_identity is None:
            return False
        handle.identity = new_identity
        handle.stage = new_stage
        return True

    def _bind_claim(
        self, handle: _ClaimHandle, execution_id: str, public_digest: str,
        input_digest: str, options: RunOptions,
    ) -> bool:
        """把本轮 execution_id 与摘要绑定到预登记，并回读核对。"""
        if not _is_sha256(public_digest) or not _is_sha256(input_digest):
            return False
        if not self._update_claim(
            handle, stage="REGISTERED", execution_id=execution_id,
            public_task_digest=public_digest, input_digest=input_digest,
            model=options.model, budgets=_budget_summary(options),
        ):
            return False
        handle.execution_id = execution_id
        handle.model = options.model
        handle.budgets = _budget_summary(options)
        handle.public_task_digest = public_digest
        handle.input_digest = input_digest
        state, payload = self._read_claim_payload(handle.path)
        if state != "ok" or not isinstance(payload, dict):
            return False
        return (
            payload.get("claim_id") == handle.claim_id
            and payload.get("execution_id") == execution_id
            and payload.get("stage") == "REGISTERED"
            and payload.get("public_task_digest") == public_digest
            and payload.get("input_digest") == input_digest
            and payload.get("model") == options.model
            and payload.get("budgets") == _budget_summary(options)
        )

    def _acquire_claim(self, options: RunOptions) -> dict:
        path = self._claim_path(
            options.experiment_id, options.system_id, options.task_id
        )
        root = Path(self._config.experiments_root)
        if not _is_within(path, root) \
                or not _real_dir_matches(path.parent.parent.parent):
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRY_REDIRECTED",
                    detail="运行登记目录被重定向或越界，已拒绝运行",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRY_REDIRECTED"],
                ),
            }
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRY_UNAVAILABLE",
                    detail="运行登记目录不可创建，已拒绝运行",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRY_UNAVAILABLE"],
                ),
            }
        if not _real_dir_matches(path.parent):
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRY_REDIRECTED",
                    detail="运行登记目录被重定向，已拒绝运行",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRY_REDIRECTED"],
                ),
            }
        if os.path.lexists(str(path)):
            # 名称已存在但内容不可解析（例如被同名目录或异物占用）：
            # 不能当成"可以开始"，也不能删除他人的资料。
            return self._existing_claim_result(options, path)
        claim_id = uuid.uuid4().hex
        payload = {
            "format_version": RUN_FORMAT_VERSION,
            "claim_id": claim_id,
            "experiment_id": options.experiment_id,
            "system_id": options.system_id,
            "task_id": options.task_id,
            "execution_id": None,
            "stage": "REGISTERED",
            "created_at": _utc_now(),
            "updated_at": _utc_now(),
            "pid": os.getpid(),
            "model": options.model,
            "budgets": _budget_summary(options),
            "public_task_digest": None,
            "input_digest": None,
        }
        try:
            descriptor = os.open(
                str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY + _O_BINARY, 0o600
            )
        except FileExistsError:
            return self._existing_claim_result(options, path)
        except OSError:
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRATION_FAILED",
                    detail="运行预登记写入失败，禁止调用模型",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRATION_FAILED"],
                ),
            }
        try:
            os.write(descriptor, _json_bytes(payload))
        except OSError:
            os.close(descriptor)
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRATION_FAILED",
                    detail="运行预登记写入失败，禁止调用模型",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRATION_FAILED"],
                ),
            }
        os.close(descriptor)
        handle = _ClaimHandle(
            path=path, claim_id=claim_id,
            experiment_id=options.experiment_id,
            system_id=options.system_id,
            task_id=options.task_id,
            stage="REGISTERED",
            execution_id=None,
            identity=_file_identity(path),
        )
        if handle.identity is None:
            return {
                "state": "refused",
                "result": self._result(
                    "PREFLIGHT_FAILED", options, reason="RUN_REGISTRATION_FAILED",
                    detail="运行预登记文件身份无法确认，禁止调用模型",
                    exit_code=EXIT_PREFLIGHT,
                    warnings=["RUN_REGISTRATION_FAILED"],
                ),
            }
        return {"state": "acquired", "handle": handle}

    def _existing_claim_result(self, options: RunOptions, path: Path) -> dict:
        state, payload = self._read_claim_payload(path)
        if state == "missing":
            return {
                "state": "blocked",
                "result": self._result(
                    "NEEDS_REVIEW", options, reason="RUN_REGISTRATION_UNREADABLE",
                    detail="既有运行预登记不可解析或类型异常，需人工处理",
                    exit_code=EXIT_INTEGRITY,
                    warnings=["RUN_REGISTRATION_UNREADABLE"],
                ),
            }
        if state == "unreadable" or not isinstance(payload, dict):
            return {
                "state": "blocked",
                "result": self._result(
                    "NEEDS_REVIEW", options, reason="RUN_REGISTRATION_UNREADABLE",
                    detail="既有运行预登记不可解析，需人工处理",
                    exit_code=EXIT_INTEGRITY,
                    warnings=["RUN_REGISTRATION_UNREADABLE"],
                ),
            }
        stage = payload.get("stage")
        execution_id = payload.get("execution_id")
        if stage in _ACTIVE_STAGES and _claim_fresh(payload):
            return {
                "state": "blocked",
                "result": self._result(
                    "BUSY", options, reason="RUN_IN_PROGRESS",
                    detail="同一题号已有运行持有运行资格，未产生额外模型调用",
                    exit_code=EXIT_BUSY, execution_id=execution_id,
                ),
            }
        if stage in _ACTIVE_STAGES:
            return {
                "state": "blocked",
                "result": self._result(
                    "INTERRUPTED", options, reason="STALE_RUN_REGISTRATION",
                    detail="存在未完成的运行预登记，禁止自动重新调用模型",
                    exit_code=EXIT_BUSY, execution_id=execution_id,
                ),
            }
        return {
            "state": "blocked",
            "result": self._result(
                "NEEDS_REVIEW", options,
                reason=str(stage or "RUN_REGISTRATION_STATE"),
                detail="存在历史运行预登记，需人工确认后处理",
                exit_code=EXIT_INTEGRITY,
                warnings=["RUN_REGISTRATION_STATE"],
            ),
        }

    # ------------------------------------------------------------------
    # 结果构造
    # ------------------------------------------------------------------
    @staticmethod
    def _invalid_argument(exc: RunnerError) -> dict:
        """参数非法：返回固定安全文案，不回显调用方原始取值。"""
        return {
            "status": "CONTRACT_INVALID",
            "reason": exc.code,
            "detail": "运行参数不合法，未调用模型",
            "exit_code": EXIT_USAGE,
            "execution_id": None,
            "model_calls": 0,
            "committed": False,
            "requires_review": True,
            "warnings": ["INVALID_ARGUMENT"],
        }

    def _result(
        self,
        status: str,
        options: Any,
        *,
        exit_code: Optional[int] = None,
        reason: Optional[str] = None,
        detail: str = "",
        execution_id: Optional[str] = None,
        record: Optional[dict] = None,
        verified: Optional[dict] = None,
        warnings: Optional[list] = None,
        model_calls: int = 0,
        committed: bool = False,
        usage: Optional[dict] = None,
        evidence_saved: Optional[str] = None,
        requires_manual_handling: bool = False,
        stop_batch: bool = False,
    ) -> dict:
        if exit_code is None:
            exit_code = _EXIT_BY_STATUS.get(status, EXIT_INTEGRITY)
        payload: dict[str, Any] = {
            "status": status,
            "exit_code": exit_code,
            "experiment_id": getattr(options, "experiment_id", None),
            "system_id": getattr(options, "system_id", None),
            "task_id": getattr(options, "task_id", None),
            "execution_id": execution_id,
            "model_calls": model_calls,
            "committed": bool(committed),
            "requires_review": bool(warnings) or status in _REVIEW_STATUSES,
            "warnings": list(warnings or []),
            "detail": detail,
        }
        if reason:
            payload["reason"] = reason
        if record is not None:
            payload["record"] = record
            if record.get("accounting_trusted") is False:
                payload["accounting_trusted"] = False
                payload["requires_review"] = True
            elif record.get("accounting_trusted") is True:
                payload["accounting_trusted"] = True
        if verified is not None:
            payload["verify_status"] = verified.get("status")
        if usage is not None:
            payload["usage"] = usage
        if evidence_saved is not None:
            payload["evidence_saved"] = evidence_saved
        if requires_manual_handling:
            payload["requires_manual_handling"] = True
        if stop_batch:
            payload["stop_batch"] = True
        return payload


# ---------------------------------------------------------------------------
# 模块级辅助
# ---------------------------------------------------------------------------
_DEFAULT_MAX_CALLS = 12
_DEFAULT_MAX_REPAIRS = 3
_DEFAULT_TIMEOUT = 120.0


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _claim_budgets_valid(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    calls = value.get("max_model_calls")
    repairs = value.get("max_repair_attempts")
    timeout = value.get("code_execution_timeout")
    if not _is_plain_int(calls) or calls <= 0:
        return False
    if not _is_plain_int(repairs) or repairs < 0:
        return False
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not math.isfinite(float(timeout)) or float(timeout) <= 0:
        return False
    return True


def _record_input_digest(record: dict) -> Any:
    environment = record.get("environment")
    metadata = environment.get("run_metadata") if isinstance(environment, dict) else None
    fields = metadata.get("fields") if isinstance(metadata, dict) else None
    return fields.get("input_digest") if isinstance(fields, dict) else None


def _record_notes(record: dict) -> Any:
    environment = record.get("environment")
    metadata = environment.get("run_metadata") if isinstance(environment, dict) else None
    fields = metadata.get("fields") if isinstance(metadata, dict) else None
    return fields.get("notes") if isinstance(fields, dict) else None


def _record_provenance(records: list[dict]) -> str:
    """判断既有正式记录的来源：7b / legacy / none。"""
    if not records:
        return "none"
    for item in records:
        notes = _record_notes(item)
        if isinstance(notes, str) and notes.startswith(RUNNER_PROVENANCE):
            return "7b"
    return "legacy"


def _record_has_anomaly(records: list[dict]) -> bool:
    """记录中是否带有 7B 登记异常标记（重启后持续可见）。"""
    markers = {"RUN_GUARD_REGISTRATION", "RUN_GUARD_PARTIAL",
               "RUN_GUARD_EVIDENCE"}
    for item in records:
        notes = _record_notes(item)
        if not isinstance(notes, str):
            continue
        if any(token in markers for token in notes.split()):
            return True
    return False


def _record_budget_consistent(claim: dict, record: dict) -> bool:
    """核对本轮预算总额与记录内部计量算术一致（真实零值保留）。"""
    budgets = claim.get("budgets")
    record_budgets = record.get("budgets")
    counters = record.get("counters")
    if not _claim_budgets_valid(budgets) or not isinstance(record_budgets, dict) \
            or not isinstance(counters, dict):
        return False
    if record_budgets.get("model_calls_total") != budgets["max_model_calls"]:
        return False
    if record_budgets.get("repair_attempts_total") \
            != budgets["max_repair_attempts"]:
        return False
    model_calls = counters.get("model_calls")
    remaining = record_budgets.get("model_calls_remaining")
    if not _is_plain_int(model_calls) or not _is_plain_int(remaining):
        return False
    if model_calls + remaining != budgets["max_model_calls"]:
        return False
    repair_count = counters.get("repair_count")
    repairs_left = record_budgets.get("repair_attempts_remaining")
    if not _is_plain_int(repair_count) or not _is_plain_int(repairs_left):
        return False
    return repair_count + repairs_left == budgets["max_repair_attempts"]


def _usage_summary(result: Any) -> Optional[dict]:
    report = getattr(result, "report", None)
    if not isinstance(report, dict):
        return None
    usage = report.get("usage")
    if not isinstance(usage, dict):
        return None
    fields = usage.get("fields")
    if not isinstance(fields, dict):
        return None
    summary: dict[str, Any] = {
        "calls_total": usage.get("calls_total"),
        "calls_with_complete_usage": usage.get("calls_with_complete_usage"),
    }
    tokens = {}
    for name in (
        "prompt_tokens", "completion_tokens", "total_tokens",
        "prompt_cache_hit_tokens", "prompt_cache_miss_tokens",
        "reasoning_tokens",
    ):
        entry = fields.get(name)
        if isinstance(entry, dict):
            tokens[name] = {
                "sum": entry.get("sum"),
                "known_count": entry.get("known_count"),
            }
    summary["fields"] = tokens
    return summary


def _clean_label(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 128 or _has_control_chars(text):
        return None
    if _has_credential_shape(text):
        return None
    return text


def _budget_summary(options: RunOptions) -> dict:
    return {
        "max_model_calls": options.max_model_calls,
        "max_repair_attempts": options.max_repair_attempts,
        "code_execution_timeout": float(options.code_execution_timeout),
    }


def _model_calls(result: Any) -> int:
    report = getattr(result, "report", None)
    if not isinstance(report, dict):
        return 0
    value = report.get("model_calls")
    return value if _is_plain_int(value) and value >= 0 else 0


def _claim_fresh(claim: dict) -> bool:
    stamp = claim.get("updated_at") or claim.get("created_at")
    if not isinstance(stamp, str):
        return False
    try:
        parsed = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    age = datetime.now(timezone.utc) - parsed.replace(tzinfo=timezone.utc)
    return age.total_seconds() < RUN_CLAIM_TTL_SECONDS


def _claim_summary(state: str, claim: Optional[dict]) -> dict:
    if state != "ok" or not isinstance(claim, dict):
        return {
            "state": state,
            "stage": None,
            "execution_id": None,
            "updated_at": None,
        }
    return {
        "state": state,
        "format_version": claim.get("format_version"),
        "stage": claim.get("stage"),
        "execution_id": claim.get("execution_id"),
        "model": claim.get("model"),
        "budgets": claim.get("budgets"),
        "public_task_digest": claim.get("public_task_digest"),
        "input_digest": claim.get("input_digest"),
        "created_at": claim.get("created_at"),
        "updated_at": claim.get("updated_at"),
    }


def _record_summary(record_out: dict) -> dict:
    keys = (
        "status", "seal_status", "category", "record_id", "execution_id",
        "record_path", "manifest_path", "run_status", "committed",
        "accounting_trusted", "accounting_issue", "requires_review",
        "cleanup_warnings", "reason", "detail",
    )
    return {key: record_out.get(key) for key in keys}


def _public_task_problem(public_task: Any, task_id: str) -> Optional[str]:
    if not isinstance(public_task, dict):
        return "公开任务不是对象"
    task = public_task.get("task")
    if not isinstance(task, dict):
        return "公开任务缺少 task 对象"
    if task.get("id") != task_id:
        return "公开任务题号不一致"
    if not isinstance(public_task.get("version"), str) or not public_task["version"]:
        return "公开任务缺少版本号"
    inputs = task.get("inputs")
    if not isinstance(inputs, list) or not inputs:
        return "公开任务缺少输入定义"
    for item in inputs:
        if not isinstance(item, dict):
            return "输入项结构非法"
        path = item.get("path")
        if not isinstance(path, str) or not path:
            return "输入路径缺失"
        if os.path.isabs(path) or ".." in path.replace("\\", "/").split("/"):
            return "输入路径越界"
        if not isinstance(item.get("columns"), list) or not item["columns"]:
            return "输入字段缺失"
    return None


def _trusted_task_problem(public_task: Any, task_id: str) -> Optional[str]:
    """校验工作区投放后的公开任务（纯文件名形式）。"""
    problem = _public_task_problem(public_task, task_id)
    if problem:
        return problem
    for item in public_task["task"]["inputs"]:
        name = item.get("path")
        if not isinstance(name, str) or os.path.basename(name) != name \
                or name in (".", ".."):
            return "投放后输入文件名不符合合同"
    return None


def _start_allowed(recorder_status: Any, claim_state: str) -> Optional[bool]:
    """判断既有状态是否允许启动新的付费运行。"""
    if recorder_status == "NOT_STARTED":
        if claim_state in ("missing", "none"):
            return True
        return False
    return False
