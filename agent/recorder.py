# -*- coding: utf-8 -*-
"""任务 7A：实验记录、答卷安全封存及完整性验证（可靠性修订版）。

职责边界：
- 导入模块与构造实例均不创建目录、不写文件、不读取密钥、不联网、不触发模型。
- 只接受 6B 结构核验通过（``STRUCTURE_VALIDATED``）的结果发布正式答卷。
- 三份交付物按原始字节封存，不做格式化、重新序列化、换行转换或补值。
- 封存前用已验收 ``AnswerValidator`` 做一次纯本地复核，不执行候选代码。

可靠性设计：
- 锁：``O_EXCL`` 独占创建 + 唯一令牌 + 设备号/文件号身份；释放前复核归属。
- 暂存：``_staging/<system>/<task>/stage_*``，从创建起即持有身份，清理前复核身份
  与条目集合，未知资源一律保留。
- 发布：整目录 ``os.rename`` 一次性发布，随后按设备号/文件号确认发布的确是本轮
  目录；manifest 以 ``O_EXCL`` 写入并作为最终提交完成标记，绝不覆盖已有清单。
- 身份：``execution_id`` 区分同一次运行与两次独立运行；重复保存按执行身份去重。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .validator import AnswerValidator

__all__ = ["ExperimentRecorder", "RecorderError"]

RECORD_FORMAT_VERSION = "7A.3"
DIGEST_ALGORITHM = "7A.3-sha256-json-canonical"
MANIFEST_KIND = "experiment_manifest"
ARTIFACT_NAMES: tuple[str, ...] = ("solution.py", "answer.json", "checks.md")
ARTIFACT_SET = frozenset(ARTIFACT_NAMES)
SUCCESS_STATUS = "STRUCTURE_VALIDATED"
NOT_VALIDATED_STATUS = "READY_FOR_VALIDATION"
LOCK_TTL_SECONDS = 900.0
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_META_TEXT = 200
MAX_REVIEW_CODES = 12
MAX_REQUESTS = 256
MAX_ROUNDS = 512
MAX_HISTORY = 256
MAX_RECORDS_SCAN = 512

FAILURE_STATUSES = frozenset({
    "MODEL_BUDGET_EXHAUSTED",
    "REPAIR_BUDGET_EXHAUSTED",
    "MODEL_ERROR",
    "BACKEND_UNAVAILABLE",
    "INPUT_CHANGED",
    "WORKSPACE_CLOSED",
    "CLEANUP_FAILED",
    "INVALID_WORKSPACE",
    "INVALID_PUBLIC_TASK",
    "CONTEXT_LIMIT_EXCEEDED",
    "TOOL_FATAL",
    "EXECUTION_FATAL",
    "ARTIFACT_VERIFICATION_FAILED",
    "SENSITIVE_ARTIFACT_DETECTED",
    "VALIDATION_ERROR",
    "INTERNAL_ERROR",
    "REENTRANT_CALL",
})

_CATEGORY_BY_STATUS = {
    "MODEL_BUDGET_EXHAUSTED": "BUDGET_EXHAUSTED",
    "REPAIR_BUDGET_EXHAUSTED": "BUDGET_EXHAUSTED",
    "MODEL_ERROR": "MODEL_FAILURE",
    "READY_FOR_VALIDATION": "NOT_VALIDATED",
    "VALIDATION_ERROR": "VALIDATION_FAILURE",
    "EXECUTION_FATAL": "EXECUTION_FAILURE",
    "SENSITIVE_ARTIFACT_DETECTED": "SECURITY",
    "BACKEND_UNAVAILABLE": "INFRASTRUCTURE",
    "INPUT_CHANGED": "INFRASTRUCTURE",
    "WORKSPACE_CLOSED": "INFRASTRUCTURE",
    "CLEANUP_FAILED": "INFRASTRUCTURE",
    "INVALID_WORKSPACE": "INFRASTRUCTURE",
    "INVALID_PUBLIC_TASK": "INFRASTRUCTURE",
    "CONTEXT_LIMIT_EXCEEDED": "INFRASTRUCTURE",
    "TOOL_FATAL": "INFRASTRUCTURE",
    "ARTIFACT_VERIFICATION_FAILED": "INFRASTRUCTURE",
    "INTERNAL_ERROR": "INFRASTRUCTURE",
    "REENTRANT_CALL": "INFRASTRUCTURE",
}

_USAGE_FIELDS: tuple[str, ...] = (
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "prompt_cache_hit_tokens",
    "prompt_cache_miss_tokens",
    "reasoning_tokens",
)

_ID_RE = r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z"
_SAFE_CODE_RE = r"\A[A-Za-z0-9_\-]{1,64}\Z"
_SHA_RE = r"\A[0-9a-f]{64}\Z"
# 非计费记录（封存失败、合同异常、未达发布条件）不参与执行身份去重。
_NON_BILLABLE_SEAL_STATUSES = frozenset({
    "SEAL_FAILED", "CONTRACT_ANOMALY", "NOT_ELIGIBLE",
})
# 完整公开任务合同字段（按实际公开载荷覆盖，键序无关）。
_PUBLIC_TASK_CONTRACT_KEYS = (
    "version", "delivery", "rules", "numeric_policy", "task",
)
# 跨进程身份锁的等待上限（秒）。
_IDENTITY_LOCK_TIMEOUT = 5.0
# 不可信的记录扫描状态：无法据此判定执行身份不存在。
_UNTRUSTED_SCAN_STATUSES = frozenset({
    "corrupted", "truncated", "unreadable", "invalid_dir",
})
# 视为正常的清理/释放结果，其余状态需要上报。
_CLEANUP_OK_STATUSES = frozenset({
    "none", "cleaned", "released", "absent",
})
# POSIX 下 os.rename 可能覆盖空目录，需明确该待验证边界。
_POSIX_RENAME_MAY_OVERWRITE = True
# Linux renameat2 相关常量。
RENAME_NOREPLACE = 1
_AT_FDCWD = -100
_RENAMEAT2_SYSCALLS = {
    "x86_64": 316, "amd64": 316, "aarch64": 276, "arm64": 276,
}
_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

_SENSITIVE_PATTERNS = (
    __import__("re").compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    __import__("re").compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"),
    __import__("re").compile(
        r"(?i)(api[_\- ]?key|authorization|access[_\- ]?token|"
        r"secret[_\- ]?key|client[_\- ]?secret|password|passwd)"
        r"\s*[:=]\s*\S+"
    ),
    __import__("re").compile(r"(?i)aws_secret_access_key"),
    __import__("re").compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


class RecorderError(ValueError):
    """记录器参数或合同错误（不包含敏感细节）。"""


class _JSONProblem(Exception):
    """JSON 读取问题，携带安全错误码。"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _contains_sensitive(value: str) -> bool:
    return any(pattern.search(value) for pattern in _SENSITIVE_PATTERNS)


def _looks_like_host_path(value: str) -> bool:
    text = value.strip()
    if _re_drive(text):
        return True
    if text.startswith("\\\\") or text.startswith("//"):
        return True
    if text.startswith("/") and "/" in text[1:]:
        return True
    lowered = text.lower()
    return lowered.startswith("file:") or lowered.startswith("device:") \
        or lowered.startswith("unc:")


def _re_drive(text: str) -> bool:
    return len(text) >= 3 and text[1] == ":" and text[0].isalpha() \
        and text[2] in "\\/"


def _safe_text(value: Any, limit: int = MAX_META_TEXT) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    if not text:
        return None
    if _contains_sensitive(text) or _looks_like_host_path(text):
        return None
    return text[:limit]


def _safe_code(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not __import__("re").fullmatch(_SAFE_CODE_RE, text):
        return None
    if _contains_sensitive(text):
        return None
    return text


def _validate_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise RecorderError(f"{field} 必须为非空字符串")
    if len(value) > 64:
        raise RecorderError(f"{field} 长度超出限制")
    if not __import__("re").match(_ID_RE, value):
        raise RecorderError(f"{field} 含非法字符")
    if ".." in value:
        raise RecorderError(f"{field} 不允许包含 ..")
    if value.endswith(".") or value.endswith(" "):
        raise RecorderError(f"{field} 不允许以点或空格结尾")
    if value.rstrip(".").lower() in _RESERVED_NAMES:
        raise RecorderError(f"{field} 为保留设备名")
    if value.split(".")[0].lower() in _RESERVED_NAMES:
        raise RecorderError(f"{field} 为保留设备名")
    if "/" in value or "\\" in value or ":" in value or "\x00" in value:
        raise RecorderError(f"{field} 含路径或控制字符")
    return value


def _validate_execution_id(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise RecorderError("execution_id 必须为非空字符串")
    if len(value) > 96:
        raise RecorderError("execution_id 长度超出限制")
    if not __import__("re").match(r"\A[A-Za-z0-9][A-Za-z0-9_.\-]{0,95}\Z", value):
        raise RecorderError("execution_id 含非法字符")
    if ".." in value or value.endswith(".") or value.endswith(" "):
        raise RecorderError("execution_id 形式不安全")
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stable_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload, ensure_ascii=False, allow_nan=False, sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_file(path: Path) -> Optional[str]:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _is_reparse_point(path: Path) -> bool:
    try:
        stat = os.lstat(path)
    except OSError:
        return False
    if getattr(stat, "st_file_attributes", 0) & 0x400:
        return True
    return os.path.islink(path)


def _is_regular_file(path: Path) -> bool:
    try:
        stat = os.lstat(path)
    except OSError:
        return False
    if getattr(stat, "st_file_attributes", 0) & 0x400:
        return False
    if os.path.islink(path):
        return False
    return (stat.st_mode & 0o170000) == 0o100000


def _is_real_dir(path: Path) -> bool:
    try:
        stat = os.lstat(path)
    except OSError:
        return False
    if getattr(stat, "st_file_attributes", 0) & 0x400:
        return False
    if os.path.islink(path):
        return False
    return (stat.st_mode & 0o170000) == 0o040000


def _assert_within(root: Path, target: Path) -> None:
    """校验 target 位于 root 内，且父目录链没有重定向。"""
    root_abs = os.path.abspath(str(root))
    target_abs = os.path.abspath(str(target))
    try:
        common = os.path.commonpath([root_abs, target_abs])
    except ValueError:
        raise RecorderError("目标路径不在实验根目录内") from None
    if os.path.normcase(common) != os.path.normcase(root_abs):
        raise RecorderError("目标路径不在实验根目录内")

    chain: list[Path] = []
    probe = Path(target_abs)
    while True:
        chain.append(probe)
        if os.path.normcase(str(probe)) == os.path.normcase(root_abs):
            break
        parent = probe.parent
        if str(parent) == str(probe):
            raise RecorderError("目标路径不在实验根目录内")
        probe = parent
    for item in reversed(chain):
        if not os.path.exists(item):
            continue
        if _is_reparse_point(item):
            raise RecorderError("路径链中存在符号链接或目录联接")
        lexical = os.path.abspath(str(item))
        real = os.path.realpath(str(item))
        if os.path.normcase(lexical) != os.path.normcase(real):
            raise RecorderError("路径链存在重定向")


def _mkdir_chain(root: Path, directory: Path) -> None:
    """逐级创建目录，并在创建后复核路径归属与重定向。"""
    if not root.exists():
        try:
            root.mkdir(parents=True, exist_ok=True)
        except OSError:
            raise RecorderError("实验根目录不可创建") from None
    if not _is_real_dir(root):
        raise RecorderError("实验根目录非法或被重定向")
    _assert_within(root, directory)
    relative = os.path.relpath(os.path.abspath(str(directory)),
                               os.path.abspath(str(root)))
    current = root
    if relative and relative != ".":
        for part in relative.split(os.sep):
            if not part or part == ".":
                continue
            current = current / part
            _assert_within(root, current)
            try:
                os.mkdir(current)
            except FileExistsError:
                if not _is_real_dir(current):
                    raise RecorderError("目录位置已被非目录对象占用")
            if _is_reparse_point(current):
                raise RecorderError("目录链中存在符号链接或目录联接")


def _write_new_file(path: Path, data: bytes) -> None:
    """独占创建并写入单个文件，随后 fsync。"""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    handle = os.open(str(path), flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            chunk = os.write(handle, view[written:])
            if chunk <= 0:
                raise OSError("写入长度异常")
            written += chunk
        os.fsync(handle)
    finally:
        os.close(handle)


def _write_new_file_tracked(path: Path, data: bytes) -> tuple[int, int]:
    """独占创建、写入并 fsync，返回创建文件的 (st_dev, st_ino)。

    通过可信文件描述符 fstat 获取身份，避免事后将替换文件登记为自身文件。
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    handle = os.open(str(path), flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            chunk = os.write(handle, view[written:])
            if chunk <= 0:
                raise OSError("写入长度异常")
            written += chunk
        os.fsync(handle)
        stat = os.fstat(handle)
    finally:
        os.close(handle)
    return stat.st_dev, stat.st_ino


def _dump_json(payload: Any) -> bytes:
    text = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, indent=2)
    return text.encode("utf-8")


def _int_guard(text: str) -> int:
    if len(text.lstrip("-")) > 40:
        raise ValueError("integer too long")
    return int(text)


def _float_guard(text: str) -> float:
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("non-finite")
    return value


def _reject_constant(_text: str) -> Any:
    raise ValueError("non-finite constant")


def _load_json_strict(path: Path) -> dict:
    """有界、严格读取 JSON；任何异常转为带安全错误码的 ``_JSONProblem``。"""
    try:
        stat = os.lstat(path)
    except OSError:
        raise _JSONProblem("MISSING") from None
    if getattr(stat, "st_file_attributes", 0) & 0x400 or os.path.islink(path):
        raise _JSONProblem("REDIRECT")
    if (stat.st_mode & 0o170000) != 0o100000:
        raise _JSONProblem("NOT_REGULAR")
    size = stat.st_size
    if size <= 0 or size > MAX_JSON_BYTES:
        raise _JSONProblem("SIZE")
    try:
        data = path.read_bytes()
    except OSError:
        raise _JSONProblem("UNREADABLE") from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _JSONProblem("ENCODING") from None
    duplicates: list[str] = []

    def _hook(pairs):
        seen = set()
        for key, _value in pairs:
            if key in seen:
                duplicates.append(key)
            seen.add(key)
        return dict(pairs)

    try:
        payload = json.loads(
            text, object_pairs_hook=_hook, parse_int=_int_guard,
            parse_float=_float_guard, parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise _JSONProblem("SYNTAX") from None
    if duplicates:
        raise _JSONProblem("DUPLICATE_KEY")
    if not isinstance(payload, dict):
        raise _JSONProblem("TYPE")
    return payload


def _load_libc() -> Any:
    """加载本地 C 运行库（仅用于 POSIX renameat2），不引入第三方依赖。"""
    try:
        import ctypes
        return ctypes.CDLL(None, use_errno=True)
    except (OSError, ImportError, AttributeError):
        return None


def _classify_rename_errno(code: int) -> str:
    import errno as _errno
    exists_codes = {
        getattr(_errno, "EEXIST", None), getattr(_errno, "ENOTEMPTY", None),
    }
    permission_codes = {
        getattr(_errno, "EPERM", None), getattr(_errno, "EACCES", None),
        getattr(_errno, "EROFS", None),
    }
    unsupported_codes = {
        getattr(_errno, "ENOSYS", None), getattr(_errno, "EINVAL", None),
        getattr(_errno, "ENOTSUP", None), getattr(_errno, "EOPNOTSUPP", None),
    }
    if code in exists_codes:
        return "exists"
    if code in permission_codes:
        return "permission"
    if code in unsupported_codes:
        return "unsupported"
    return "error"


def _noreplace_rename(
    src: Any,
    dst: Any,
    *,
    platform: Optional[str] = None,
    libc_loader: Any = None,
    os_rename: Any = None,
) -> dict:
    """平台安全的不覆盖目录发布。

    Windows：``os.rename`` 对已存在目标直接失败，天然不覆盖。
    Linux：优先 ``renameat2(RENAME_NOREPLACE)``；系统能力不可用时明确失败，
    绝不静默回退为普通 POSIX ``os.rename``（后者可能替换空目录）。

    返回 ``{"status": published|exists|unsupported|permission|error,
    "strategy": str, "errno": int|None}``。
    """
    target_platform = platform or ("windows" if os.name == "nt" else "linux")
    rename = os_rename or os.rename
    if target_platform == "windows":
        strategy = "windows_rename_noreplace"
        try:
            rename(str(src), str(dst))
            return {"status": "published", "strategy": strategy, "errno": None}
        except FileExistsError as exc:
            return {"status": "exists", "strategy": strategy,
                    "errno": getattr(exc, "errno", None)}
        except PermissionError as exc:
            return {"status": "permission", "strategy": strategy,
                    "errno": getattr(exc, "errno", None)}
        except OSError as exc:
            code = getattr(exc, "errno", None)
            status = _classify_rename_errno(code) if code is not None else "error"
            if status == "unsupported":
                status = "error"
            return {"status": status, "strategy": strategy, "errno": code}

    strategy = "linux_renameat2_noreplace"
    loader = libc_loader or _load_libc
    try:
        libc = loader()
    except Exception:
        libc = None
    if libc is None:
        return {"status": "unsupported", "strategy": strategy, "errno": None}
    try:
        import ctypes
        import platform as _platform
        src_bytes = os.fsencode(str(src))
        dst_bytes = os.fsencode(str(dst))
        if hasattr(libc, "renameat2"):
            func = libc.renameat2
            func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                             ctypes.c_char_p, ctypes.c_uint]
            func.restype = ctypes.c_int
            result_code = func(_AT_FDCWD, src_bytes, _AT_FDCWD, dst_bytes,
                               RENAME_NOREPLACE)
        else:
            syscall = getattr(libc, "syscall", None)
            number = _RENAMEAT2_SYSCALLS.get(_platform.machine().lower())
            if syscall is None or number is None:
                return {"status": "unsupported", "strategy": strategy,
                        "errno": None}
            syscall.restype = ctypes.c_int
            result_code = syscall(
                ctypes.c_long(number), ctypes.c_int(_AT_FDCWD),
                ctypes.c_char_p(src_bytes), ctypes.c_int(_AT_FDCWD),
                ctypes.c_char_p(dst_bytes), ctypes.c_uint(RENAME_NOREPLACE),
            )
        if result_code == 0:
            return {"status": "published", "strategy": strategy, "errno": None}
        code = ctypes.get_errno()
        return {"status": _classify_rename_errno(code), "strategy": strategy,
                "errno": code}
    except (AttributeError, TypeError, ValueError, OSError):
        return {"status": "unsupported", "strategy": strategy, "errno": None}


_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()

_IDENTITY_THREAD_LOCKS: dict[str, threading.Lock] = {}
_IDENTITY_THREAD_GUARD = threading.Lock()


def _thread_lock(key: str) -> threading.Lock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


def _identity_thread_lock(key: str) -> threading.Lock:
    with _IDENTITY_THREAD_GUARD:
        lock = _IDENTITY_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _IDENTITY_THREAD_LOCKS[key] = lock
        return lock


# ---------------------------------------------------------------------------
# 记录器
# ---------------------------------------------------------------------------
class ExperimentRecorder:
    """单实验、单系统的答卷封存与完整性验证记录器。"""

    def __init__(
        self,
        config: Any,
        *,
        experiment_id: str,
        system_id: str,
    ) -> None:
        root = getattr(config, "experiments_root", None)
        if root is None:
            raise RecorderError("config.experiments_root 未配置")
        try:
            root_path = Path(root)
        except TypeError:
            raise RecorderError("config.experiments_root 非法") from None
        if not root_path.is_absolute():
            raise RecorderError("config.experiments_root 必须为绝对路径")
        self._root = root_path
        self._experiment_id = _validate_identifier(experiment_id, "experiment_id")
        self._system_id = _validate_identifier(system_id, "system_id")
        self._max_model_calls = getattr(config, "max_model_calls", None)
        self._max_repair_attempts = getattr(config, "max_repair_attempts", None)

    @property
    def experiment_id(self) -> str:
        return self._experiment_id

    @property
    def system_id(self) -> str:
        return self._system_id

    # -- 路径布局 -----------------------------------------------------------
    def _experiment_root(self) -> Path:
        return self._root / self._experiment_id

    def _submissions_dir(self, task_id: str) -> Path:
        return (self._experiment_root() / "submissions" / self._system_id
                / task_id)

    def _records_dir(self, task_id: str) -> Path:
        return self._experiment_root() / "records" / self._system_id / task_id

    def _manifest_path(self, task_id: str) -> Path:
        return (self._experiment_root() / "manifests" / self._system_id
                / f"{task_id}.json")

    def _lock_path(self, task_id: str) -> Path:
        return (self._experiment_root() / "_locks" / self._system_id
                / f"{task_id}.lock")

    def _staging_base(self) -> Path:
        return self._experiment_root() / "_staging"

    def _task_staging_dir(self, task_id: str) -> Path:
        return self._staging_base() / self._system_id / task_id

    def _relative(self, path: Path) -> str:
        try:
            relative = os.path.relpath(str(path), str(self._experiment_root()))
        except ValueError:
            return ""
        return relative.replace(os.sep, "/")

    # ==================================================================
    # 公开接口
    # ==================================================================
    def record(
        self,
        public_task: Any,
        result: Any,
        *,
        run_metadata: Any = None,
        execution_id: Any = None,
    ) -> dict:
        task_id = self._public_task_id(public_task)
        invoked = None
        if execution_id is not None:
            invoked = _validate_execution_id(execution_id)
        report = getattr(result, "report", None)
        artifacts = getattr(result, "artifacts", None)
        if not isinstance(report, dict) or not isinstance(artifacts, dict):
            return self._contract_invalid(
                task_id, "RESULT_CONTRACT_INVALID",
                "结果对象不符合 HarnessResult 合同，未写入任何文件",
            )
        if report.get("task_id") != task_id:
            return self._contract_invalid(
                task_id, "TASK_ID_MISMATCH",
                "结果报告题号与公开任务不一致，未写入任何文件",
            )
        status = report.get("status")
        if not isinstance(status, str):
            return self._contract_invalid(
                task_id, "RESULT_STATUS_INVALID",
                "结果报告缺少合法状态，未写入任何文件",
            )

        metadata = self._sanitize_metadata(run_metadata)
        execution, source = self._resolve_execution_id(
            report, task_id, invoked, artifacts,
        )
        if execution is None:
            return self._contract_invalid(
                task_id, "IDENTITY_INSUFFICIENT",
                "缺少可区分单次运行的标识，请提供 execution_id",
            )
        result_digest = self._result_digest(report, public_task, artifacts)

        identity_key = (str(self._root), self._experiment_id,
                        self._system_id, execution)
        with _identity_thread_lock(identity_key):
            file_lock = self._acquire_identity_lock(execution)
            if file_lock["state"] != "acquired":
                return self._contract_invalid(
                    task_id, "IDENTITY_BUSY",
                    "无法取得单次运行身份锁，本次未写入任何文件",
                )
            try:
                outcome = self._record_dispatch(
                    public_task, report, artifacts, task_id, metadata,
                    execution, source, invoked, result_digest,
                )
            finally:
                identity_cleanup = self._release_identity_lock(file_lock)
        if identity_cleanup not in _CLEANUP_OK_STATUSES:
            outcome = self._attach_cleanup(
                outcome, {"identity_lock": identity_cleanup}
            )
        return outcome

    def _record_dispatch(
        self,
        public_task: Any,
        report: dict,
        artifacts: Any,
        task_id: str,
        metadata: dict,
        execution: str,
        source: str,
        invoked: Optional[str],
        result_digest: str,
    ) -> dict:
        if invoked is not None:
            used_by = self._execution_record_anywhere(invoked)
            if used_by == "incomplete":
                return self._contract_invalid(
                    task_id, "IDENTITY_SCAN_INCOMPLETE",
                    "无法完成既有运行身份扫描，拒绝创建可能重复的计费记录",
                )
            if used_by not in (None, "not_found") and used_by != task_id:
                return self._contract_invalid(
                    task_id, "EXECUTION_ID_CONFLICT",
                    "同一 execution_id 已用于其他题号，拒绝错误合并",
                )
        status = report["status"]
        if status == SUCCESS_STATUS:
            return self._record_success(public_task, report, artifacts, task_id,
                                        metadata, execution, source,
                                        result_digest)
        if status == NOT_VALIDATED_STATUS:
            return self._record_non_publishable(
                public_task, report, task_id, metadata, status,
                "NOT_ELIGIBLE", "5B 产品未经过 6B 结构核验，不得作为正式答卷发布",
                execution, source, result_digest,
            )
        if status in FAILURE_STATUSES:
            return self._record_failure(public_task, report, artifacts, task_id,
                                        metadata, status, execution, source,
                                        result_digest)
        return self._contract_invalid(
            task_id, "RESULT_STATUS_UNKNOWN",
            "结果状态不在可接受白名单内，未写入任何文件",
        )

    def verify(self, task_id: str, *, public_task: Any = None) -> dict:
        try:
            task = _validate_identifier(task_id, "task_id")
        except RecorderError as exc:
            return self._verify_result(str(task_id), "CORRUPTED",
                                       "TASK_ID_INVALID", str(exc))
        try:
            return self._verify_maybe_raise(task, public_task)
        except RecorderError:
            return self._verify_result(task, "CORRUPTED", "PATH_REDIRECT",
                                       "路径链存在重定向或越界")
        except _JSONProblem as problem:
            return self._verify_result(task, "CORRUPTED", problem.code,
                                       "核验资料不可解析")
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return self._verify_result(task, "CORRUPTED", "UNEXPECTED_DATA",
                                       "核验资料结构异常，已安全终止")

    def inspect(self, task_id: str) -> dict:
        try:
            task = _validate_identifier(task_id, "task_id")
        except RecorderError as exc:
            return self._inspect_result(str(task_id), "CORRUPTED",
                                        {"detail": str(exc),
                                         "accounting_complete": False,
                                         "requires_review": True})
        try:
            return self._inspect_maybe_raise(task)
        except RecorderError:
            return self._inspect_result(task, "CORRUPTED",
                                        {"detail": "路径链存在重定向或越界",
                                         "accounting_complete": False,
                                         "requires_review": True})
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return self._inspect_result(task, "CORRUPTED",
                                        {"detail": "目录或记录不可读取",
                                         "accounting_complete": False,
                                         "requires_review": True})

    # ==================================================================
    # 身份
    # ==================================================================
    def _resolve_execution_id(
        self,
        report: dict,
        task_id: str,
        provided: Optional[str],
        artifacts: Any,
    ) -> tuple[Optional[str], Optional[str]]:
        if provided is not None:
            return provided, "provided"
        attempt = report.get("latest_valid_attempt_id")
        # attempt_id 必须是可信尝试令牌（32 位十六进制等安全 code）。
        has_attempt = isinstance(attempt, str) and _safe_code(attempt) is not None
        request_ids, requests_reliable = self._request_identity_detail(
            report.get("model_requests")
        )
        # 仅凭 run_id、调用次数、状态、Token 合计等普通统计不足以区分独立运行。
        if not has_attempt and not requests_reliable:
            return None, None
        usage = report.get("usage") if isinstance(report.get("usage"), dict) else {}
        fields = usage.get("fields") if isinstance(usage.get("fields"), dict) else {}
        usage_digest = _sha256(_stable_bytes({
            name: (fields.get(name) or {}).get("sum")
            if isinstance(fields.get(name), dict) else None
            for name in _USAGE_FIELDS
        }))
        artifact_digest = None
        if isinstance(artifacts, dict) and artifacts:
            try:
                artifact_digest = _sha256(_stable_bytes({
                    name: _sha256(artifacts[name])
                    for name in sorted(artifacts.keys())
                    if type(artifacts.get(name)) is bytes
                }))
            except (TypeError, ValueError):
                artifact_digest = None
        fingerprint = {
            "task_id": task_id,
            "status": report.get("status"),
            "run_id": report.get("run_id") if _is_plain_int(report.get("run_id"))
            else None,
            "attempt": attempt if has_attempt else None,
            "request_ids": request_ids,
            "model_calls": report.get("model_calls"),
            "execution_count": report.get("execution_count"),
            "repair_count": report.get("repair_count"),
            "validation_count": report.get("validation_count"),
            "artifact_digest": artifact_digest,
            "usage_digest": usage_digest,
        }
        return "auto_" + _sha256(_stable_bytes(fingerprint))[:32], "derived"

    def _request_identity(self, value: Any) -> list[str]:
        """提取真实请求标识（脱敏）。调用序号不作为请求身份。"""
        identities, _reliable = self._request_identity_detail(value)
        return identities

    def _request_identity_detail(self, value: Any) -> tuple[list[str], bool]:
        """返回 (真实请求标识列表, 是否全部请求都有真实标识)。

        缺少真实 request_id（超时、连接失败等）时不得用 call_index 冒充身份。
        """
        if not isinstance(value, list) or not value:
            return [], False
        identities: list[str] = []
        all_have_ids = True
        for entry in value[:MAX_REQUESTS]:
            if not isinstance(entry, dict):
                all_have_ids = False
                continue
            request_id = _safe_text(entry.get("request_id"), 128)
            if request_id is None:
                all_have_ids = False
                continue
            identities.append(request_id)
        return identities, bool(identities) and all_have_ids

    def _result_digest(
        self, report: dict, public_task: Any, artifacts: Any
    ) -> str:
        """计算一次运行结果的稳定摘要，用于同一 execution_id 内容一致性校验。

        不包含动态生成的 record_id 与保存时间；敏感字段脱敏。
        """
        task_digest = self._public_task_digest(public_task)
        request_ids = self._request_identity(report.get("model_requests"))
        usage = report.get("usage")
        usage_digest = None
        if isinstance(usage, dict):
            fields = usage.get("fields")
            if isinstance(fields, dict):
                usage_digest = _sha256(_stable_bytes({
                    name: {
                        "sum": (fields.get(name) or {}).get("sum"),
                        "known_count": (fields.get(name) or {}).get("known_count"),
                        "missing_count": (fields.get(name) or {}).get("missing_count"),
                    }
                    for name in _USAGE_FIELDS
                }))
        artifact_digest = None
        if isinstance(artifacts, dict):
            try:
                artifact_digest = _sha256(_stable_bytes({
                    name: _sha256(artifacts[name])
                    for name in sorted(artifacts.keys())
                    if type(artifacts.get(name)) is bytes
                }))
            except (TypeError, ValueError):
                artifact_digest = None
        payload = {
            "task_digest": task_digest,
            "status": report.get("status"),
            "run_id": report.get("run_id"),
            "attempt_id": report.get("latest_valid_attempt_id"),
            "model_calls": report.get("model_calls"),
            "request_ids": request_ids,
            "usage_digest": usage_digest,
            "artifact_digest": artifact_digest,
            "final_validation_status": report.get("final_validation_status"),
        }
        return _sha256(_stable_bytes(payload))

    # ==================================================================
    # 成功封存
    # ==================================================================
    def _record_success(
        self,
        public_task: Any,
        report: dict,
        artifacts: dict,
        task_id: str,
        metadata: dict,
        execution: str,
        source: str,
        result_digest: str,
    ) -> dict:
        problems: list[str] = []
        if report.get("final_validation_status") != "VALIDATION_PASSED":
            problems.append("FINAL_VALIDATION_NOT_PASSED")
        payload = self._artifact_bytes(artifacts, problems)
        history_problem = self._history_problem(report)
        if history_problem is not None:
            problems.append(history_problem)
        context = {
            "report": report,
            "metadata": metadata,
            "execution": execution,
            "source": source,
            "public_task": public_task,
            "task_id": task_id,
            "result_digest": result_digest,
        }
        if problems:
            return self._record_non_publishable(
                public_task, report, task_id, metadata, SUCCESS_STATUS,
                "CONTRACT_ANOMALY", "成功结果不满足封存条件：" + problems[0],
                execution, source, result_digest,
            )

        revalidation = self._revalidate_bytes(public_task, task_id, payload)
        if revalidation.get("status") != "VALIDATION_PASSED":
            return self._record_non_publishable(
                public_task, report, task_id, metadata, SUCCESS_STATUS,
                "SEAL_REVALIDATION_FAILED",
                "封存前本地结构复核未通过，未发布正式答卷",
                execution, source, result_digest,
            )
        return self._publish(payload, context, revalidation)

    def _artifact_bytes(
        self, artifacts: dict, problems: list[str]
    ) -> dict[str, bytes]:
        if set(artifacts.keys()) != ARTIFACT_SET:
            problems.append("ARTIFACT_SET_INVALID")
            return {}
        payload: dict[str, bytes] = {}
        for name in ARTIFACT_NAMES:
            value = artifacts.get(name)
            if type(value) is not bytes:
                problems.append("ARTIFACT_TYPE_INVALID")
                return {}
            if not value:
                problems.append("ARTIFACT_EMPTY")
                return {}
            payload[name] = value
        return payload

    def _history_problem(self, report: dict) -> Optional[str]:
        history = report.get("validation_history")
        count = report.get("validation_count")
        if not isinstance(history, list) or not history:
            return "VALIDATION_HISTORY_MISSING"
        if not _is_plain_int(count) or count != len(history):
            return "VALIDATION_HISTORY_INCONSISTENT"
        last = history[-1]
        if not isinstance(last, dict):
            return "VALIDATION_HISTORY_INCONSISTENT"
        if last.get("status") != "VALIDATION_PASSED":
            return "LAST_VALIDATION_NOT_PASSED"
        attempt_id = last.get("attempt_id")
        latest = report.get("latest_valid_attempt_id")
        if not isinstance(attempt_id, str) or not attempt_id:
            return "LAST_ATTEMPT_MISSING"
        if attempt_id != latest:
            return "LAST_ATTEMPT_MISMATCH"
        if _safe_code(attempt_id) is None:
            return "LAST_ATTEMPT_MISSING"
        if last.get("repair_triggered") is not False:
            return "LAST_REPAIR_FLAG_INVALID"
        return None

    # ==================================================================
    # 发布主流程
    # ==================================================================
    def _publish(
        self,
        payload: dict[str, bytes],
        context: dict,
        revalidation: dict,
    ) -> dict:
        task_id = context["task_id"]
        execution = context["execution"]
        lock_key = f"{self._root}|{self._experiment_id}|{self._system_id}|{task_id}"
        with _thread_lock(lock_key):
            lock = self._acquire_lock(task_id, execution)
            if lock["state"] != "acquired":
                return self._lock_refusal(task_id, lock)
            staging = None
            handle_box: dict[str, Any] = {"staging": None}
            cleanup: dict[str, str] = {}
            try:
                existing = self._existing_state(payload, context)
                if existing is not None:
                    result = existing
                else:
                    staging = self._stage(task_id, payload, handle_box)
                    record = self._build_record(
                        context["report"], task_id, context["metadata"],
                        SUCCESS_STATUS, "COMMITTED",
                        "通过 6B 结构核验并完成封存前复核", payload,
                        context["public_task"], execution, context["source"],
                        context.get("result_digest"),
                    )
                    record["pre_seal_revalidation"] = revalidation
                    result = self._commit(task_id, staging, payload, record,
                                          revalidation, handle_box)
            except _JSONProblem as problem:
                result = self._seal_failed(
                    task_id, context, "SEAL_DATA_INVALID",
                    f"封存资料异常：{problem.code}",
                )
            except RecorderError as exc:
                result = self._seal_failed(task_id, context, "SEAL_REFUSED",
                                           str(exc))
            except OSError:
                result = self._seal_failed(task_id, context, "SEAL_IO_FAILED",
                                           "封存过程出现文件系统异常")
            finally:
                if staging is not None:
                    cleanup["staging"] = self._cleanup_staging(staging)
                else:
                    internal = handle_box.get("staging_cleanup")
                    if internal is not None:
                        cleanup["staging"] = str(internal)
                cleanup["task_lock"] = self._release_lock(lock["handle"])
            return self._attach_cleanup(result, cleanup)

    def _attach_cleanup(
        self, result: dict, cleanup: dict[str, str]
    ) -> dict:
        """把暂存清理与锁释放的实际结果可靠传递给调用方。"""
        abnormal = {
            key: value for key, value in cleanup.items()
            if value not in _CLEANUP_OK_STATUSES
        }
        result["cleanup"] = dict(cleanup)
        if abnormal:
            result["cleanup_warnings"] = dict(abnormal)
            result["requires_manual_cleanup"] = True
            result["requires_review"] = True
            result["safe_to_continue"] = bool(result.get("committed"))
            if result.get("committed"):
                # 正式答卷已完整提交：保留提交结论，但明确警告残留资源。
                result["status_before_cleanup_warning"] = result.get("status")
                result["status"] = "COMMITTED_WITH_CLEANUP_WARNING"
                result["detail"] = (
                    "正式答卷已完整提交，但存在资源清理异常，需人工处理残留"
                )
            else:
                result["safe_to_continue"] = False
                result["residue"] = {
                    "staging": cleanup.get("staging"),
                    "task_lock": cleanup.get("task_lock"),
                }
                result["detail"] = (
                    "提交未完成且存在资源清理异常，已保留现场待人工处理"
                )
        else:
            result["requires_manual_cleanup"] = False
            result.setdefault("safe_to_continue", bool(result.get("committed")))
        return result

    def _lock_refusal(self, task_id: str, lock: dict) -> dict:
        if lock["state"] == "held":
            return {
                "status": "BUSY",
                "seal_status": "BUSY",
                "category": "BUSY",
                "experiment_id": self._experiment_id,
                "system_id": self._system_id,
                "task_id": task_id,
                "record_id": None,
                "run_status": None,
                "committed": False,
                "record_path": None,
                "manifest_path": None,
                "artifacts": [],
                "detail": "其他运行持有该目标锁，本次未写入任何文件",
            }
        if lock["state"] == "invalid":
            return self._seal_failed(task_id, None, "LOCK_PATH_INVALID",
                                     "锁路径越界或存在重定向，已拒绝发布")
        return self._seal_failed(task_id, None, "LOCK_UNAVAILABLE",
                                 "无法确认取得独占锁，已拒绝发布")

    # ------------------------------------------------------------------
    # 目标状态检查（防覆盖 / 幂等 / 冲突）
    # ------------------------------------------------------------------
    def _existing_state(
        self, payload: dict[str, bytes], context: dict
    ) -> Optional[dict]:
        task_id = context["task_id"]
        execution = context["execution"]
        manifest_path = self._manifest_path(task_id)
        submissions = self._submissions_dir(task_id)

        if manifest_path.exists() or submissions.exists():
            verified = self.verify(task_id)
            status = verified.get("status")
            if status != "VERIFIED":
                blocked = "CORRUPTED" if status == "CORRUPTED" else "INCOMPLETE"
                return self._blocked_state(
                    task_id, blocked, verified.get("reason"),
                    "存在不完整或不可信的已封存资料，保留现场且不覆盖",
                )
            kind, prior = self._execution_record(task_id, execution)
            if kind == "incomplete":
                scan_status = self._scan_records(task_id)[1]
                return self._blocked_state(
                    task_id, "INCOMPLETE", f"RECORDS_{scan_status.upper()}",
                    "该题既有运行记录无法确认，保留正式答卷且不写入新计量",
                )
            if kind == "found" and prior is not None:
                if prior.get("result_digest") != context.get("result_digest"):
                    return self._contract_invalid(
                        task_id, "EXECUTION_ID_CONFLICT",
                        "同一 execution_id 对应不同运行内容，拒绝错误合并",
                    )
                return self._already_recorded(task_id, execution, prior)
            sealed_digest = self._manifest_public_task_digest(task_id)
            current_digest = self._public_task_digest(context["public_task"])
            if sealed_digest is not None and current_digest is not None \
                    and sealed_digest != current_digest:
                return self._record_independent_run(
                    task_id, execution, context, "TASK_VERSION_CONFLICT",
                    "公开任务合同已变化，保留原正式答卷并记录本次独立运行",
                )
            try:
                same = all(
                    (submissions / name).read_bytes() == payload[name]
                    for name in ARTIFACT_NAMES
                )
            except OSError:
                return self._blocked_state(
                    task_id, "INCOMPLETE", "ARTIFACT_UNREADABLE",
                    "已封存答卷不可读取，保留现场且不覆盖",
                )
            if same:
                return self._record_independent_run(
                    task_id, execution, context, "DUPLICATE_CONTENT",
                    "本次独立运行产物与已封存答卷一致，仅追加运行记录",
                )
            return self._record_independent_run(
                task_id, execution, context, "CONFLICT",
                "本次独立运行产物与已封存答卷不同，保留原件并记录本次运行",
            )

        staging_dir = self._task_staging_dir(task_id)
        try:
            if staging_dir.exists() and any(staging_dir.iterdir()):
                return self._blocked_state(
                    task_id, "INCOMPLETE", "STAGING_RESIDUE",
                    "该题暂存目录存在可归属残留，需人工确认后再发布",
                )
        except OSError:
            return self._blocked_state(task_id, "INCOMPLETE",
                                       "STAGING_UNREADABLE",
                                       "暂存目录不可读取，保留现场")

        records, scan_status = self._scan_records(task_id)
        if scan_status in ("corrupted", "unreadable", "invalid_dir", "truncated"):
            return self._blocked_state(
                task_id, "CORRUPTED" if scan_status == "corrupted"
                else "INCOMPLETE", f"RECORDS_{scan_status.upper()}",
                "该题存在无法确认的既有运行记录，保留现场且不发布",
            )
        if any(record.get("seal_status") == "COMMITTED" for record in records):
            return self._blocked_state(
                task_id, "INCOMPLETE", "ORPHAN_COMMITTED_RECORD",
                "存在已提交运行记录但缺少正式答卷与清单，需人工恢复",
            )
        kind, prior = self._execution_record(task_id, execution)
        if kind == "incomplete":
            return self._blocked_state(
                task_id, "INCOMPLETE", "IDENTITY_SCAN_INCOMPLETE",
                "无法完成既有运行身份扫描，保留现场且不发布",
            )
        if kind == "found" and prior is not None:
            return self._already_recorded(task_id, execution, prior)
        return None

    def _manifest_public_task_digest(self, task_id: str) -> Optional[str]:
        """读取已提交清单中的公开任务摘要（只读，不校验其它字段）。"""
        manifest_path = self._manifest_path(task_id)
        try:
            manifest = _load_json_strict(manifest_path)
        except _JSONProblem:
            return None
        digest = manifest.get("public_task_digest")
        if not isinstance(digest, str) \
                or not __import__("re").fullmatch(_SHA_RE, digest):
            return None
        return digest

    def _blocked_state(
        self, task_id: str, status: str, reason: Optional[str], detail: str
    ) -> dict:
        return {
            "status": status,
            "seal_status": status,
            "category": "INCOMPLETE" if status == "INCOMPLETE" else "CORRUPTED",
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "record_id": None,
            "run_status": None,
            "committed": False,
            "record_path": None,
            "manifest_path": None,
            "artifacts": [],
            "reason": reason,
            "detail": detail,
        }

    def _already_recorded(
        self, task_id: str, execution: str, prior: dict
    ) -> dict:
        seal = prior.get("seal_status")
        committed = seal == "COMMITTED"
        return {
            "status": "ALREADY_RECORDED",
            "seal_status": seal,
            "category": "IDEMPOTENT",
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "execution_id": execution,
            "record_id": prior.get("record_id"),
            "run_status": prior.get("run_status"),
            "committed": False,
            "existing_committed": committed,
            "record_path": None,
            "manifest_path": (
                self._relative(self._manifest_path(task_id))
                if committed else None
            ),
            "artifacts": [],
            "detail": "同一次运行已记录，未重复发布也未重复记账",
        }

    def _record_independent_run(
        self,
        task_id: str,
        execution: str,
        context: dict,
        seal_status: str,
        detail: str,
    ) -> dict:
        record = self._build_record(
            context["report"], task_id, context["metadata"], SUCCESS_STATUS,
            seal_status, detail, None, context["public_task"], execution,
            context["source"], context.get("result_digest"),
        )
        written = self._persist_record(task_id, record)
        status = seal_status if written else "SEAL_FAILED"
        accounting = record.get("accounting") or {}
        return {
            "status": status,
            "seal_status": seal_status,
            "category": seal_status,
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "execution_id": execution,
            "accounting_trusted": accounting.get("trusted") is True,
            "record_id": record["record_id"] if written else None,
            "run_status": SUCCESS_STATUS,
            "committed": False,
            "existing_committed": True,
            "record_path": (
                self._relative(self._records_dir(task_id)
                               / f"{record['record_id']}.json")
                if written else None
            ),
            "manifest_path": self._relative(self._manifest_path(task_id)),
            "artifacts": [],
            "detail": (
                detail if written
                else "本次运行记录未能持久化，未发布也未覆盖正式答卷"
            ),
        }

    # ------------------------------------------------------------------
    # 提交
    # ------------------------------------------------------------------
    def _rename_noreplace(self, src: Path, dst: Path) -> dict:
        """同文件系统一次性目录发布，平台分支保证不覆盖已有目标。"""
        return _noreplace_rename(src, dst)

    def _commit(
        self,
        task_id: str,
        handle: dict,
        payload: dict[str, bytes],
        record: dict,
        revalidation: dict,
        stage_handle: dict,
    ) -> dict:
        submissions = self._submissions_dir(task_id)
        records_dir = self._records_dir(task_id)
        manifest_path = self._manifest_path(task_id)

        _mkdir_chain(self._root, submissions.parent)
        _assert_within(self._root, submissions)
        try:
            stage_stat = os.lstat(handle["path"])
        except OSError:
            return self._blocked_state(
                task_id, "INCOMPLETE", "STAGING_VANISHED",
                "发布前暂存目录已不存在，保留现场",
            )
        if stage_stat.st_dev != handle["dev"] \
                or stage_stat.st_ino != handle["ino"] \
                or _is_reparse_point(handle["path"]):
            return self._blocked_state(
                task_id, "INCOMPLETE", "STAGING_IDENTITY_CHANGED",
                "暂存目录身份与本轮创建时不一致，保留现场且不发布",
            )
        staging_problem = self._verify_staging_files(handle)
        if staging_problem is not None:
            return self._blocked_state(
                task_id, "INCOMPLETE", staging_problem,
                "暂存文件身份或内容被替换，保留现场且不发布",
            )
        if submissions.exists() or os.path.lexists(str(submissions)):
            return self._blocked_state(
                task_id, "INCOMPLETE", "TARGET_APPEARED",
                "发布前目标答卷目录已被其他主体创建，保留对方文件",
            )
        publish = self._rename_noreplace(handle["path"], submissions)
        if publish.get("status") != "published":
            reason_map = {
                "exists": ("TARGET_APPEARED",
                           "目标答卷目录已存在，保留对方文件且不覆盖"),
                "unsupported": ("PLATFORM_NOREPLACE_UNSUPPORTED",
                                "当前平台不支持严格不覆盖发布，已安全失败"),
                "permission": ("PUBLISH_PERMISSION_DENIED",
                               "发布目录权限不足，已安全失败"),
            }
            reason, detail = reason_map.get(
                publish.get("status"),
                ("PUBLISH_IO_ERROR", "目录发布出现文件系统错误，已安全失败"),
            )
            return self._blocked_state(task_id, "INCOMPLETE", reason, detail)
        publish_strategy = publish.get("strategy")
        published_stat = os.lstat(submissions)
        if published_stat.st_dev != handle["dev"] \
                or published_stat.st_ino != handle["ino"]:
            return self._blocked_state(
                task_id, "CORRUPTED", "PUBLISH_IDENTITY_MISMATCH",
                "发布后的目录身份与本轮暂存不一致，保留现场",
            )
        try:
            entries = sorted(p.name for p in submissions.iterdir())
        except OSError:
            return self._blocked_state(task_id, "INCOMPLETE",
                                       "SUBMISSIONS_UNREADABLE",
                                       "发布后答卷目录不可读取")
        if entries != sorted(ARTIFACT_NAMES):
            return self._blocked_state(
                task_id, "CORRUPTED", "PUBLISH_CONTENT_MISMATCH",
                "发布后答卷目录文件集合不符合合同，保留现场",
            )
        for name in ARTIFACT_NAMES:
            target = submissions / name
            if not _is_regular_file(target) or _is_reparse_point(target):
                return self._blocked_state(task_id, "CORRUPTED",
                                           "PUBLISH_CONTENT_MISMATCH",
                                           "发布后答卷文件类型异常")
            try:
                data = target.read_bytes()
            except OSError:
                return self._blocked_state(task_id, "INCOMPLETE",
                                           "ARTIFACT_UNREADABLE",
                                           "发布后答卷不可读取")
            if data != payload[name]:
                return self._blocked_state(
                    task_id, "CORRUPTED", "PUBLISH_CONTENT_MISMATCH",
                    "发布后答卷字节与暂存不一致，保留现场",
                )

        _mkdir_chain(self._root, records_dir)
        record_name = f"{record['record_id']}.json"
        record_bytes = _dump_json(record)
        try:
            _write_new_file(records_dir / record_name, record_bytes)
        except OSError:
            return self._blocked_state(
                task_id, "INCOMPLETE", "RECORD_WRITE_FAILED",
                "运行记录写入失败，正式答卷已发布但尚未提交完成",
            )

        manifest = {
            "format_version": RECORD_FORMAT_VERSION,
            "kind": MANIFEST_KIND,
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "question_id": task_id,
            "record_id": record["record_id"],
            "record_file": record_name,
            "record_sha256": _sha256(record_bytes),
            "execution_id": record["execution_id"],
            "run_id": record.get("run_id"),
            "attempt_id": record.get("latest_valid_attempt_id"),
            "status": SUCCESS_STATUS,
            "committed": True,
            "created_at": _now_utc(),
            "public_task_digest": record["public_task"]["digest"],
            "artifacts": [
                {"name": name, "size": len(payload[name]),
                 "sha256": _sha256(payload[name])}
                for name in ARTIFACT_NAMES
            ],
            "artifact_count": len(ARTIFACT_NAMES),
            "pre_seal_revalidation": revalidation,
            "integrity_note": (
                "SHA-256 仅用于核对内容完整性，不防御同时篡改答卷与全部清单"
            ),
            "publish_strategy": publish_strategy,
            "linux_validation_todo": (
                None if publish_strategy == "windows_rename_noreplace"
                else "真实 Linux 文件系统 renameat2 不覆盖发布待随任务八环境联调验证"
            ),
        }
        _mkdir_chain(self._root, manifest_path.parent)
        try:
            _write_new_file(manifest_path, _dump_json(manifest))
        except OSError:
            return self._blocked_state(
                task_id, "INCOMPLETE", "MANIFEST_WRITE_FAILED",
                "清单写入失败或已存在，未标记提交完成且未覆盖旧清单",
            )
        finally:
            self._discard_stage_parent(stage_handle)

        verified = self.verify(task_id)
        if verified.get("status") != "VERIFIED":
            return self._blocked_state(
                task_id, "INCOMPLETE", verified.get("reason"),
                "提交后一致性复核未通过，标记为待恢复",
            )
        return {
            "status": "RECORDED",
            "seal_status": "COMMITTED",
            "category": "SUCCESS",
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "execution_id": record["execution_id"],
            "record_id": record["record_id"],
            "run_status": SUCCESS_STATUS,
            "committed": True,
            "record_path": self._relative(records_dir / record_name),
            "manifest_path": self._relative(manifest_path),
            "artifacts": manifest["artifacts"],
            "accounting_trusted": (record.get("accounting") or {})
            .get("trusted") is True,
            "detail": "三份原始字节已一次性发布并通过完整性复核",
        }

    # ==================================================================
    # 失败 / 不发布记录
    # ==================================================================
    def _record_non_publishable(
        self,
        public_task: Any,
        report: dict,
        task_id: str,
        metadata: dict,
        run_status: str,
        seal_status: str,
        detail: str,
        execution: str,
        source: str,
        result_digest: str,
    ) -> dict:
        conflict = self._prior_conflict(task_id, execution, result_digest)
        if conflict is not None:
            return conflict
        record = self._build_record(
            report, task_id, metadata, run_status, seal_status, detail, None,
            public_task, execution, source, result_digest,
        )
        return self._write_record_only(record, task_id, seal_status, detail)

    def _record_failure(
        self,
        public_task: Any,
        report: dict,
        artifacts: Any,
        task_id: str,
        metadata: dict,
        status: str,
        execution: str,
        source: str,
        result_digest: str,
    ) -> dict:
        conflict = self._prior_conflict(task_id, execution, result_digest)
        if conflict is not None:
            return conflict
        seal_status = "FAILED_RUN"
        detail = "失败运行仅保存脱敏运行记录"
        if isinstance(artifacts, dict) and artifacts:
            seal_status = "CONTRACT_ANOMALY"
            detail = "失败结果携带产物，按合同异常记录且未发布"
        record = self._build_record(
            report, task_id, metadata, status, seal_status, detail, None,
            public_task, execution, source, result_digest,
        )
        return self._write_record_only(record, task_id, seal_status, detail)

    def _prior_conflict(
        self, task_id: str, execution: str, result_digest: str
    ) -> Optional[dict]:
        """同一 execution_id 已存在时校验内容一致性，矛盾则拒绝合并。"""
        kind, prior = self._execution_record(task_id, execution)
        if kind == "incomplete":
            return self._contract_invalid(
                task_id, "IDENTITY_SCAN_INCOMPLETE",
                "无法完成既有运行身份扫描，拒绝创建可能重复的计费记录",
            )
        if kind == "not_found" or prior is None:
            return None
        if prior.get("result_digest") != result_digest:
            return self._contract_invalid(
                task_id, "EXECUTION_ID_CONFLICT",
                "同一 execution_id 对应不同运行内容，拒绝错误合并",
            )
        return self._already_recorded(task_id, execution, prior)

    def _write_record_only(
        self, record: dict, task_id: str, seal_status: str, detail: str
    ) -> dict:
        written = self._persist_record(task_id, record)
        if not written:
            return self._seal_failed(
                task_id, None, "RECORD_WRITE_FAILED",
                "运行记录写入失败，未发布正式答卷",
            )
        accounting = record.get("accounting") or {}
        trusted = accounting.get("trusted") is True
        result = {
            "status": "FAILURE_RECORDED" if seal_status == "FAILED_RUN"
            else seal_status,
            "seal_status": seal_status,
            "category": record.get("outcome_category"),
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "execution_id": record.get("execution_id"),
            "record_id": record["record_id"],
            "run_status": record.get("run_status"),
            "committed": False,
            "record_path": self._relative(
                self._records_dir(task_id) / f"{record['record_id']}.json"
            ),
            "manifest_path": None,
            "artifacts": [],
            "accounting_trusted": trusted,
            "detail": detail,
        }
        if not trusted:
            result["accounting_issue"] = accounting.get("issue")
            result["requires_review"] = True
            result["detail"] = (
                "运行记录计量合同不一致，已保存原始数据但标记为不可信"
            )
        return result

    def _persist_record(self, task_id: str, record: dict) -> bool:
        records_dir = self._records_dir(task_id)
        try:
            _mkdir_chain(self._root, records_dir)
            _write_new_file(records_dir / f"{record['record_id']}.json",
                            _dump_json(record))
        except (OSError, RecorderError):
            return False
        return True

    def _seal_failed(
        self,
        task_id: str,
        context: Optional[dict],
        code: str,
        detail: str,
    ) -> dict:
        record_id = None
        persisted = False
        if context is not None and isinstance(context.get("report"), dict):
            try:
                record = self._build_record(
                    context["report"], task_id, context["metadata"],
                    context["report"].get("status") or "SEAL_FAILED",
                    "SEAL_FAILED", detail, None, context["public_task"],
                    context["execution"], context["source"],
                    context.get("result_digest"),
                )
                persisted = self._persist_record(task_id, record)
                record_id = record["record_id"] if persisted else None
            except (RecorderError, OSError, ValueError, TypeError, KeyError):
                persisted = False
        return {
            "status": "SEAL_FAILED",
            "seal_status": "FAILED",
            "category": "SEAL_FAILURE",
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "record_id": record_id,
            "run_status": None,
            "committed": False,
            "record_path": None,
            "manifest_path": None,
            "artifacts": [],
            "reason": code,
            "detail": detail,
            "persisted": persisted,
        }

    # ==================================================================
    # 暂存与锁
    # ==================================================================
    def _stage(
        self, task_id: str, payload: dict[str, bytes], handle_box: dict
    ) -> dict:
        base = self._task_staging_dir(task_id)
        _mkdir_chain(self._root, base)
        stage_dir = Path(tempfile.mkdtemp(prefix="stage_", dir=str(base)))
        try:
            stat = os.lstat(stage_dir)
        except OSError:
            raise RecorderError("暂存目录身份不可确认") from None
        handle = {
            "path": stage_dir,
            "token": uuid.uuid4().hex,
            "dev": stat.st_dev,
            "ino": stat.st_ino,
            "files": {},
        }
        handle_box["staging"] = handle
        try:
            _assert_within(self._root, stage_dir)
            for name in ARTIFACT_NAMES:
                data = payload[name]
                dev, ino = _write_new_file_tracked(stage_dir / name, data)
                if (stage_dir / name).read_bytes() != data:
                    raise OSError("暂存字节复核失败")
                handle["files"][name] = {
                    "dev": dev,
                    "ino": ino,
                    "size": len(data),
                    "sha256": _sha256(data),
                }
        except BaseException:
            # 尚未返回句柄即失败：清理结果也必须传递给调用方。
            handle_box["staging_cleanup"] = self._cleanup_staging(handle)
            raise
        return handle

    def _verify_staging_files(self, handle: dict) -> Optional[str]:
        """逐一确认暂存文件类型、身份与内容完整性，返回错误码或 None。"""
        files = handle.get("files")
        if not isinstance(files, dict):
            return "STAGING_IDENTITY_MISSING"
        path: Path = handle["path"]
        try:
            entries = sorted(path.iterdir(), key=lambda item: item.name)
        except OSError:
            return "STAGING_UNREADABLE"
        names = [entry.name for entry in entries]
        if names != sorted(ARTIFACT_NAMES):
            return "STAGING_UNKNOWN_ENTRIES"
        for entry in entries:
            expected = files.get(entry.name)
            if not isinstance(expected, dict):
                return "STAGING_IDENTITY_MISSING"
            if _is_reparse_point(entry) or not _is_regular_file(entry):
                return "STAGING_FILE_TYPE"
            try:
                stat = os.lstat(entry)
            except OSError:
                return "STAGING_UNREADABLE"
            if stat.st_dev != expected["dev"] or stat.st_ino != expected["ino"]:
                return "STAGING_FILE_REPLACED"
            if stat.st_size != expected["size"]:
                return "STAGING_FILE_CHANGED"
            if _sha256_file(entry) != expected["sha256"]:
                return "STAGING_FILE_CHANGED"
        return None

    def _cleanup_staging(self, handle: Optional[dict]) -> str:
        if not handle or not handle.get("path"):
            return "none"
        path: Path = handle["path"]
        try:
            stat = os.lstat(path)
        except OSError:
            self._discard_stage_parent({"staging": handle})
            return "absent"
        if stat.st_dev != handle["dev"] or stat.st_ino != handle["ino"]:
            return "replaced"
        if _is_reparse_point(path) or not _is_real_dir(path):
            return "redirected"
        files = handle.get("files")
        if not isinstance(files, dict):
            return "identity_missing"
        try:
            entries = sorted(path.iterdir(), key=lambda item: item.name)
        except OSError:
            return "unreadable"
        # 仅删除身份可确认归属本轮的条目；未知条目整体保留。
        for entry in entries:
            expected = files.get(entry.name)
            if not isinstance(expected, dict):
                return "unknown_entries"
            if _is_reparse_point(entry) or not _is_regular_file(entry):
                return "unknown_entries"
            try:
                entry_stat = os.lstat(entry)
            except OSError:
                return "unreadable"
            if entry_stat.st_dev != expected["dev"] \
                    or entry_stat.st_ino != expected["ino"]:
                return "replaced"
        for entry in entries:
            try:
                entry.unlink()
            except OSError:
                return "unlink_failed"
        try:
            path.rmdir()
        except OSError:
            return "rmdir_failed"
        self._discard_stage_parent({"staging": handle})
        return "cleaned"

    def _discard_stage_parent(self, handle_box: dict) -> None:
        handle = handle_box.get("staging") if handle_box else None
        if not handle:
            return
        task_dir = Path(handle["path"]).parent
        system_dir = task_dir.parent
        if system_dir.parent != self._staging_base():
            return
        try:
            if task_dir.exists():
                if any(task_dir.iterdir()):
                    return
                task_dir.rmdir()
            if system_dir.exists() and not any(system_dir.iterdir()):
                system_dir.rmdir()
        except OSError:
            return

    def _acquire_lock(self, task_id: str, execution: str) -> dict:
        lock_path = self._lock_path(task_id)
        try:
            _mkdir_chain(self._root, lock_path.parent)
        except RecorderError:
            return {"state": "invalid", "handle": None,
                    "detail": "锁目录越界或存在重定向"}
        except OSError:
            return {"state": "failed", "handle": None,
                    "detail": "锁目录不可创建"}
        token = uuid.uuid4().hex
        body = _dump_json({
            "token": token,
            "execution_id": execution,
            "created_at": _now_utc(),
            "pid": os.getpid(),
        })
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except FileExistsError:
            return {"state": "held", "handle": None,
                    "detail": "其他运行持有锁"}
        except OSError:
            return {"state": "failed", "handle": None,
                    "detail": "锁创建失败"}
        try:
            stat = os.fstat(fd)
            written = 0
            while written < len(body):
                chunk = os.write(fd, body[written:])
                if chunk <= 0:
                    raise OSError("锁写入长度异常")
                written += chunk
            os.fsync(fd)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            self._unlink_owned(lock_path, stat.st_dev, stat.st_ino)
            return {"state": "failed", "handle": None,
                    "detail": "锁内容写入失败"}
        try:
            os.close(fd)
        except OSError:
            pass
        return {
            "state": "acquired",
            "handle": {
                "path": lock_path,
                "token": token,
                "dev": stat.st_dev,
                "ino": stat.st_ino,
            },
            "detail": "ok",
        }

    @staticmethod
    def _unlink_owned(path: Path, dev: int, ino: int) -> str:
        try:
            stat = os.lstat(path)
        except OSError:
            return "absent"
        if stat.st_dev != dev or stat.st_ino != ino:
            return "replaced"
        try:
            path.unlink()
        except OSError:
            return "unlink_failed"
        return "released"

    def _release_lock(self, handle: Optional[dict]) -> str:
        if not handle:
            return "none"
        path: Path = handle["path"]
        try:
            stat = os.lstat(path)
        except OSError:
            return "absent"
        if stat.st_dev != handle["dev"] or stat.st_ino != handle["ino"]:
            return "replaced"
        try:
            payload = json.loads(path.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return "content_changed"
        if not isinstance(payload, dict) \
                or payload.get("token") != handle["token"]:
            return "content_changed"
        try:
            path.unlink()
        except OSError:
            return "unlink_failed"
        return "released"

    def _lock_state(self, lock_path: Path) -> Optional[str]:
        try:
            stat = os.lstat(lock_path)
        except OSError:
            return None
        if not _is_regular_file(lock_path):
            return "invalid"
        import time as _time
        age = _time.time() - stat.st_mtime
        return "stale" if age > LOCK_TTL_SECONDS else "fresh"

    # ------------------------------------------------------------------
    # 单次运行身份锁（跨线程 + 跨进程）
    # ------------------------------------------------------------------
    def _identity_file_path(self, execution: str) -> Path:
        name = _sha256(execution.encode("utf-8"))[:32]
        return (self._experiment_root() / "_locks" / "_identity"
                / self._system_id / f"{name}.lock")

    def _acquire_identity_lock(self, execution: str) -> dict:
        path = self._identity_file_path(execution)
        try:
            _mkdir_chain(self._root, path.parent)
        except (RecorderError, OSError):
            return {"state": "failed", "path": None}
        token = uuid.uuid4().hex
        body = _dump_json({
            "token": token,
            "execution_id": execution,
            "created_at": _now_utc(),
            "pid": os.getpid(),
        })
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        import time as _time
        deadline = _time.monotonic() + _IDENTITY_LOCK_TIMEOUT
        while True:
            try:
                fd = os.open(str(path), flags, 0o600)
                break
            except FileExistsError:
                if _time.monotonic() >= deadline:
                    return {"state": "busy", "path": None}
                _time.sleep(0.02)
            except OSError:
                return {"state": "failed", "path": None}
        try:
            stat = os.fstat(fd)
            os.write(fd, body)
            os.fsync(fd)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            self._unlink_owned(path, stat.st_dev, stat.st_ino)
            return {"state": "failed", "path": None}
        try:
            os.close(fd)
        except OSError:
            pass
        return {"state": "acquired", "path": path, "dev": stat.st_dev,
                "ino": stat.st_ino, "token": token}

    def _release_identity_lock(self, lock: dict) -> str:
        path = lock.get("path")
        if not path:
            return "none"
        return self._unlink_owned_token(
            path, lock.get("dev"), lock.get("ino"), lock.get("token")
        )

    @staticmethod
    def _unlink_owned_token(
        path: Path, dev: Any, ino: Any, token: Any
    ) -> str:
        """删除前复核文件身份与令牌，避免误删被替换的锁。"""
        try:
            stat = os.lstat(path)
        except OSError:
            return "absent"
        if not _is_plain_int(dev) or not _is_plain_int(ino) \
                or stat.st_dev != dev or stat.st_ino != ino:
            return "replaced"
        try:
            payload = json.loads(path.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            return "content_changed"
        if not isinstance(payload, dict) or payload.get("token") != token:
            return "content_changed"
        try:
            path.unlink()
        except OSError:
            return "unlink_failed"
        return "released"

    # ==================================================================
    # 记录读取
    # ==================================================================
    def _scan_records(self, task_id: str) -> tuple[list[dict], str]:
        """扫描题号运行记录，返回 (可解析记录, 扫描状态)。

        状态：empty / ok / corrupted / truncated / unreadable / invalid_dir。
        解析失败、权限异常或扫描不完整都不能当作"没有记录"。
        超出扫描上限时立即返回 truncated，不再继续读取文件。
        """
        records_dir = self._records_dir(task_id)
        if not os.path.lexists(str(records_dir)):
            return [], "empty"
        if not _is_real_dir(records_dir):
            return [], "invalid_dir"
        try:
            entries = sorted(records_dir.iterdir(), key=lambda item: item.name)
        except OSError:
            return [], "unreadable"
        if not entries:
            return [], "empty"
        if len(entries) > MAX_RECORDS_SCAN:
            # 有界扫描：不读取任何记录即报告扫描不完整。
            return [], "truncated"
        corrupted = False
        records: list[dict] = []
        for path in entries:
            if _is_reparse_point(path) or not _is_regular_file(path):
                corrupted = True
                continue
            if path.suffix != ".json":
                corrupted = True
                continue
            try:
                record = _load_json_strict(path)
            except _JSONProblem:
                corrupted = True
                continue
            if self._record_problem(record, path.name, task_id) is not None:
                corrupted = True
                continue
            records.append(record)
        if corrupted:
            return records, "corrupted"
        return records, "ok"

    def _record_problem(
        self, record: dict, filename: str, task_id: str
    ) -> Optional[str]:
        """校验运行记录的必要身份与结构字段，返回错误码或 None。"""
        if not isinstance(record, dict):
            return "RECORD_TYPE"
        if record.get("format_version") != RECORD_FORMAT_VERSION:
            return "RECORD_VERSION"
        if record.get("record_type") != "run":
            return "RECORD_TYPE"
        if record.get("experiment_id") != self._experiment_id:
            return "RECORD_EXPERIMENT"
        if record.get("system_id") != self._system_id:
            return "RECORD_SYSTEM"
        if record.get("task_id") != task_id:
            return "RECORD_TASK"
        record_id = record.get("record_id")
        if _safe_code(record_id) is None:
            return "RECORD_ID"
        if filename != f"{record_id}.json":
            return "RECORD_ID_FILE"
        if _safe_code(record.get("execution_id")) is None:
            return "RECORD_EXECUTION"
        counters = record.get("counters")
        if not isinstance(counters, dict):
            return "RECORD_COUNTERS"
        for field in ("model_calls", "tool_calls", "execution_count",
                      "repair_count"):
            if not _is_plain_int(counters.get(field)) or counters[field] < 0:
                return "RECORD_COUNTERS"
        digest = record.get("result_digest")
        if not isinstance(digest, str) \
                or not __import__("re").fullmatch(_SHA_RE, digest):
            return "RECORD_DIGEST"
        validation = record.get("validation")
        if not isinstance(validation, dict):
            return "RECORD_VALIDATION"
        if _safe_code(record.get("seal_status")) is None:
            return "RECORD_SEAL"
        accounting = record.get("accounting")
        if not isinstance(accounting, dict):
            return "RECORD_ACCOUNTING"
        if accounting.get("trusted") is not True \
                or accounting.get("issue") is not None:
            return "RECORD_ACCOUNTING"
        if self._accounting_problem(record) is not None:
            return "RECORD_ACCOUNTING"
        return None

    def _accounting_problem(self, record: Any) -> Optional[str]:
        """稳定外层：任意异常计量结构都返回安全错误码，不抛出数据异常。"""
        try:
            return self._accounting_problem_checked(record)
        except (TypeError, KeyError, AttributeError, IndexError, ValueError):
            return "USAGE_STRUCTURE"

    def _accounting_problem_checked(self, record: Any) -> Optional[str]:
        """校验持久化运行记录的 Token 与调用计量合同。

        合法缺失（全部未知、部分已知、真实 0、零调用）不算损坏；
        只有结构非法或数量互相矛盾才判为不可信。
        """
        if not isinstance(record, dict):
            return "USAGE_STRUCTURE"
        usage = record.get("usage")
        if not isinstance(usage, dict):
            return "USAGE_MISSING"
        calls_total = usage.get("calls_total")
        if not _is_plain_int(calls_total) or calls_total < 0:
            return "USAGE_CALLS_TOTAL"
        complete_calls = usage.get("calls_with_complete_usage")
        if not _is_plain_int(complete_calls) or complete_calls < 0:
            return "USAGE_COMPLETE_CALLS"
        if complete_calls > calls_total:
            return "USAGE_COMPLETE_CALLS"
        flag_all = usage.get("all_usage_complete")
        flag_fields = usage.get("all_fields_known_for_all_calls")
        if not isinstance(flag_all, bool) or not isinstance(flag_fields, bool):
            return "USAGE_FLAGS"
        fields = usage.get("fields")
        if not isinstance(fields, dict) or set(fields.keys()) != set(_USAGE_FIELDS):
            return "USAGE_FIELDS"
        known_min = calls_total
        for name in _USAGE_FIELDS:
            item = fields.get(name)
            if not isinstance(item, dict):
                return "USAGE_FIELD"
            for key in ("sum", "known_count", "missing_count"):
                if key not in item:
                    return "USAGE_FIELD_KEY"
            known = item.get("known_count")
            missing = item.get("missing_count")
            total = item.get("sum")
            if not _is_plain_int(known) or known < 0:
                return "USAGE_KNOWN_COUNT"
            if not _is_plain_int(missing) or missing < 0:
                return "USAGE_MISSING_COUNT"
            if total is not None and (not _is_plain_int(total) or total < 0):
                return "USAGE_SUM"
            if known == 0 and total is not None:
                return "USAGE_SUM_WITHOUT_KNOWN"
            if known > 0 and total is None:
                return "USAGE_SUM_MISSING"
            if known + missing != calls_total:
                return "USAGE_COUNT_SUM"
            known_min = min(known_min, known)
        if complete_calls > known_min:
            return "USAGE_COMPLETE_EXCEEDS"
        if flag_all != (calls_total > 0 and complete_calls == calls_total):
            return "USAGE_FLAG_INCONSISTENT"
        expect_fields_flag = calls_total > 0 and all(
            fields[name]["known_count"] == calls_total for name in _USAGE_FIELDS
        )
        if flag_fields != expect_fields_flag:
            return "USAGE_FLAG_INCONSISTENT"
        counters = record.get("counters")
        if not isinstance(counters, dict):
            return "RECORD_COUNTERS"
        model_calls = counters.get("model_calls")
        if model_calls != calls_total:
            return "USAGE_CALLS_MISMATCH"
        requests = record.get("model_requests")
        if not isinstance(requests, list):
            return "REQUESTS_INVALID"
        expected_len = min(model_calls, MAX_REQUESTS)
        if len(requests) != expected_len:
            return "REQUESTS_COUNT"
        if len(requests) != model_calls:
            # 请求列表被有界截断，无法逐条核对，但不视为损坏。
            return None
        complete_seen = 0
        for name in _USAGE_FIELDS:
            values: list[int] = []
            for entry in requests:
                if not isinstance(entry, dict):
                    return "REQUESTS_INVALID"
                entry_usage = entry.get("usage")
                if not isinstance(entry_usage, dict):
                    return "REQUESTS_INVALID"
                if name not in entry_usage:
                    return "REQUESTS_USAGE_KEY"
                value = entry_usage.get(name)
                if value is None:
                    continue
                if not _is_plain_int(value) or value < 0:
                    return "REQUESTS_USAGE_VALUE"
                values.append(value)
            item = fields[name]
            if len(values) != item["known_count"]:
                return "REQUESTS_KNOWN_MISMATCH"
            if values:
                if sum(values) != item["sum"]:
                    return "REQUESTS_SUM_MISMATCH"
            elif item["sum"] is not None:
                return "REQUESTS_SUM_MISMATCH"
        for entry in requests:
            entry_usage = entry.get("usage")
            if all(_is_plain_int(entry_usage.get(name))
                   for name in _USAGE_FIELDS):
                complete_seen += 1
        if complete_seen != complete_calls:
            return "REQUESTS_COMPLETE_MISMATCH"
        return None

    def _raw_metering_problem(self, report: Any) -> Optional[str]:
        """稳定外层：原始计量校验不抛出任何数据异常。"""
        try:
            return self._raw_metering_checked(report)
        except (TypeError, KeyError, AttributeError, IndexError, ValueError):
            return "RAW_STRUCTURE"

    def _raw_metering_checked(self, report: Any) -> Optional[str]:
        """在非负转换、缺省填充、截断与脱敏之前校验原始 Harness 计量合同。

        与持久化校验共用同一套数量关系，但直接作用于原始报告，
        避免非法值（负数、bool、字符串、缺失键）被转换成 null/0 后误判可信。
        """
        if not isinstance(report, dict):
            return "RAW_REPORT"
        usage = report.get("usage")
        if not isinstance(usage, dict):
            return "RAW_USAGE_MISSING"
        calls_total = usage.get("calls_total")
        if not _is_plain_int(calls_total) or calls_total < 0:
            return "RAW_CALLS_TOTAL"
        complete_calls = usage.get("calls_with_complete_usage")
        if not _is_plain_int(complete_calls) or complete_calls < 0 \
                or complete_calls > calls_total:
            return "RAW_COMPLETE_CALLS"
        flag_all = usage.get("all_usage_complete")
        flag_fields = usage.get("all_fields_known_for_all_calls")
        if not isinstance(flag_all, bool) or not isinstance(flag_fields, bool):
            return "RAW_FLAGS"
        raw_fields = usage.get("fields")
        if not isinstance(raw_fields, dict) \
                or set(raw_fields.keys()) != set(_USAGE_FIELDS):
            return "RAW_FIELDS"
        known: dict[str, int] = {}
        for name in _USAGE_FIELDS:
            item = raw_fields.get(name)
            if not isinstance(item, dict):
                return "RAW_FIELD"
            for key in ("sum", "known_count", "missing_count"):
                if key not in item:
                    return "RAW_FIELD_KEY"
            known_count = item.get("known_count")
            missing_count = item.get("missing_count")
            total = item.get("sum")
            if not _is_plain_int(known_count) or known_count < 0:
                return "RAW_KNOWN_COUNT"
            if not _is_plain_int(missing_count) or missing_count < 0:
                return "RAW_MISSING_COUNT"
            if total is not None and (not _is_plain_int(total) or total < 0):
                return "RAW_SUM"
            if known_count == 0 and total is not None:
                return "RAW_SUM_WITHOUT_KNOWN"
            if known_count > 0 and total is None:
                return "RAW_SUM_MISSING"
            if known_count + missing_count != calls_total:
                return "RAW_COUNT_SUM"
            known[name] = known_count
        model_calls = report.get("model_calls")
        if not _is_plain_int(model_calls) or model_calls < 0:
            return "RAW_MODEL_CALLS"
        if model_calls != calls_total:
            return "RAW_CALLS_MISMATCH"
        requests = report.get("model_requests")
        if not isinstance(requests, list):
            return "RAW_REQUESTS_INVALID"
        if len(requests) != calls_total:
            return "RAW_REQUESTS_COUNT"
        sums = {name: 0 for name in _USAGE_FIELDS}
        seen = {name: 0 for name in _USAGE_FIELDS}
        complete_seen = 0
        for entry in requests:
            if not isinstance(entry, dict):
                return "RAW_REQUESTS_INVALID"
            entry_usage = entry.get("usage")
            if not isinstance(entry_usage, dict):
                return "RAW_REQUESTS_INVALID"
            entry_complete = True
            for name in _USAGE_FIELDS:
                if name not in entry_usage:
                    return "RAW_REQUESTS_KEY"
                value = entry_usage.get(name)
                if value is None:
                    entry_complete = False
                    continue
                if not _is_plain_int(value) or value < 0:
                    return "RAW_REQUESTS_VALUE"
                sums[name] += value
                seen[name] += 1
            if entry_complete:
                complete_seen += 1
        for name in _USAGE_FIELDS:
            if seen[name] != known[name]:
                return "RAW_KNOWN_MISMATCH"
            expect_sum = sums[name] if seen[name] else None
            if raw_fields[name]["sum"] != expect_sum:
                return "RAW_SUM_MISMATCH"
        if complete_seen != complete_calls:
            return "RAW_COMPLETE_MISMATCH"
        if flag_all != (calls_total > 0 and complete_seen == calls_total):
            return "RAW_FLAG_MISMATCH"
        if flag_fields != (calls_total > 0 and all(
                seen[name] == calls_total for name in _USAGE_FIELDS)):
            return "RAW_FLAG_MISMATCH"
        return None

    def _load_records(self, task_id: str) -> list[dict]:
        records, _status = self._scan_records(task_id)
        return records

    def _execution_record(
        self, task_id: str, execution: str
    ) -> tuple[str, Optional[dict]]:
        """查找同一执行身份，返回 (kind, record)。

        kind 取值：found / not_found / incomplete。损坏、不可读或扫描不完整时
        无法确认身份是否存在，一律返回 incomplete，禁止静默合并。
        """
        records, status = self._scan_records(task_id)
        if status in _UNTRUSTED_SCAN_STATUSES:
            return "incomplete", None
        for record in records:
            if record.get("execution_id") != execution:
                continue
            if record.get("seal_status") in _NON_BILLABLE_SEAL_STATUSES:
                continue
            return "found", record
        return "not_found", None

    def _execution_record_anywhere(self, execution: str) -> str:
        """在全部题号记录中查找同一执行身份。

        返回：找到时返回题号；"not_found" 表示未找到；
        "incomplete" 表示扫描不完整，无法安全判定不存在。
        """
        base = self._experiment_root() / "records" / self._system_id
        if not os.path.lexists(str(base)):
            return "not_found"
        if not _is_real_dir(base):
            return "incomplete"
        try:
            task_dirs = sorted(base.iterdir(), key=lambda item: item.name)
        except OSError:
            return "incomplete"
        if len(task_dirs) > MAX_RECORDS_SCAN:
            return "incomplete"
        for task_dir in task_dirs:
            if not _is_real_dir(task_dir):
                return "incomplete"
            records, status = self._scan_records(task_dir.name)
            if status in _UNTRUSTED_SCAN_STATUSES:
                return "incomplete"
            for record in records:
                if record.get("execution_id") == execution \
                        and record.get("seal_status") \
                        not in _NON_BILLABLE_SEAL_STATUSES:
                    return task_dir.name
        return "not_found"

    # ==================================================================
    # verify
    # ==================================================================
    def _verify_maybe_raise(self, task: str, public_task: Any) -> dict:
        manifest_path = self._manifest_path(task)
        submissions = self._submissions_dir(task)
        records_dir = self._records_dir(task)
        _assert_within(self._root, manifest_path)
        _assert_within(self._root, submissions)
        _assert_within(self._root, records_dir)

        manifest_present = os.path.lexists(str(manifest_path))
        sub_present = os.path.lexists(str(submissions))
        if not manifest_present:
            if sub_present:
                return self._verify_result(
                    task, "INCOMPLETE", "MANIFEST_MISSING",
                    "存在答卷目录但缺少提交完成清单",
                )
            return self._verify_result(task, "NOT_STARTED", None,
                                       "尚无正式答卷与清单")
        try:
            manifest = _load_json_strict(manifest_path)
        except _JSONProblem as problem:
            return self._verify_result(task, "CORRUPTED", problem.code,
                                       "清单不可解析或结构非法")

        problem_code = self._manifest_problem(manifest, task)
        if problem_code:
            return self._verify_result(task, "CORRUPTED", problem_code,
                                       "清单结构或身份异常")
        if not sub_present:
            return self._verify_result(task, "INCOMPLETE", "SUBMISSIONS_MISSING",
                                       "清单存在但答卷目录缺失")
        if not _is_real_dir(submissions) or _is_reparse_point(submissions):
            return self._verify_result(task, "CORRUPTED", "SUBMISSIONS_TYPE",
                                       "答卷目录类型异常或被重定向")

        record_name = manifest["record_file"]
        record_path = records_dir / record_name
        _assert_within(self._root, record_path)
        if not os.path.lexists(str(record_path)):
            return self._verify_result(task, "INCOMPLETE", "RECORD_MISSING",
                                       "清单指向的运行记录缺失")
        try:
            record = _load_json_strict(record_path)
        except _JSONProblem as problem:
            return self._verify_result(task, "CORRUPTED", problem.code,
                                       "运行记录不可解析")
        record_digest = _sha256_file(record_path)
        if record_digest != manifest.get("record_sha256"):
            return self._verify_result(task, "CORRUPTED", "RECORD_DIGEST",
                                       "运行记录摘要与清单不一致")

        cross = self._cross_check(manifest, record, task)
        if cross:
            return self._verify_result(task, "CORRUPTED", cross,
                                       "清单、运行记录与答卷身份不一致")

        manifest_artifacts = self._artifact_map(
            manifest.get("artifacts"), require_exact=True
        )
        if manifest_artifacts is None:
            return self._verify_result(task, "CORRUPTED", "MANIFEST_ARTIFACTS",
                                       "清单产物摘要字段非法")
        record_artifacts = self._artifact_map(
            record.get("artifacts"), require_exact=True
        )
        if record_artifacts is None:
            return self._verify_result(task, "CORRUPTED", "RECORD_ARTIFACTS",
                                       "运行记录产物摘要非法")
        for name in ARTIFACT_NAMES:
            if manifest_artifacts[name] != record_artifacts[name]:
                return self._verify_result(
                    task, "CORRUPTED", "ARTIFACT_CONSISTENCY",
                    "清单与运行记录的产物摘要不一致",
                )

        try:
            entries = sorted(submissions.iterdir(), key=lambda item: item.name)
        except OSError:
            return self._verify_result(task, "CORRUPTED", "SUBMISSIONS_UNREADABLE",
                                       "答卷目录不可读取")
        names = [entry.name for entry in entries]
        if names != sorted(ARTIFACT_NAMES):
            return self._verify_result(task, "CORRUPTED", "ARTIFACT_SET",
                                       "答卷目录文件集合不符合合同")
        for entry in entries:
            if _is_reparse_point(entry) or not _is_regular_file(entry):
                return self._verify_result(task, "CORRUPTED", "ARTIFACT_TYPE",
                                           "答卷文件不是普通文件或被重定向")
            expected = manifest_artifacts[entry.name]
            try:
                actual_size = entry.stat().st_size
            except OSError:
                return self._verify_result(task, "CORRUPTED",
                                           "ARTIFACT_UNREADABLE",
                                           "答卷文件不可读取")
            actual_digest = _sha256_file(entry)
            if actual_size != expected["size"] \
                    or actual_digest != expected["sha256"]:
                return self._verify_result(task, "CORRUPTED", "ARTIFACT_DIGEST",
                                           "答卷文件大小或摘要与清单不一致")

        answer_path = submissions / "answer.json"
        try:
            answer_payload = _load_json_strict(answer_path)
        except _JSONProblem:
            return self._verify_result(task, "CORRUPTED", "ANSWER_JSON",
                                       "answer.json 不可解析")
        if answer_payload.get("question_id") != task:
            return self._verify_result(task, "CORRUPTED", "ANSWER_QUESTION_ID",
                                       "answer.json 题号与目标题号不一致")

        detail: dict[str, Any] = {
            "record_id": manifest.get("record_id"),
            "execution_id": manifest.get("execution_id"),
            "attempt_id": manifest.get("attempt_id"),
            "committed_at": manifest.get("created_at"),
            "artifacts": [
                {"name": name, **manifest_artifacts[name]}
                for name in ARTIFACT_NAMES
            ],
        }
        if public_task is not None:
            provided_digest = self._public_task_digest(public_task)
            sealed_digest = manifest.get("public_task_digest")
            if provided_digest is None or provided_digest != sealed_digest:
                return self._verify_result(
                    task, "CORRUPTED", "PUBLIC_TASK_DIGEST_MISMATCH",
                    "调用方提供的公开任务与封存时合同版本不一致，"
                    "不得宣称当前版本验证通过", detail,
                )
            revalidation = self._revalidate(public_task, task, submissions)
            detail["revalidation"] = revalidation
            if revalidation.get("status") != "VALIDATION_PASSED":
                return self._verify_result(
                    task, "CORRUPTED", "REVALIDATION_FAILED",
                    "本地结构复核未通过", detail,
                )
        return self._verify_result(task, "VERIFIED", None,
                                   "清单、记录与三份答卷一致", detail)

    def _cross_check(self, manifest: dict, record: dict, task: str) -> Optional[str]:
        if record.get("experiment_id") != self._experiment_id \
                or manifest.get("experiment_id") != self._experiment_id:
            return "EXPERIMENT_MISMATCH"
        if record.get("system_id") != self._system_id \
                or manifest.get("system_id") != self._system_id:
            return "SYSTEM_MISMATCH"
        if record.get("task_id") != task or record.get("record_id") \
                != manifest.get("record_id"):
            return "RECORD_IDENTITY"
        if record.get("run_status") != SUCCESS_STATUS:
            return "RECORD_RUN_STATUS"
        if record.get("seal_status") != "COMMITTED":
            return "RECORD_SEAL_STATUS"
        if record.get("execution_id") != manifest.get("execution_id"):
            return "EXECUTION_ID"
        if record.get("run_id") != manifest.get("run_id"):
            return "RUN_ID"
        attempt = manifest.get("attempt_id")
        if record.get("latest_valid_attempt_id") != attempt:
            return "ATTEMPT_ID"
        validation = record.get("validation")
        if not isinstance(validation, dict):
            return "RECORD_VALIDATION"
        if validation.get("final_validation_status") != "VALIDATION_PASSED":
            return "FINAL_VALIDATION"
        history = validation.get("history")
        if not isinstance(history, list) or not history:
            return "VALIDATION_HISTORY"
        last = history[-1]
        if not isinstance(last, dict) or last.get("attempt_id") != attempt:
            return "VALIDATION_ATTEMPT"
        public = record.get("public_task")
        if not isinstance(public, dict) \
                or public.get("digest") != manifest.get("public_task_digest"):
            return "PUBLIC_TASK_DIGEST"
        return None

    @staticmethod
    def _artifact_map(value: Any, *, require_exact: bool) -> Optional[dict]:
        if not isinstance(value, list):
            return None
        result: dict[str, dict] = {}
        for item in value:
            if not isinstance(item, dict):
                return None
            name = item.get("name")
            size = item.get("size")
            digest = item.get("sha256")
            if not isinstance(name, str) or name not in ARTIFACT_SET:
                return None
            if name in result:
                return None
            if not _is_plain_int(size) or size < 0:
                return None
            if not isinstance(digest, str) \
                    or not __import__("re").fullmatch(_SHA_RE, digest):
                return None
            result[name] = {"size": size, "sha256": digest}
        if require_exact and set(result.keys()) != ARTIFACT_SET:
            return None
        return result

    def _manifest_problem(self, manifest: dict, task_id: str) -> Optional[str]:
        if manifest.get("format_version") != RECORD_FORMAT_VERSION:
            return "MANIFEST_VERSION"
        if manifest.get("kind") != MANIFEST_KIND:
            return "MANIFEST_KIND"
        if manifest.get("experiment_id") != self._experiment_id:
            return "MANIFEST_EXPERIMENT"
        if manifest.get("system_id") != self._system_id:
            return "MANIFEST_SYSTEM"
        if manifest.get("task_id") != task_id \
                or manifest.get("question_id") != task_id:
            return "MANIFEST_TASK"
        if manifest.get("committed") is not True:
            return "MANIFEST_NOT_COMMITTED"
        if manifest.get("status") != SUCCESS_STATUS:
            return "MANIFEST_STATUS"
        record_id = manifest.get("record_id")
        if _safe_code(record_id) is None:
            return "MANIFEST_RECORD_ID"
        record_file = manifest.get("record_file")
        if not isinstance(record_file, str) \
                or record_file != f"{record_id}.json":
            return "MANIFEST_RECORD_FILE"
        record_digest = manifest.get("record_sha256")
        if not isinstance(record_digest, str) \
                or not __import__("re").fullmatch(_SHA_RE, record_digest):
            return "MANIFEST_RECORD_DIGEST"
        if _safe_code(manifest.get("attempt_id")) is None:
            return "MANIFEST_ATTEMPT"
        if _safe_code(manifest.get("execution_id")) is None:
            return "MANIFEST_EXECUTION_ID"
        run_id = manifest.get("run_id")
        if run_id is not None and (not _is_plain_int(run_id) or run_id < 0):
            return "MANIFEST_RUN_ID"
        digest = manifest.get("public_task_digest")
        if not isinstance(digest, str) \
                or not __import__("re").fullmatch(_SHA_RE, digest):
            return "MANIFEST_PUBLIC_TASK"
        if manifest.get("artifact_count") != len(ARTIFACT_NAMES):
            return "MANIFEST_ARTIFACT_COUNT"
        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, list) or len(artifacts) != len(ARTIFACT_NAMES):
            return "MANIFEST_ARTIFACTS"
        return None

    # ==================================================================
    # inspect
    # ==================================================================
    def _inspect_maybe_raise(self, task: str) -> dict:
        submissions = self._submissions_dir(task)
        manifest_path = self._manifest_path(task)
        lock_path = self._lock_path(task)
        staging_dir = self._task_staging_dir(task)
        _assert_within(self._root, submissions)
        _assert_within(self._root, manifest_path)
        _assert_within(self._root, lock_path)
        _assert_within(self._root, staging_dir)

        lock_state = self._lock_state(lock_path)
        records, scan_status = self._scan_records(task)
        base: dict[str, Any] = {
            "has_submissions": os.path.lexists(str(submissions)),
            "has_manifest": os.path.lexists(str(manifest_path)),
            "record_count": len(records),
            "record_scan_status": scan_status,
            "records_integrity": scan_status,
            "accounting_complete": scan_status in ("ok", "empty"),
            "submission_verified": False,
            "requires_review": scan_status in _UNTRUSTED_SCAN_STATUSES,
            "lock_present": lock_state is not None,
            "lock_state": lock_state,
            "stale_lock": lock_state == "stale",
        }
        try:
            base["staging_residue"] = bool(
                staging_dir.exists() and _is_real_dir(staging_dir)
                and any(staging_dir.iterdir())
            )
        except OSError:
            base["staging_residue"] = True

        if lock_state == "fresh":
            base["detail"] = "存在本轮运行持有的新鲜锁"
            return self._inspect_result(task, "BUSY", base)
        if manifest_path.exists():
            verified = self.verify(task)
            submission_ok = verified.get("status") == "VERIFIED"
            base["submission_verified"] = submission_ok
            base["verify_status"] = verified.get("status")
            base["detail"] = verified.get("reason")
            if not submission_ok:
                base["requires_review"] = True
                return self._inspect_result(task, "CORRUPTED", base)
            if scan_status in _UNTRUSTED_SCAN_STATUSES:
                base["requires_review"] = True
                base["detail"] = (
                    "正式答卷完整，但存在无法确认的运行记录，"
                    "费用统计不可安全累计"
                )
                return self._inspect_result(task, "CORRUPTED", base)
            return self._inspect_result(task, "COMMITTED", base)
        if submissions.exists():
            base["detail"] = "存在答卷目录但无提交完成清单"
            base["requires_review"] = True
            return self._inspect_result(task, "INCOMPLETE", base)
        if base["staging_residue"]:
            base["detail"] = "存在可归属该题的暂存残留"
            base["requires_review"] = True
            return self._inspect_result(task, "INCOMPLETE", base)
        if lock_state in ("stale", "invalid"):
            base["detail"] = "存在陈旧或无法确认归属的锁"
            base["requires_review"] = True
            return self._inspect_result(task, "INCOMPLETE", base)
        if scan_status in _UNTRUSTED_SCAN_STATUSES:
            base["detail"] = "存在损坏或无法确认的既有运行记录"
            base["requires_review"] = True
            return self._inspect_result(
                task, "CORRUPTED" if scan_status == "corrupted" else "INCOMPLETE",
                base,
            )
        if any(record.get("seal_status") == "COMMITTED"
               for record in records):
            base["detail"] = "存在已提交运行记录但缺少正式答卷与清单"
            base["requires_review"] = True
            return self._inspect_result(task, "INCOMPLETE", base)
        if records:
            last = records[-1]
            base["last_record_status"] = _safe_code(last.get("run_status"))
            base["last_seal_status"] = _safe_code(last.get("seal_status"))
            base["accounting_complete"] = True
            if any(record.get("seal_status") == "CONFLICT"
                   for record in records):
                return self._inspect_result(task, "CONFLICT", base)
            return self._inspect_result(task, "FAILED_ONLY", base)
        return self._inspect_result(task, "NOT_STARTED", base)

    # ==================================================================
    # 记录构造
    # ==================================================================
    def _public_task_id(self, public_task: Any) -> str:
        if not isinstance(public_task, dict):
            raise RecorderError("public_task 必须为字典")
        task = public_task.get("task")
        if not isinstance(task, dict):
            raise RecorderError("public_task 缺少 task 对象")
        return _validate_identifier(task.get("id"), "task_id")

    def _revalidate(
        self, public_task: Any, task_id: str, submissions: Path
    ) -> dict:
        payload = {}
        for name in ARTIFACT_NAMES:
            try:
                payload[name] = (submissions / name).read_bytes()
            except OSError:
                return {"status": "VALIDATION_ERROR", "ok": False,
                        "error_count": 0, "warning_count": 0,
                        "errors_empty": False, "note": "答卷不可读取"}
        return self._revalidate_bytes(public_task, task_id, payload)

    def _revalidate_bytes(
        self, public_task: Any, task_id: str, payload: dict[str, bytes]
    ) -> dict:
        if set(payload.keys()) != ARTIFACT_SET:
            return {"status": "VALIDATION_ERROR", "ok": False,
                    "error_count": 0, "warning_count": 0,
                    "errors_empty": False, "note": "产物集合不符合合同"}
        try:
            snapshot = copy.deepcopy(public_task)
            report = AnswerValidator().validate(snapshot, dict(payload))
        except Exception:
            return {"status": "VALIDATION_ERROR", "ok": False,
                    "error_count": 0, "warning_count": 0,
                    "errors_empty": False, "note": "本地结构复核异常"}
        if not isinstance(report, dict):
            return {"status": "VALIDATION_ERROR", "ok": False,
                    "error_count": 0, "warning_count": 0,
                    "errors_empty": False, "note": "本地结构复核返回非法结果"}
        summary = report.get("summary")
        summary = summary if isinstance(summary, dict) else {}
        errors = report.get("errors")
        status = _safe_code(report.get("status")) or "UNKNOWN"
        return {
            "status": status,
            "ok": report.get("ok") is True,
            "error_count": self._nonneg(summary.get("error_count")),
            "warning_count": self._nonneg(summary.get("warning_count")),
            "errors_empty": isinstance(errors, list) and not errors,
            "note": "封存前纯本地结构复核，未调用模型、未执行候选代码",
        }

    def _public_task_digest(self, public_task: Any) -> Optional[str]:
        """完整公开任务合同摘要（键序无关、稳定序列化）。"""
        try:
            if not isinstance(public_task, dict):
                return None
            contract = {
                key: public_task.get(key) for key in _PUBLIC_TASK_CONTRACT_KEYS
            }
            return _sha256(_stable_bytes(contract))
        except (TypeError, ValueError):
            return None

    def _build_record(
        self,
        report: dict,
        task_id: str,
        metadata: dict,
        run_status: str,
        seal_status: str,
        detail: str,
        artifacts: Optional[dict[str, bytes]],
        public_task: Any,
        execution: str,
        source: Optional[str],
        result_digest: Optional[str] = None,
    ) -> dict:
        record: dict[str, Any] = {
            "format_version": RECORD_FORMAT_VERSION,
            "record_type": "run",
            "record_id": self._new_record_id(),
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "execution_id": execution,
            "identity_source": source,
            "result_digest": result_digest,
            "run_id": self._safe_run_id(report.get("run_id")),
            "created_at": _now_utc(),
            "run_status": _safe_code(run_status) or "UNKNOWN",
            "outcome_category": self._category(run_status, seal_status),
            "seal_status": _safe_code(seal_status) or "UNKNOWN",
            "detail": _safe_text(detail, 300),
            "budgets": {
                "model_calls_total": self._budget_total(self._max_model_calls),
                "model_calls_remaining": self._nonneg(
                    report.get("model_calls_remaining")),
                "repair_attempts_total": self._budget_total(
                    self._max_repair_attempts, allow_zero=True),
                "repair_attempts_remaining": self._nonneg(
                    report.get("repair_attempts_remaining")),
                "source": "report" if report.get("model_calls_remaining")
                is not None else "unavailable",
            },
            "counters": {
                "model_calls": self._nonneg(report.get("model_calls")),
                "tool_calls": self._nonneg(report.get("tool_calls")),
                "tool_call_counts": self._tool_counts(
                    report.get("tool_call_counts")),
                "execution_count": self._nonneg(report.get("execution_count")),
                "repair_count": self._nonneg(report.get("repair_count")),
                "decision_parse_failures": self._nonneg(
                    report.get("decision_parse_failures")),
                "truncated_responses": self._nonneg(
                    report.get("truncated_responses")),
                "rounds_observed": self._bounded_list_len(
                    report.get("rounds"), MAX_ROUNDS),
            },
            "elapsed_seconds": self._elapsed(report.get("elapsed_seconds")),
            "latest_valid_attempt_id": _safe_code(
                report.get("latest_valid_attempt_id")),
            "validation": self._validation_summary(report),
            "model_requests": self._requests(report.get("model_requests")),
            "usage": self._usage(report.get("usage")),
            "cost": {
                "estimated_total": None,
                "currency": None,
                "pricing_basis": None,
                "note": "当前阶段无可信计费依据，费用保持 null",
            },
            "public_task": self._public_summary(public_task, task_id),
            "environment": {
                "recorder_format_version": RECORD_FORMAT_VERSION,
                "python_version": self._python_version(),
                "run_metadata": metadata,
            },
            "artifacts": [
                {"name": name, "size": len(data), "sha256": _sha256(data)}
                for name, data in (artifacts or {}).items()
                if name in ARTIFACT_SET
            ],
        }
        # 写入前先做计量合同自检：原始报告与持久化结构都要成立，
        # 避免非法值被转换成 null/0 后当作可信记录。
        raw_issue = self._raw_metering_problem(report)
        issue = raw_issue or self._accounting_problem(record)
        record["accounting"] = {"trusted": issue is None, "issue": issue}
        return record

    @staticmethod
    def _python_version() -> str:
        import platform
        return _safe_text(platform.python_version(), 32) or "unknown"

    @staticmethod
    def _new_record_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        return f"{stamp}_{uuid.uuid4().hex[:16]}"

    @staticmethod
    def _safe_run_id(value: Any) -> Optional[int]:
        if _is_plain_int(value) and value >= 0:
            return value
        return None

    @staticmethod
    def _nonneg(value: Any) -> int:
        return value if _is_plain_int(value) and value >= 0 else 0

    @staticmethod
    def _budget_total(value: Any, *, allow_zero: bool = False) -> Optional[int]:
        if _is_plain_int(value) and value >= 0 and (allow_zero or value > 0):
            return value
        return None

    @staticmethod
    def _elapsed(value: Any) -> Optional[float]:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            return None
        return round(number, 6) if number >= 0 else None

    @staticmethod
    def _bounded_list_len(value: Any, limit: int) -> int:
        if not isinstance(value, list):
            return 0
        return min(len(value), limit)

    def _tool_counts(self, value: Any) -> dict[str, int]:
        result: dict[str, int] = {}
        if not isinstance(value, dict):
            return result
        for key, count in list(value.items())[:32]:
            name = _safe_code(key)
            if name is None:
                continue
            result[name] = self._nonneg(count)
        return result

    def _requests(self, value: Any) -> list[dict]:
        items: list[dict] = []
        if not isinstance(value, list):
            return items
        for entry in value[:MAX_REQUESTS]:
            if not isinstance(entry, dict):
                continue
            usage = entry.get("usage")
            safe_usage = {}
            for name in _USAGE_FIELDS:
                token = usage.get(name) if isinstance(usage, dict) else None
                safe_usage[name] = token if _is_plain_int(token) and token >= 0 \
                    else None
            items.append({
                "call_index": self._nonneg(entry.get("call_index")),
                "status": _safe_code(entry.get("status")) or "unknown",
                "ok": entry.get("ok") is True,
                "requested_model": _safe_text(entry.get("requested_model"), 128),
                "response_model": _safe_text(entry.get("response_model"), 128),
                "finish_reason": _safe_text(entry.get("finish_reason"), 64),
                "elapsed_seconds": self._elapsed(entry.get("elapsed_seconds")),
                "usage": safe_usage,
            })
        return items

    def _usage(self, value: Any) -> dict:
        empty = {
            "calls_total": 0,
            "calls_with_complete_usage": 0,
            "all_usage_complete": False,
            "all_fields_known_for_all_calls": False,
            "fields": {name: {"sum": None, "known_count": 0, "missing_count": 0}
                       for name in _USAGE_FIELDS},
            "note": "用量缺失保持 null，不转换为 0",
        }
        if not isinstance(value, dict):
            empty["note"] = "Harness 报告未提供用量信息"
            return empty
        fields_raw = value.get("fields")
        if not isinstance(fields_raw, dict):
            return empty
        fields: dict[str, dict] = {}
        for name in _USAGE_FIELDS:
            item = fields_raw.get(name)
            if not isinstance(item, dict):
                fields[name] = {"sum": None, "known_count": 0,
                                "missing_count": 0}
                continue
            total = item.get("sum")
            known = self._nonneg(item.get("known_count"))
            missing = self._nonneg(item.get("missing_count"))
            fields[name] = {
                "sum": total if _is_plain_int(total) and total >= 0
                and known > 0 else None,
                "known_count": known,
                "missing_count": missing,
            }
        return {
            "calls_total": self._nonneg(value.get("calls_total")),
            "calls_with_complete_usage": self._nonneg(
                value.get("calls_with_complete_usage")),
            "all_usage_complete": value.get("all_usage_complete") is True,
            "all_fields_known_for_all_calls": (
                value.get("all_fields_known_for_all_calls") is True
            ),
            "fields": fields,
            "note": (
                "六项用量独立统计；缓存 Token 不并入输入 Token，"
                "推理 Token 不并入输出 Token；缺失值保持 null"
            ),
        }

    def _validation_summary(self, report: dict) -> dict:
        history_raw = report.get("validation_history")
        history: list[dict] = []
        if isinstance(history_raw, list):
            for entry in history_raw[-MAX_HISTORY:]:
                if not isinstance(entry, dict):
                    continue
                codes = entry.get("error_codes")
                safe_codes = []
                if isinstance(codes, list):
                    for code in codes[:8]:
                        safe = _safe_code(code)
                        if safe is not None:
                            safe_codes.append(safe)
                locations = entry.get("locations")
                safe_locations = []
                if isinstance(locations, list):
                    for location in locations[:5]:
                        text = _safe_text(location, 80)
                        if text is not None and ".." not in text:
                            safe_locations.append(text)
                history.append({
                    "validation_index": self._nonneg(
                        entry.get("validation_index")),
                    "attempt_id": _safe_code(entry.get("attempt_id")),
                    "model_call": self._nonneg(entry.get("model_call")),
                    "status": _safe_code(entry.get("status")) or "UNKNOWN",
                    "error_count": self._nonneg(entry.get("error_count")),
                    "warning_count": self._nonneg(entry.get("warning_count")),
                    "errors_truncated": entry.get("errors_truncated") is True,
                    "warnings_truncated": entry.get("warnings_truncated") is True,
                    "error_enumeration_complete": (
                        entry.get("error_enumeration_complete") is True
                    ),
                    "error_codes": safe_codes,
                    "locations": safe_locations,
                    "repair_triggered": entry.get("repair_triggered") is True,
                    "elapsed_ms": self._nonneg(entry.get("elapsed_ms")),
                })
        needs_review = []
        raw_review = report.get("needs_review")
        if isinstance(raw_review, list):
            for code in raw_review[:MAX_REVIEW_CODES]:
                safe = _safe_code(code)
                if safe is not None:
                    needs_review.append(safe)
        return {
            "validation_count": self._nonneg(report.get("validation_count")),
            "validation_failure_count": self._nonneg(
                report.get("validation_failure_count")),
            "validation_repair_count": self._nonneg(
                report.get("validation_repair_count")),
            "final_validation_status": _safe_code(
                report.get("final_validation_status")) or "NOT_RUN",
            "needs_review": needs_review,
            "history": history,
            "history_count": len(history),
        }

    def _public_summary(self, public_task: Any, task_id: str) -> dict:
        table_count: Optional[int] = None
        output_count: Optional[int] = None
        input_count: Optional[int] = None
        version: Optional[str] = None
        try:
            task = public_task.get("task") if isinstance(public_task, dict) else None
            if isinstance(task, dict):
                props = task.get("answer_schema", {}).get("properties", {})
                tables = props.get("tables", {}).get("properties", {})
                if isinstance(tables, dict):
                    table_count = len(tables)
                outputs = task.get("outputs")
                if isinstance(outputs, list):
                    output_count = len(outputs)
                inputs = task.get("inputs")
                if isinstance(inputs, list):
                    input_count = len(inputs)
                version = _safe_text(task.get("version"), 64)
        except (AttributeError, TypeError):
            pass
        return {
            "task_id": task_id,
            "digest": self._public_task_digest(public_task),
            "digest_algorithm": DIGEST_ALGORITHM,
            "version": version,
            "table_count": table_count,
            "output_count": output_count,
            "input_count": input_count,
            "digest_note": "公开任务完整合同稳定序列化摘要，不记录题面内容或内部路径",
        }

    def _category(self, run_status: str, seal_status: str) -> str:
        if seal_status in ("CONFLICT", "DUPLICATE_CONTENT", "ALREADY_RECORDED",
                           "INCOMPLETE", "BUSY", "CONTRACT_ANOMALY",
                           "SEAL_REVALIDATION_FAILED", "NOT_ELIGIBLE",
                           "SEAL_FAILED", "CORRUPTED", "TASK_VERSION_CONFLICT"):
            return seal_status
        if run_status == SUCCESS_STATUS and seal_status == "COMMITTED":
            return "SUCCESS"
        return _CATEGORY_BY_STATUS.get(run_status, "FAILURE")

    def _sanitize_metadata(self, value: Any) -> dict:
        allowed = {
            "model_name": 128,
            "model_version": 128,
            "image_id": 200,
            "image_digest": 200,
            "input_digest": 200,
            "environment_version": 128,
            "code_version": 128,
            "notes": 200,
        }
        result: dict[str, Any] = {name: None for name in allowed}
        rejected: list[str] = []
        if value is None:
            return {"fields": result, "rejected_keys": rejected}
        if not isinstance(value, dict):
            return {"fields": result, "rejected_keys": ["<not_a_dict>"]}
        for key, raw in list(value.items())[:32]:
            name = _safe_code(key)
            if name is None or name not in allowed:
                if isinstance(key, str) and _safe_code(key) is not None:
                    rejected.append(name)
                else:
                    rejected.append("<unsafe_key>")
                continue
            result[name] = _safe_text(raw, allowed[name])
            if result[name] is None and raw is not None:
                rejected.append(name)
        return {"fields": result, "rejected_keys": sorted(set(rejected))}

    # ==================================================================
    # 返回构造
    # ==================================================================
    def _verify_result(
        self,
        task_id: str,
        status: str,
        reason: Optional[str],
        detail: str,
        extra: Optional[dict] = None,
    ) -> dict:
        result = {
            "status": status,
            "reason": reason,
            "detail": detail,
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "verified": status == "VERIFIED",
            "integrity_note": (
                "SHA-256 仅用于内容完整性核对，"
                "不宣称可防御同时篡改答卷与全部清单的恶意行为"
            ),
        }
        if extra:
            result.update(extra)
        return result

    def _inspect_result(self, task_id: str, status: str, extra: dict) -> dict:
        payload = {
            "status": status,
            "task_id": task_id,
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "committed": status == "COMMITTED",
            "read_only": True,
        }
        payload.update(extra)
        return payload

    def _contract_invalid(self, task_id: str, code: str, detail: str) -> dict:
        return {
            "status": "CONTRACT_INVALID",
            "seal_status": "REJECTED",
            "category": "CONTRACT_INVALID",
            "experiment_id": self._experiment_id,
            "system_id": self._system_id,
            "task_id": task_id,
            "record_id": None,
            "run_status": None,
            "committed": False,
            "record_path": None,
            "manifest_path": None,
            "artifacts": [],
            "reason": code,
            "detail": detail,
        }
