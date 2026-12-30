"""任务三A：代码执行器的可信控制层。

在任务一（Workspace）与任务二（DataTools）已验收的基础上，为后续模型生成的
候选代码提供一次受控、可拒绝的执行尝试。执行器本身不是沙箱，也不运行候选
代码：当前没有经过验证的隔离执行后端时，所有正式执行请求必须安全拒绝。

职责边界
--------
- 绑定并校验 Workspace 身份、活动状态、run_id、题号、目录与文件系统身份。
- 仅从 ``workspace.input_sources`` 提取文件名与授权列，建立独立授权清单，
  绝不使用原始数据路径，也不信任可变的 ``workspace.public_task``。
- 初始化时按块计算输入 CSV 的 SHA-256 并记录文件系统身份（st_dev/st_ino），
  在执行前、准备快照时、执行后三次重新校验输入完整性。输入一致性保证从执行器
  绑定（构造）成功那一刻开始；绑定后对工作区文件的一切改动都会导致后续执行被
  拒绝，且不会用变化后的内容刷新基线。
- 执行器一旦因工作区关闭、重入或身份异常而失效，进入永久失效状态，不会因目录
  恢复或内容恢复而重新获得权限。
- 每次执行使用项目外的全新私有临时目录，仅按白名单复制授权 CSV（保持原文件名）
  与 UTF-8 ``solution.py``，不复制整个工作区，不继承任何历史产物。临时目录的
  真实路径与文件系统身份由可信控制端独立保存，清理前再次核对，绝不根据后端可
  修改的元信息决定删除目标。
- 通过最小内部执行后端协议执行快照，默认后端为 ``UnavailableBackend``，
  明确返回 ``BACKEND_UNAVAILABLE``，绝不启动候选代码进程。
- 对实际投放快照中的授权 CSV 与 solution.py 做独立校验（普通文件属性、文件
  身份、大小与 SHA-256），后端返回后若被改动则绝不计为成功。
- 执行结束后仅接受本轮固定位置的 ``answer.json``，做基础产物校验（严格 UTF-8、
  合法 JSON、无重复键、无非有限数值、深度受限、顶层对象、question_id 一致、
  tables 为对象），不实现完整 answer_schema 校验，不评判金融答案正误。
- 成功时保留本轮 ``solution.py`` 与 ``answer.json`` 的原始字节，供可信控制端
  通过 ``get_artifacts`` 取回；任何失败不留下可被误用的成功产物。
- 同一执行器实例只允许一次在途执行（非阻塞锁），重入调用返回受控错误。

执行后端协议（为任务三B保留扩展能力）
--------------------------------------
后端实例需提供：
- ``available: bool`` —— 是否为经过验证的可用隔离后端。
- ``run(snapshot, limits) -> dict`` —— 执行一次已验证快照并返回结果。

``run`` 接收一个 ``Snapshot``（含已验证文件与 solution.py 的私有目录），以及
``limits``（至少含 ``timeout_seconds``）。返回字典必须严格包含且仅以以下类型
出现以下字段，任何缺失、类型错误或状态冲突都会导致 ``BACKEND_ERROR``：
- ``status``：str，取值 ``COMPLETED`` / ``TIMEOUT`` / ``RESOURCE_LIMIT`` /
  ``SYNTAX_ERROR`` / ``RUNTIME_ERROR`` / ``BACKEND_ERROR``。
- ``exit_code``：int 或 None。
- ``timed_out`` / ``stdout_truncated`` / ``stderr_truncated``：bool。

``COMPLETED`` 仅在 ``type(exit_code) is int``、``exit_code == 0`` 且
``timed_out is False`` 时进入产物成功校验；其余组合视为契约冲突。语法错误与
运行错误由后端明确分类，执行器不解析原始日志、不伪造分类。默认后端
``UnavailableBackend`` 的 ``available`` 恒为 False，``run`` 返回
``BACKEND_UNAVAILABLE``。

模拟后端只能由项目外测试替换内部依赖（monkeypatch ``agent.executor._backend_factory``），
不作为正式执行选项写入本模块。
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import secrets
import shutil
import stat
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

__all__ = [
    "CodeExecutor",
    "ExecutionBackend",
    "UnavailableBackend",
    "Snapshot",
    "ExecutorError",
]

# 代码上限：256 KiB。
_MAX_CODE_BYTES = 256 * 1024
# answer.json 上限：4 MiB。
_MAX_ANSWER_BYTES = 4 * 1024 * 1024
# 执行结果序列化长度上限：6000 字符。
_MAX_RESULT_CHARS = 6000
# answer.json 允许的最大嵌套深度，超出即拒绝，避免异常深度的解析压力。
_MAX_JSON_DEPTH = 100
# 输入文件哈希分块大小。
_HASH_CHUNK_SIZE = 1024 * 1024
# 退出码合理范围，超出则视为异常退出码并置为 None，避免破坏序列化与长度上限。
_MIN_EXIT_CODE = -(2 ** 31)
_MAX_EXIT_CODE = 2 ** 31 - 1

_SOLUTION_FILENAME = "solution.py"
_ANSWER_FILENAME = "answer.json"

_BACKEND_STATUSES = frozenset((
    "COMPLETED", "TIMEOUT", "RESOURCE_LIMIT",
    "SYNTAX_ERROR", "RUNTIME_ERROR", "BACKEND_ERROR",
))
_BACKEND_REQUIRED_FIELDS = (
    "status", "exit_code", "timed_out", "stdout_truncated", "stderr_truncated",
)


def _sha256_file(path: Path) -> str:
    """按块计算文件 SHA-256，避免一次性将整文件载入内存。"""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _read_file_hashed(path: Path) -> tuple[bytes, str]:
    """按块读取文件字节并同步计算 SHA-256，返回 (字节内容, 摘要)。"""
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            chunks.append(chunk)
    return b"".join(chunks), digest.hexdigest()


class ExecutorError(ValueError):
    """执行器受控异常，携带稳定的状态码与脱敏后的安全消息。"""

    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _validated_timeout(value: Any) -> Optional[float]:
    """校验超时参数：拒绝布尔、非有限、非正数及溢出浮点的整数；返回浮点或 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value <= 0:
            return None
        try:
            number = float(value)
        except OverflowError:
            return None
        if not math.isfinite(number):
            return None
        return number
    if isinstance(value, float) and math.isfinite(value) and value > 0:
        return value
    return None


def _normalize_exit_code(value: Any) -> Optional[int]:
    """归一化退出码：仅接受范围内的整数，其余（布尔/浮点/异常大整数）置 None。"""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < _MIN_EXIT_CODE or value > _MAX_EXIT_CODE:
        return None
    return value


def _validate_code(code: Any) -> bytes:
    """校验候选代码：非空、可编码为 UTF-8、不超过上限；返回 UTF-8 字节。"""
    if not isinstance(code, str):
        raise ExecutorError("INVALID_REQUEST", "代码必须是非空字符串")
    if not code.strip():
        raise ExecutorError("INVALID_REQUEST", "代码不能为空")
    try:
        data = code.encode("utf-8")
    except UnicodeEncodeError:
        raise ExecutorError("INVALID_REQUEST", "代码必须可编码为 UTF-8")
    if len(data) > _MAX_CODE_BYTES:
        raise ExecutorError(
            "INVALID_REQUEST", "代码超过 256 KiB 上限"
        )
    return data


def _json_depth_ok(text: str, max_depth: int) -> bool:
    """线性扫描 JSON 文本，检查最大嵌套深度是否越界（忽略字符串字面量）。"""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    return False
            elif ch in ("}", "]"):
                depth -= 1
                if depth < 0:
                    return False
    return True


def _parse_answer_json(text: str) -> Any:
    """解析 answer.json：拒绝重复键、NaN/Infinity 及解析后非有限的数字。"""

    def reject_constant(value: str) -> Any:
        raise ValueError("非有限常量")

    def parse_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("非有限数值")
        return number

    def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("存在重复键")
            result[key] = value
        return result

    return json.loads(
        text,
        object_pairs_hook=no_duplicate_keys,
        parse_constant=reject_constant,
        parse_float=parse_float,
    )


class Snapshot:
    """一次执行尝试的已验证快照，投递给执行后端。

    仅包含白名单文件与 solution.py 的私有临时目录，不包含原始工作区或任何
    历史产物。该对象仅作为后端输入；执行器对快照目录与文件的授权基线由可信
    控制端独立保存，不依赖本对象可被后端修改的字段。
    """

    __slots__ = ("directory", "task_id", "files", "solution_path")

    def __init__(
        self,
        directory: Path,
        task_id: str,
        files: dict[str, dict[str, Any]],
        solution_path: Path,
    ) -> None:
        self.directory = directory
        self.task_id = task_id
        self.files = files
        self.solution_path = solution_path


class ExecutionBackend:
    """最小内部执行后端协议（任务三B实现真实隔离后端并替换工厂）。"""

    available: bool = False

    def run(self, snapshot: Snapshot, limits: dict[str, Any]) -> dict[str, Any]:
        """执行一次已验证快照，返回后端结果字典。"""
        raise NotImplementedError


class UnavailableBackend(ExecutionBackend):
    """默认执行后端：当前无经过验证的隔离后端，一律安全拒绝。"""

    available: bool = False

    def run(self, snapshot: Snapshot, limits: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "BACKEND_UNAVAILABLE",
            "exit_code": None,
            "timed_out": False,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }


def _default_backend() -> ExecutionBackend:
    return UnavailableBackend()


# 后端工厂：项目外测试可通过 monkeypatch 注入模拟后端。
_backend_factory = _default_backend


class CodeExecutor:
    """绑定单个已准备 Workspace 的代码执行器可信控制层。

    用法::

        with manager.prepare(public_task, temporary=True) as ws:
            executor = CodeExecutor(ws, cfg)
            result = executor.execute(code)
            if result["ok"]:
                raw = executor.get_artifacts(result["attempt_id"])
    """

    def __init__(
        self,
        workspace: Any,
        config: Any,
        *,
        backend: Optional[ExecutionBackend] = None,
    ) -> None:
        self._config = config
        self._invalid = False
        self._last_success: Optional[dict[str, Any]] = None
        self._manifest: dict[str, list[str]] = {}
        self._inputs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        if backend is not None and not isinstance(backend, ExecutionBackend):
            raise ExecutorError(
                "INVALID_REQUEST", "显式注入的执行后端类型无效"
            )
        self._validate_config_timeout()
        self._bind_workspace(workspace)
        self._backend = (
            _backend_factory() if backend is None else backend
        )

    # ------------------------------------------------------------------
    # 构造期校验
    # ------------------------------------------------------------------
    def _validate_config_timeout(self) -> float:
        if self._config is None or not hasattr(self._config, "code_execution_timeout"):
            raise ExecutorError("INVALID_REQUEST", "配置缺少 code_execution_timeout")
        timeout = _validated_timeout(self._config.code_execution_timeout)
        if timeout is None:
            raise ExecutorError("INVALID_REQUEST", "code_execution_timeout 必须是有限正数")
        return timeout

    def _bind_workspace(self, workspace: Any) -> None:
        required = ("active", "run_id", "task_id", "directory",
                    "input_sources", "register_close_callback")
        if not all(hasattr(workspace, attr) for attr in required):
            raise ExecutorError(
                "INVALID_REQUEST", "CodeExecutor 需要绑定一个已准备的 Workspace 实例"
            )
        if not workspace.active or workspace.directory is None:
            raise ExecutorError("WORKSPACE_CLOSED", "工作区尚未准备或已关闭")

        self._workspace = workspace
        self._task_id = workspace.task_id
        if not isinstance(self._task_id, str) or not self._task_id.strip():
            raise ExecutorError("INVALID_REQUEST", "工作区题号无效")
        self._run_id = workspace.run_id
        self._directory = workspace.directory
        self._dir_identity, self._dir_dev, self._dir_ino = \
            self._compute_dir_identity(self._directory)

        self._manifest = self._build_manifest(workspace.input_sources)
        self._inputs = {}
        for filename, columns in self._manifest.items():
            self._inputs[filename] = self._capture_input(filename, columns)

        workspace.register_close_callback(self._on_close)

    def _build_manifest(
        self, sources: Any
    ) -> dict[str, list[str]]:
        if not isinstance(sources, list):
            raise ExecutorError("INVALID_REQUEST", "工作区输入来源格式无效")
        manifest: dict[str, list[str]] = {}
        seen: dict[str, str] = {}
        for entry in sources:
            if not isinstance(entry, dict):
                raise ExecutorError("INVALID_REQUEST", "工作区输入来源项格式无效")
            filename = entry.get("filename")
            columns = entry.get("columns")
            if not _is_plain_csv_filename(filename):
                raise ExecutorError("INVALID_REQUEST", "输入文件名必须是普通 CSV 文件名")
            if not isinstance(columns, list) or not columns:
                raise ExecutorError("INVALID_REQUEST", "输入授权列无效")
            if not all(isinstance(c, str) and c.strip() for c in columns):
                raise ExecutorError("INVALID_REQUEST", "输入授权列包含非法列名")
            key = filename.casefold()
            if key in seen:
                raise ExecutorError(
                    "INVALID_REQUEST", "输入文件名冲突（大小写不敏感）"
                )
            seen[key] = filename
            manifest[filename] = list(columns)
        if not manifest:
            raise ExecutorError("INVALID_REQUEST", "授权清单不能为空")
        return manifest

    def _compute_dir_identity(self, directory: Any) -> tuple[str, int, int]:
        lexical = os.path.abspath(str(directory))
        real = os.path.realpath(str(directory))
        if os.path.normcase(lexical) != os.path.normcase(real):
            raise ExecutorError(
                "INVALID_REQUEST", "工作区目录已发生符号链接或目录联接重定向"
            )
        try:
            st = os.stat(real)
        except OSError:
            raise ExecutorError("INVALID_REQUEST", "工作区目录不可访问")
        if not stat.S_ISDIR(st.st_mode):
            raise ExecutorError("INVALID_REQUEST", "工作区目录不是目录")
        return os.path.normcase(real), st.st_dev, st.st_ino

    def _assert_file_valid(self, path: Path) -> os.stat_result:
        lexical = os.path.abspath(str(path))
        real = os.path.realpath(str(path))
        if os.path.normcase(lexical) != os.path.normcase(real):
            raise ExecutorError(
                "INPUT_CHANGED", "输入文件存在符号链接或目录联接重定向"
            )
        if os.path.normcase(os.path.dirname(real)) != self._dir_identity:
            raise ExecutorError("INPUT_CHANGED", "输入文件真实路径不属于当前工作区")
        try:
            st = os.stat(real)
        except OSError:
            raise ExecutorError("INPUT_CHANGED", "输入文件不存在或不可读")
        if not stat.S_ISREG(st.st_mode):
            raise ExecutorError("INPUT_CHANGED", "输入不是普通文件")
        if getattr(st, "st_nlink", 1) > 1:
            raise ExecutorError("INPUT_CHANGED", "输入文件存在硬链接")
        return st

    def _parse_header(self, data: bytes, filename: str) -> list[str]:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ExecutorError("INPUT_CHANGED", "输入文件不是 UTF-8 编码")
        try:
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            header = next(reader)
        except StopIteration:
            raise ExecutorError("INPUT_CHANGED", "输入文件为空或缺少表头")
        except csv.Error:
            raise ExecutorError("INPUT_CHANGED", "输入文件 CSV 解析失败")
        if not header or any(not isinstance(c, str) or c == "" for c in header):
            raise ExecutorError("INPUT_CHANGED", "输入文件表头无效")
        if len(header) != len(set(header)):
            raise ExecutorError("INPUT_CHANGED", "输入文件表头存在重复列名")
        return header

    def _capture_input(self, filename: str, columns: list[str]) -> dict[str, Any]:
        path = self._directory / filename
        st = self._assert_file_valid(path)
        try:
            data, digest = _read_file_hashed(path)
        except OSError:
            raise ExecutorError("INPUT_CHANGED", "输入文件不可读或已被删除")
        header = self._parse_header(data, filename)
        if header != columns:
            raise ExecutorError(
                "INPUT_CHANGED", "输入文件表头或列顺序与授权清单不一致"
            )
        return {
            "columns": list(columns), "sha256": digest, "bytes": data,
            "dev": st.st_dev, "ino": st.st_ino,
        }

    # ------------------------------------------------------------------
    # 就绪性与完整性
    # ------------------------------------------------------------------
    def _invalidate(self) -> None:
        self._invalid = True
        self._last_success = None
        self._inputs = {}
        self._manifest = {}

    def _on_close(self) -> None:
        self._invalidate()

    def _assert_ready(self) -> None:
        if self._invalid:
            raise ExecutorError("WORKSPACE_CLOSED", "执行器已永久失效")
        ws = self._workspace
        if not ws.active:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区已关闭")
        if ws.run_id != self._run_id:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区已重新准备，当前执行器已失效")
        if ws.task_id != self._task_id:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区题号发生变化")
        if ws.directory is None or ws.directory != self._directory:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区目录发生变化")
        lexical = os.path.abspath(str(ws.directory))
        real = os.path.realpath(str(ws.directory))
        if os.path.normcase(lexical) != os.path.normcase(real) \
                or os.path.normcase(real) != self._dir_identity:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区目录发生重定向或身份变化")
        try:
            st = os.stat(real)
        except OSError:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区目录不可访问")
        if not stat.S_ISDIR(st.st_mode) \
                or st.st_dev != self._dir_dev or st.st_ino != self._dir_ino:
            self._invalidate()
            raise ExecutorError("WORKSPACE_CLOSED", "工作区目录文件系统身份变化")

    def _verify_input_integrity(self) -> None:
        self._assert_ready()
        for filename, record in self._inputs.items():
            path = self._directory / filename
            try:
                st = self._assert_file_valid(path)
                if st.st_dev != record["dev"] or st.st_ino != record["ino"]:
                    raise ExecutorError("INPUT_CHANGED", "输入文件文件系统身份发生变化")
                current = _sha256_file(path)
                if current != record["sha256"]:
                    raise ExecutorError("INPUT_CHANGED", "输入文件内容在绑定后发生变化")
            except ExecutorError:
                self._invalidate()
                raise
            except OSError:
                self._invalidate()
                raise ExecutorError("INPUT_CHANGED", "输入文件不可读或已被删除")

    # ------------------------------------------------------------------
    # 执行主流程
    # ------------------------------------------------------------------
    def execute(self, code: Any) -> dict[str, Any]:
        """执行一次候选代码，返回结构化结果；不自行重试。"""
        if not self._lock.acquire(blocking=False):
            return self._result(
                secrets.token_hex(16), time.monotonic(),
                "INVALID_REQUEST", "执行器已有在途执行，请稍后重试",
            )
        try:
            return self._execute_locked(code)
        finally:
            self._lock.release()

    def _execute_locked(self, code: Any) -> dict[str, Any]:
        attempt_id = secrets.token_hex(16)
        start = time.monotonic()
        # 新一次尝试：立即清空上一次成功产物。
        self._last_success = None

        try:
            code_bytes = _validate_code(code)
        except ExecutorError as exc:
            return self._result(attempt_id, start, exc.status, exc.message)

        timeout = _validated_timeout(
            getattr(self._config, "code_execution_timeout", None)
        )
        if timeout is None:
            return self._result(
                attempt_id, start, "INVALID_REQUEST",
                "code_execution_timeout 必须是有限正数",
            )

        try:
            self._assert_ready()
        except ExecutorError as exc:
            return self._result(attempt_id, start, exc.status, exc.message)

        try:
            self._verify_input_integrity()
        except ExecutorError as exc:
            return self._result(attempt_id, start, exc.status, exc.message)

        backend = self._backend
        try:
            available = getattr(backend, "available", False)
        except Exception:
            return self._result(
                attempt_id, start, "BACKEND_ERROR", "执行后端状态无效"
            )
        if available is not True:
            return self._result(
                attempt_id, start, "BACKEND_UNAVAILABLE",
                "当前没有经过验证的隔离执行后端，已安全拒绝执行",
            )

        return self._run_with_snapshot(attempt_id, start, code_bytes, timeout)

    def _run_with_snapshot(
        self, attempt_id: str, start: float, code_bytes: bytes, timeout: float
    ) -> dict[str, Any]:
        try:
            tmp_path, tmp_real, tmp_dev, tmp_ino = self._create_temp_dir()
        except ExecutorError as exc:
            return self._result(attempt_id, start, exc.status, exc.message)

        cleanup_failed = False
        pending: Optional[dict[str, Any]] = None
        result: dict[str, Any] = {}
        try:
            snapshot, baseline = self._prepare_snapshot(code_bytes, tmp_path)
            self._verify_snapshot(baseline)
            backend_result = self._invoke_backend(snapshot, timeout)
            self._verify_snapshot(baseline)
            self._verify_input_integrity()
            result, pending = self._finalize_run(
                backend_result, attempt_id, start, code_bytes, tmp_path, tmp_real
            )
        except ExecutorError as exc:
            result = self._result(attempt_id, start, exc.status, exc.message)
            pending = None
        except Exception:
            result = self._result(
                attempt_id, start, "BACKEND_ERROR", "执行后端发生未预期错误"
            )
            pending = None
        finally:
            if not self._safe_cleanup(tmp_path, tmp_real, tmp_dev, tmp_ino):
                cleanup_failed = True
        if cleanup_failed:
            self._last_success = None
            return self._result(
                attempt_id, start, "CLEANUP_FAILED", "临时资源清理失败"
            )
        # 仅当清理成功且工作区仍合法时，一次性发布本轮成功产物。
        if pending is not None:
            try:
                self._assert_ready()
            except ExecutorError as exc:
                self._last_success = None
                return self._result(attempt_id, start, exc.status, exc.message)
            self._last_success = pending
        return result

    def _create_temp_dir(self) -> tuple[Path, str, int, int]:
        base = Path(tempfile.gettempdir())
        try:
            path = Path(tempfile.mkdtemp(prefix="exec_", dir=str(base)))
        except OSError as exc:
            raise ExecutorError("BACKEND_ERROR", "无法创建临时目录") from exc
        try:
            real = os.path.realpath(str(path))
            st = os.stat(real)
        except OSError:
            shutil.rmtree(str(path), ignore_errors=True)
            raise ExecutorError("BACKEND_ERROR", "临时目录身份记录失败")
        if not stat.S_ISDIR(st.st_mode):
            shutil.rmtree(str(path), ignore_errors=True)
            raise ExecutorError("BACKEND_ERROR", "临时目录不是目录")
        return path, os.path.normcase(real), st.st_dev, st.st_ino

    def _safe_cleanup(self, path: Path, real: str, dev: int, ino: int) -> bool:
        cur_real = os.path.realpath(str(path))
        if os.path.normcase(cur_real) != real:
            return False
        try:
            cur_st = os.stat(str(path))
        except OSError:
            return not os.path.lexists(str(path))
        if cur_st.st_dev != dev or cur_st.st_ino != ino \
                or not stat.S_ISDIR(cur_st.st_mode):
            return False
        try:
            shutil.rmtree(str(path))
            return True
        except OSError:
            return False

    def _prepare_snapshot(
        self, code_bytes: bytes, tmp_path: Path
    ) -> tuple[Snapshot, dict[str, dict[str, Any]]]:
        # 准备快照时重新检查输入完整性。
        self._verify_input_integrity()
        files: dict[str, dict[str, Any]] = {}
        baseline: dict[str, dict[str, Any]] = {}
        for filename, record in self._inputs.items():
            dest = tmp_path / filename
            data = record["bytes"]
            dest.write_bytes(data)
            st = os.stat(str(dest))
            files[filename] = {
                "size_bytes": len(data), "sha256": record["sha256"],
            }
            baseline[filename] = {
                "path": dest, "dev": st.st_dev, "ino": st.st_ino,
                "size": len(data), "sha256": record["sha256"],
            }
        solution_path = tmp_path / _SOLUTION_FILENAME
        solution_path.write_bytes(code_bytes)
        st = os.stat(str(solution_path))
        solution_sha = hashlib.sha256(code_bytes).hexdigest()
        files[_SOLUTION_FILENAME] = {
            "size_bytes": len(code_bytes), "sha256": solution_sha,
        }
        baseline[_SOLUTION_FILENAME] = {
            "path": solution_path, "dev": st.st_dev, "ino": st.st_ino,
            "size": len(code_bytes), "sha256": solution_sha,
        }
        snapshot = Snapshot(tmp_path, self._task_id, files, solution_path)
        return snapshot, baseline

    def _verify_snapshot(self, baseline: dict[str, dict[str, Any]]) -> None:
        for filename, record in baseline.items():
            path = record["path"]
            lexical = os.path.abspath(str(path))
            real = os.path.realpath(str(path))
            if os.path.normcase(lexical) != os.path.normcase(real):
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")
            try:
                st = os.stat(real)
            except OSError:
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")
            if not stat.S_ISREG(st.st_mode) or getattr(st, "st_nlink", 1) > 1:
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")
            if st.st_dev != record["dev"] or st.st_ino != record["ino"] \
                    or st.st_size != record["size"]:
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")
            try:
                current = _sha256_file(path)
            except OSError:
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")
            if current != record["sha256"]:
                raise ExecutorError("BACKEND_ERROR", "执行后端修改了快照文件")

    def _invoke_backend(
        self, snapshot: Snapshot, timeout: float
    ) -> dict[str, Any]:
        limits = {"timeout_seconds": timeout}
        return self._backend.run(snapshot, limits)

    # ------------------------------------------------------------------
    # 结果映射
    # ------------------------------------------------------------------
    def _strict_backend_result(
        self, backend_result: Any
    ) -> dict[str, Any]:
        if not isinstance(backend_result, dict):
            raise ExecutorError("BACKEND_ERROR", "执行后端返回结果格式无效")
        for field in _BACKEND_REQUIRED_FIELDS:
            if field not in backend_result:
                raise ExecutorError("BACKEND_ERROR", "执行后端返回结果缺少字段")
        status = backend_result["status"]
        if not isinstance(status, str) or status not in _BACKEND_STATUSES:
            raise ExecutorError("BACKEND_ERROR", "执行后端返回未知状态")
        exit_code = backend_result["exit_code"]
        if not (exit_code is None
                or (isinstance(exit_code, int) and not isinstance(exit_code, bool))):
            raise ExecutorError("BACKEND_ERROR", "执行后端 exit_code 类型无效")
        for field in ("timed_out", "stdout_truncated", "stderr_truncated"):
            if not isinstance(backend_result[field], bool):
                raise ExecutorError("BACKEND_ERROR", "执行后端布尔字段类型无效")
        return {
            "status": status,
            "exit_code": exit_code,
            "timed_out": backend_result["timed_out"],
            "stdout_truncated": backend_result["stdout_truncated"],
            "stderr_truncated": backend_result["stderr_truncated"],
        }

    def _finalize_run(
        self,
        backend_result: Any,
        attempt_id: str,
        start: float,
        code_bytes: bytes,
        tmp_path: Path,
        tmp_real: str,
    ) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
        br = self._strict_backend_result(backend_result)
        status = br["status"]
        exit_code = br["exit_code"]
        timed_out = br["timed_out"]
        stdout_truncated = br["stdout_truncated"]
        stderr_truncated = br["stderr_truncated"]

        if status == "TIMEOUT":
            return self._result(
                attempt_id, start, "TIMEOUT", "执行超时", exit_code,
                timed_out=True, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if status == "RESOURCE_LIMIT":
            return self._result(
                attempt_id, start, "RESOURCE_LIMIT", "超出资源限制", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if status == "SYNTAX_ERROR":
            return self._result(
                attempt_id, start, "SYNTAX_ERROR", "候选代码存在语法错误", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if status == "RUNTIME_ERROR":
            return self._result(
                attempt_id, start, "RUNTIME_ERROR", "候选代码运行出错", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if status == "BACKEND_ERROR":
            return self._result(
                attempt_id, start, "BACKEND_ERROR", "执行后端发生错误", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        # status == "COMPLETED"
        if type(exit_code) is not int or exit_code != 0 or timed_out is not False:
            return self._result(
                attempt_id, start, "BACKEND_ERROR",
                "执行后端返回状态冲突", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        return self._validate_answer(
            tmp_path, tmp_real, attempt_id, start, code_bytes, exit_code,
            timed_out, stdout_truncated, stderr_truncated,
        )

    def _validate_answer(
        self,
        tmp_path: Path,
        tmp_real: str,
        attempt_id: str,
        start: float,
        code_bytes: bytes,
        exit_code: int,
        timed_out: bool,
        stdout_truncated: bool,
        stderr_truncated: bool,
    ) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
        answer_path = tmp_path / _ANSWER_FILENAME
        lexical = os.path.abspath(str(answer_path))
        real = os.path.realpath(str(answer_path))

        if not os.path.lexists(answer_path):
            return self._result(
                attempt_id, start, "NO_ANSWER", "未生成 answer.json", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if os.path.islink(answer_path) \
                or os.path.normcase(lexical) != os.path.normcase(real):
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 存在符号链接或目录联接重定向", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if os.path.normcase(os.path.dirname(real)) != tmp_real:
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 不属于本轮快照目录", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None

        try:
            fh = open(answer_path, "rb")
        except OSError:
            return self._result(
                attempt_id, start, "INVALID_ANSWER", "answer.json 不可读", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        try:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return self._result(
                    attempt_id, start, "INVALID_ANSWER",
                    "answer.json 不是普通文件", exit_code,
                    timed_out=timed_out, stdout_truncated=stdout_truncated,
                    stderr_truncated=stderr_truncated,
                ), None
            if getattr(st, "st_nlink", 1) > 1:
                return self._result(
                    attempt_id, start, "INVALID_ANSWER",
                    "answer.json 存在硬链接", exit_code,
                    timed_out=timed_out, stdout_truncated=stdout_truncated,
                    stderr_truncated=stderr_truncated,
                ), None
            if st.st_size > _MAX_ANSWER_BYTES:
                return self._result(
                    attempt_id, start, "INVALID_ANSWER",
                    "answer.json 超过大小上限", exit_code,
                    timed_out=timed_out, stdout_truncated=stdout_truncated,
                    stderr_truncated=stderr_truncated,
                ), None
            data = fh.read(_MAX_ANSWER_BYTES + 1)
            if len(data) > _MAX_ANSWER_BYTES:
                return self._result(
                    attempt_id, start, "INVALID_ANSWER",
                    "answer.json 超过大小上限", exit_code,
                    timed_out=timed_out, stdout_truncated=stdout_truncated,
                    stderr_truncated=stderr_truncated,
                ), None
        finally:
            fh.close()

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 不是严格 UTF-8 编码", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None

        if not _json_depth_ok(text, _MAX_JSON_DEPTH):
            return self._result(
                attempt_id, start, "INVALID_ANSWER", "answer.json 嵌套深度异常", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None

        try:
            obj = _parse_answer_json(text)
        except RecursionError:
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 嵌套过深无法解析", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        except ValueError:
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 不是合法 JSON 或含非有限数值/重复键", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None

        if not isinstance(obj, dict):
            return self._result(
                attempt_id, start, "INVALID_ANSWER", "answer.json 顶层必须是对象", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if obj.get("question_id") != self._task_id:
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 的 question_id 与当前题号不一致", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None
        if not isinstance(obj.get("tables"), dict):
            return self._result(
                attempt_id, start, "INVALID_ANSWER",
                "answer.json 的 tables 必须是对象", exit_code,
                timed_out=timed_out, stdout_truncated=stdout_truncated,
                stderr_truncated=stderr_truncated,
            ), None

        answer_sha = hashlib.sha256(data).hexdigest()
        solution_sha = hashlib.sha256(code_bytes).hexdigest()
        artifacts = [
            {"filename": "solution.py", "size_bytes": len(code_bytes),
             "sha256": solution_sha},
            {"filename": "answer.json", "size_bytes": len(data),
             "sha256": answer_sha},
        ]
        pending = {
            "attempt_id": attempt_id,
            "solution.py": code_bytes,
            "answer.json": data,
        }
        result = self._result(
            attempt_id, start, "SUCCESS", "执行完成并通过基础产物检查", exit_code,
            timed_out=timed_out, stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated, artifacts=artifacts,
        )
        return result, pending

    # ------------------------------------------------------------------
    # 结果封装与产物取回
    # ------------------------------------------------------------------
    def _result(
        self,
        attempt_id: str,
        start: float,
        status: str,
        diagnostic: str,
        exit_code: Any = None,
        timed_out: bool = False,
        stdout_truncated: bool = False,
        stderr_truncated: bool = False,
        artifacts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        exit_code = _normalize_exit_code(exit_code)
        elapsed_ms = int(round((time.monotonic() - start) * 1000))
        result: dict[str, Any] = {
            "ok": status == "SUCCESS",
            "status": status,
            "attempt_id": attempt_id,
            "exit_code": exit_code,
            "elapsed_ms": elapsed_ms,
            "timed_out": timed_out,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "diagnostic": _safe_diagnostic(diagnostic),
            "artifacts": list(artifacts) if artifacts else [],
        }
        return self._enforce_result_limit(result)

    def get_artifacts(self, attempt_id: Any) -> dict[str, bytes]:
        """供可信控制端取回最近一次成功尝试的原始字节。"""
        self._assert_ready()
        if not isinstance(attempt_id, str):
            raise ExecutorError("INVALID_REQUEST", "attempt_id 必须是字符串")
        if self._last_success is None \
                or self._last_success.get("attempt_id") != attempt_id:
            raise ExecutorError("INVALID_REQUEST", "找不到该次尝试的成功产物")
        return {
            "solution.py": self._last_success["solution.py"],
            "answer.json": self._last_success["answer.json"],
        }

    def _enforce_result_limit(self, result: dict[str, Any]) -> dict[str, Any]:
        if len(_json_dumps(result)) <= _MAX_RESULT_CHARS:
            return result
        result = dict(result)
        result["artifacts"] = []
        result["diagnostic"] = "结果超出长度上限"
        while len(_json_dumps(result)) > _MAX_RESULT_CHARS:
            if result["diagnostic"]:
                result["diagnostic"] = ""
            else:
                break
        return result


def _is_plain_csv_filename(name: Any) -> bool:
    """仅接受普通 CSV 文件名：非空字符串、无路径成分、无非法字符、.csv 后缀。"""
    if not isinstance(name, str) or not name.strip():
        return False
    if name != os.path.basename(name):
        return False
    if "\x00" in name or "/" in name or "\\" in name:
        return False
    if name in (".", ".."):
        return False
    if not name.lower().endswith(".csv"):
        return False
    return True


def _safe_diagnostic(diagnostic: Any) -> str:
    """将诊断归一化为单行、受限长度的安全字符串。"""
    if not isinstance(diagnostic, str):
        return "执行未完成"
    text = diagnostic.replace("\r", " ").replace("\n", " ").strip()
    if not text:
        return "执行未完成"
    if len(text) > 400:
        text = text[:397] + "..."
    return text


def _json_dumps(obj: Any) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return "{}"
