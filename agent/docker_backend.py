"""任务三B-2：基于 Docker CLI 的真实隔离执行后端。

本模块只提供执行后端，不修改 ``agent.executor`` 及其他既有文件。默认配置下
后端处于禁用状态（``available=False``），不会探测或调用 Docker，也不会降级到
宿主机执行。只有可信控制端显式提供并确认本地 Linux 镜像身份、引擎与隔离能力
后，后端才可能进入可用状态；模型生成的候选代码无法通过参数影响镜像、命令、
挂载、Docker 端点或安全配置。

所有 Docker 命令均通过独立内部适配层 ``DockerCLIAdapter`` 以参数数组、
``shell=False`` 的方式调用，不使用 Docker Python SDK。项目外测试可通过
monkeypatch ``agent.docker_backend._cli_factory`` 注入模拟适配层。

返回协议与 ``agent.executor`` 保持完全兼容，严格只包含：
``status, exit_code, timed_out, stdout_truncated, stderr_truncated``。
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .executor import ExecutionBackend, Snapshot

__all__ = [
    "DockerBackend",
    "DockerBackendConfig",
    "DockerCLIAdapter",
]

# 返回值与执行器协议完全一致的状态集合。
_COMPLETED = "COMPLETED"
_TIMEOUT = "TIMEOUT"
_RESOURCE_LIMIT = "RESOURCE_LIMIT"
_SYNTAX_ERROR = "SYNTAX_ERROR"
_RUNTIME_ERROR = "RUNTIME_ERROR"
_BACKEND_ERROR = "BACKEND_ERROR"

_ANSWER_FILENAME = "answer.json"
_SOLUTION_FILENAME = "solution.py"
_MAX_CODE_BYTES = 256 * 1024
_MAX_ANSWER_BYTES = 4 * 1024 * 1024
_MAX_STREAM_BYTES = 64 * 1024
_HASH_CHUNK = 1024 * 1024
_GRACE_SECONDS = 5.0
_DOCKER_TIMEOUT = 15.0

_SHA256_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTAINER_ID_RE = re.compile(r"[0-9a-f]{64}")

# 只有明确指向预期查询目标的可靠 not-found 响应才可判定为 missing。
_NOT_FOUND_UNSAFE_MARKERS = (
    "cannot connect", "dial unix", "dial tcp", "error during connect",
    "is the docker daemon running", "permission denied",
    "connection refused", "no such file or directory",
    "context deadline exceeded", "certificate", "client is newer",
)


def _is_full_container_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_CONTAINER_ID_RE.fullmatch(value))


def _is_container_not_found(stderr: Any, target: Any) -> bool:
    """严格判断容器/对象不存在响应，连接失败与未知错误一律返回 False。"""
    if not isinstance(target, str) or not target.strip():
        return False
    if isinstance(stderr, (bytes, bytearray)):
        try:
            text = bytes(stderr).decode("utf-8", "ignore")
        except Exception:
            return False
    elif isinstance(stderr, str):
        text = stderr
    else:
        return False
    text = text.strip().lower()
    if not text:
        return False
    if any(marker in text for marker in _NOT_FOUND_UNSAFE_MARKERS):
        return False
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    body = lines[0]
    for prefix in ("error response from daemon:", "error:"):
        if body.startswith(prefix):
            body = body[len(prefix):].strip()
    tgt = target.strip().lower()
    candidates = {tgt}
    if tgt.startswith("/"):
        candidates.add(tgt.lstrip("/"))
    else:
        candidates.add("/" + tgt)
    for kind in ("no such container:", "no such object:"):
        if body.startswith(kind):
            found = body[len(kind):].strip().strip("\"'")
            return found in candidates
    return False
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_USER_RE = re.compile(r"^\d+:\d+$")

# 语法预检使用的固定可信代码片段（不执行候选代码，仅编译 solution.py）。
_SYNTAX_CHECK_CODE = (
    "src=open('solution.py','rb').read();"
    "compile(src,'solution.py','exec')"
)

_CONTAINER_USER = "10001:10001"
_CONTAINER_UID = 10001
_CONTAINER_GID = 10001
_WORKDIR = "/work"

# 仅明确批准的本地端点；拒绝远程 TCP/SSH 及任意未批准 socket。
_APPROVED_LOCAL_ENDPOINTS = frozenset((
    "unix:///var/run/docker.sock",
    "unix:///run/docker.sock",
    "npipe:////./pipe/docker_engine",
))
_ENV_BINDING_KEYS = (
    "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH", "DOCKER_TLS", "DOCKER_API_VERSION",
)


def _approved_local_endpoint(host: Any) -> Optional[str]:
    """仅返回明确批准的本地 Unix 套接字或本机命名管道标准形式。"""
    if not isinstance(host, str):
        return None
    normalized = host.strip().lower()
    if normalized in _APPROVED_LOCAL_ENDPOINTS:
        return normalized
    return None


# ----------------------------------------------------------------------
# 内部 Docker CLI 适配层
# ----------------------------------------------------------------------
@dataclass
class CLIResult:
    """一次 Docker CLI 调用的有界结果，仅供后端内部使用。"""

    returncode: Optional[int] = None
    stdout: bytes = b""
    stderr: bytes = b""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    error: bool = False


def _drain_bounded(pipe: Any, limit: int, holder: dict[str, Any]) -> None:
    """有界读取管道：最多保留 limit 字节，超出后继续排空并标记截断。"""
    buf = bytearray()
    total = 0
    truncated = False
    try:
        while True:
            chunk = pipe.read(8192)
            if not chunk:
                break
            total += len(chunk)
            if len(buf) < limit:
                take = min(limit - len(buf), len(chunk))
                buf.extend(chunk[:take])
            if total > limit:
                truncated = True
    except Exception:
        truncated = True
    finally:
        try:
            pipe.close()
        except Exception:
            pass
    holder["data"] = bytes(buf)
    holder["truncated"] = truncated


class DockerCLIAdapter:
    """Docker CLI 调用适配层：参数数组、shell=False、有界流与单调时钟超时。

    真实适配层会在参数数组最前面统一加入可信 Docker 可执行程序绝对路径，
    并在已固定本地端点时追加 ``--host <endpoint>``，同时使用受控环境变量，
    避免探测后环境变化改变连接目标。
    """

    def __init__(
        self,
        executable: Optional[str] = None,
        endpoint: Optional[str] = None,
    ) -> None:
        self._executable = executable
        self._endpoint = endpoint

    def configure(
        self,
        executable: Optional[str] = None,
        endpoint: Optional[str] = None,
    ) -> None:
        if executable is not None:
            self._executable = executable
        if endpoint is not None:
            self._endpoint = endpoint

    @property
    def executable(self) -> Optional[str]:
        return self._executable

    def _controlled_env(self) -> dict[str, str]:
        env = dict(os.environ)
        for key in _ENV_BINDING_KEYS:
            env.pop(key, None)
        return env

    def run(
        self,
        args: list[str],
        timeout: Optional[float] = None,
        max_stdout: int = _MAX_STREAM_BYTES,
        max_stderr: int = _MAX_STREAM_BYTES,
    ) -> CLIResult:
        if not isinstance(args, (list, tuple)) or not args \
                or not all(isinstance(a, str) for a in args):
            return CLIResult(error=True)
        executable = self._executable
        if not isinstance(executable, str) or not executable \
                or not os.path.isabs(executable):
            return CLIResult(error=True)
        full_args: list[str] = [executable]
        endpoint = self._endpoint
        if isinstance(endpoint, str) and endpoint:
            full_args += ["--host", endpoint]
        full_args += list(args)
        try:
            proc = subprocess.Popen(
                full_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                close_fds=True,
                env=self._controlled_env(),
            )
        except (OSError, ValueError):
            return CLIResult(error=True)

        out_holder: dict[str, Any] = {"data": b"", "truncated": False}
        err_holder: dict[str, Any] = {"data": b"", "truncated": False}
        t_out = threading.Thread(
            target=_drain_bounded,
            args=(proc.stdout, max(0, max_stdout), out_holder),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_drain_bounded,
            args=(proc.stderr, max(0, max_stderr), err_holder),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        deadline = None
        if timeout is not None and math.isfinite(timeout) and timeout >= 0:
            deadline = time.monotonic() + timeout

        timed_out = False
        try:
            while True:
                if proc.poll() is not None:
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                time.sleep(0.01)
        finally:
            try:
                proc.wait(timeout=_GRACE_SECONDS)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=_GRACE_SECONDS)
                except Exception:
                    pass
            t_out.join(timeout=_GRACE_SECONDS)
            t_err.join(timeout=_GRACE_SECONDS)

        if timed_out:
            return CLIResult(
                returncode=None,
                stdout=out_holder["data"],
                stderr=err_holder["data"],
                stdout_truncated=out_holder["truncated"],
                stderr_truncated=err_holder["truncated"],
                timed_out=True,
                error=False,
            )
        return CLIResult(
            returncode=proc.returncode,
            stdout=out_holder["data"],
            stderr=err_holder["data"],
            stdout_truncated=out_holder["truncated"],
            stderr_truncated=err_holder["truncated"],
            timed_out=False,
            error=False,
        )


def _default_cli_factory() -> DockerCLIAdapter:
    return DockerCLIAdapter()


# 测试通过项目外 monkeypatch 注入模拟适配层，正式模块不提供模拟成功开关。
_cli_factory = _default_cli_factory


# ----------------------------------------------------------------------
# 可信配置
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class DockerBackendConfig:
    """可信控制端配置。

    仅在 ``enabled=True`` 且 ``expected_image_id`` 通过身份核验时才可能启用。
    镜像、用户、工作目录和资源上限均由可信配置固定，不接受模型参数覆盖。
    """

    enabled: bool = False
    docker_executable: str = ""
    image_ref: str = "financial-agent/python-runtime:3b"
    expected_image_id: str = ""
    expected_image_digest: str = ""
    cpu_limit: float = 2.0
    memory_bytes: int = 4 * 1024 * 1024 * 1024
    pids_limit: int = 128
    tmpfs_bytes: int = 64 * 1024 * 1024
    max_answer_bytes: int = _MAX_ANSWER_BYTES
    max_stream_bytes: int = _MAX_STREAM_BYTES
    max_log_bytes: int = 1024 * 1024

    def valid(self) -> bool:
        if not isinstance(self.docker_executable, str):
            return False
        if self.docker_executable and not os.path.isabs(self.docker_executable):
            return False
        if not isinstance(self.image_ref, str) \
                or not _IMAGE_REF_RE.match(self.image_ref):
            return False
        if not isinstance(self.expected_image_id, str) \
                or not _SHA256_ID_RE.match(self.expected_image_id):
            return False
        digest = self.expected_image_digest
        if digest and (not isinstance(digest, str)
                       or not _SHA256_ID_RE.match(digest)):
            return False
        if isinstance(self.cpu_limit, bool) or not isinstance(self.cpu_limit, (int, float)) \
                or not math.isfinite(self.cpu_limit) or self.cpu_limit <= 0 \
                or self.cpu_limit > 64:
            return False
        for value, low, high in (
            (self.memory_bytes, 64 * 1024 * 1024, 64 * 1024 ** 3),
            (self.pids_limit, 1, 4096),
            (self.tmpfs_bytes, 1024 * 1024, 1024 ** 3),
            (self.max_answer_bytes, 1, _MAX_ANSWER_BYTES),
            (self.max_stream_bytes, 1, _MAX_STREAM_BYTES),
            (self.max_log_bytes, 4096, 64 * 1024 * 1024),
        ):
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < low or value > high:
                return False
        return True


# ----------------------------------------------------------------------
# 辅助校验
# ----------------------------------------------------------------------
def _plain_csv_name(name: Any) -> bool:
    if not isinstance(name, str) or not name or name != os.path.basename(name):
        return False
    if "/" in name or "\\" in name or "\x00" in name or name in (".", ".."):
        return False
    if any(ord(ch) < 32 for ch in name):
        return False
    return name.lower().endswith(".csv")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class DockerBackend(ExecutionBackend):
    """基于 Docker CLI 的隔离执行后端。"""

    def __init__(self, config: Optional[DockerBackendConfig] = None) -> None:
        self._config = config if isinstance(config, DockerBackendConfig) \
            else DockerBackendConfig()
        self._cli: Any = None
        self._image_id: Optional[str] = None
        self._endpoint: Optional[str] = None
        self._env_binding: Optional[tuple[str, ...]] = None
        self._reason = "DISABLED"
        self.available = False
        try:
            if self._config.valid() and self._config.enabled:
                self._probe()
        except Exception:
            self.available = False
            self._reason = "PROBE_ERROR"

    # ------------------------------------------------------------------
    # 环境与镜像探测
    # ------------------------------------------------------------------
    @property
    def unavailable_reason(self) -> str:
        """不带路径/日志/凭据的稳定不可用原因码。"""
        return self._reason

    @staticmethod
    def _current_env_binding() -> tuple[str, ...]:
        return tuple(
            os.environ.get(key, "").strip() for key in _ENV_BINDING_KEYS
        )

    @classmethod
    def _local_endpoint_env(cls) -> bool:
        host = os.environ.get("DOCKER_HOST", "").strip()
        if host and _approved_local_endpoint(host) is None:
            return False
        context = os.environ.get("DOCKER_CONTEXT", "").strip()
        if context and context.casefold() != "default":
            return False
        for key in ("DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                    "DOCKER_TLS", "DOCKER_API_VERSION"):
            if os.environ.get(key, "").strip():
                return False
        return True

    @staticmethod
    def _resolve_docker_executable(configured: str) -> Optional[str]:
        """从可信配置或 PATH 固定 Docker 可执行程序绝对路径。"""
        if configured:
            if not isinstance(configured, str) or not os.path.isabs(configured):
                return None
            candidate = configured
        else:
            found = shutil.which("docker")
            if not found or not isinstance(found, str):
                return None
            if not os.path.isabs(found):
                found = os.path.abspath(found)
            candidate = found
        try:
            real = os.path.realpath(candidate)
            st = os.stat(real)
        except OSError:
            return None
        if not os.path.isabs(real) or not stat.S_ISREG(st.st_mode):
            return None
        if os.name == "posix" and not os.access(real, os.X_OK):
            return None
        return real

    def _probe(self) -> None:
        # 在任何引擎访问之前锁定环境绑定并校验本地端点配置。
        self._env_binding = self._current_env_binding()
        if not self._local_endpoint_env():
            self._reason = "REMOTE_ENDPOINT"
            return
        try:
            cli = _cli_factory()
        except Exception:
            self._reason = "CLI_FACTORY_ERROR"
            return

        # 仅对真实适配层（或显式配置了可执行程序时）固定绝对路径。
        configured_exe = self._config.docker_executable
        if isinstance(cli, DockerCLIAdapter) or configured_exe:
            executable = self._resolve_docker_executable(configured_exe)
            if executable is None:
                self._reason = "DOCKER_EXECUTABLE_UNAVAILABLE"
                return
            if isinstance(cli, DockerCLIAdapter):
                cli.configure(executable=executable)

        # 1) 先确认活动 context 的本地端点，不执行任何引擎访问。
        ctx = cli.run(["context", "inspect"], timeout=_DOCKER_TIMEOUT)
        if ctx.error or ctx.timed_out or ctx.returncode != 0:
            self._reason = "CONTEXT_UNAVAILABLE"
            return
        endpoint = self._endpoint_from_context(ctx.stdout)
        if endpoint is None:
            self._reason = "REMOTE_ENDPOINT"
            return
        env_host = os.environ.get("DOCKER_HOST", "").strip()
        if env_host:
            env_endpoint = _approved_local_endpoint(env_host)
            if env_endpoint is None or env_endpoint != endpoint:
                self._reason = "REMOTE_ENDPOINT"
                return
        if isinstance(cli, DockerCLIAdapter):
            cli.configure(endpoint=endpoint)
        self._endpoint = endpoint

        # 2) CLI 与本地 Linux 引擎。
        ver = cli.run(
            ["version", "--format", "{{.Server.Os}}|{{.Server.Arch}}"],
            timeout=_DOCKER_TIMEOUT,
        )
        if ver.error or ver.timed_out or ver.returncode != 0:
            self._reason = "CLI_OR_ENGINE_UNAVAILABLE"
            return
        try:
            text = ver.stdout.decode("utf-8", "strict").strip()
            parts = text.split("|")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError
            if parts[0].strip().lower() != "linux":
                self._reason = "NOT_LINUX_CONTAINER_MODE"
                return
        except (UnicodeDecodeError, ValueError):
            self._reason = "ENGINE_INFO_INVALID"
            return

        # 3) 隔离能力：要求 seccomp 可用。
        sec = cli.run(
            ["info", "--format", "{{json .SecurityOptions}}"],
            timeout=_DOCKER_TIMEOUT,
        )
        if sec.error or sec.timed_out or sec.returncode != 0:
            self._reason = "ENGINE_INFO_UNAVAILABLE"
            return
        if not self._security_options_ok(sec.stdout):
            self._reason = "ISOLATION_UNSUPPORTED"
            return

        # 4) 本地镜像存在且身份与配置一致。
        image = self._inspect_image(cli, self._config.image_ref)
        if image is None:
            self._reason = "IMAGE_UNAVAILABLE"
            return
        if not self._image_identity_ok(image):
            self._reason = "IMAGE_IDENTITY_MISMATCH"
            return
        image_id = image.get("Id")
        if not isinstance(image_id, str) or not _SHA256_ID_RE.match(image_id):
            self._reason = "IMAGE_IDENTITY_MISMATCH"
            return
        self._image_id = image_id
        self._cli = cli
        self._reason = "READY"
        self.available = True

    @staticmethod
    def _endpoint_from_context(raw: bytes) -> Optional[str]:
        try:
            data = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError):
            return None
        items = data if isinstance(data, list) else [data]
        endpoints: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            entries = item.get("Endpoints")
            if isinstance(entries, dict):
                for entry in entries.values():
                    if not isinstance(entry, dict):
                        continue
                    host = entry.get("Host")
                    if isinstance(host, str):
                        approved = _approved_local_endpoint(host)
                        if approved is None:
                            return None
                        endpoints.add(approved)
        if len(endpoints) != 1:
            return None
        return next(iter(endpoints))

    def _verify_runtime_binding(self, cli: Any) -> bool:
        """每次运行前重新确认环境、端点及必要隔离条件未变化。"""
        try:
            if self._env_binding is None \
                    or self._current_env_binding() != self._env_binding:
                return False
            if not self._local_endpoint_env():
                return False
            ctx = cli.run(["context", "inspect"], timeout=_DOCKER_TIMEOUT)
            if ctx.error or ctx.timed_out or ctx.returncode != 0:
                return False
            endpoint = self._endpoint_from_context(ctx.stdout)
            if endpoint is None or endpoint != self._endpoint:
                return False
            sec = cli.run(
                ["info", "--format", "{{json .SecurityOptions}}"],
                timeout=_DOCKER_TIMEOUT,
            )
            if sec.error or sec.timed_out or sec.returncode != 0:
                return False
            return self._security_options_ok(sec.stdout)
        except Exception:
            return False

    @staticmethod
    def _security_options_ok(raw: bytes) -> bool:
        try:
            options = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError):
            return False
        if not isinstance(options, list):
            return False
        joined = " ".join(str(x).lower() for x in options)
        return "seccomp" in joined

    def _inspect_image(
        self, cli: Any, ref: str
    ) -> Optional[dict[str, Any]]:
        res = cli.run(
            ["image", "inspect", ref],
            timeout=_DOCKER_TIMEOUT,
            max_stdout=1024 * 1024,
        )
        if res.error or res.timed_out or res.returncode != 0:
            return None
        try:
            data = json.loads(res.stdout.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(data, list) or len(data) != 1 \
                or not isinstance(data[0], dict):
            return None
        return data[0]

    def _image_identity_ok(self, image: dict[str, Any]) -> bool:
        cfg = self._config
        if not isinstance(image, dict):
            return False
        if image.get("Id") != cfg.expected_image_id:
            return False
        if cfg.expected_image_digest:
            digests = image.get("RepoDigests")
            if not isinstance(digests, list):
                return False
            target = cfg.expected_image_digest
            if not any(
                isinstance(d, str) and (d == target or d.endswith("@" + target))
                for d in digests
            ):
                return False
        container_cfg = image.get("Config")
        if not isinstance(container_cfg, dict):
            return False
        if container_cfg.get("User") != _CONTAINER_USER:
            return False
        if container_cfg.get("WorkingDir") != _WORKDIR:
            return False
        return True

    # ------------------------------------------------------------------
    # 快照校验
    # ------------------------------------------------------------------
    def _validate_snapshot(
        self, snapshot: Any
    ) -> Optional[tuple[Path, str, list[tuple[str, Path]]]]:
        try:
            directory = Path(snapshot.directory)
            task_id = snapshot.task_id
            files = snapshot.files
            solution_path = Path(snapshot.solution_path)
        except Exception:
            return None
        if not isinstance(task_id, str) or not task_id.strip():
            return None
        if not isinstance(files, dict) or _SOLUTION_FILENAME not in files:
            return None

        lexical = os.path.abspath(str(directory))
        real = os.path.realpath(str(directory))
        if os.path.normcase(lexical) != os.path.normcase(real):
            return None
        try:
            st = os.stat(real)
        except OSError:
            return None
        if not stat.S_ISDIR(st.st_mode):
            return None
        dir_real = os.path.normcase(real)

        sl_lex = os.path.abspath(str(solution_path))
        sl_real = os.path.realpath(str(solution_path))
        if os.path.normcase(sl_lex) != os.path.normcase(sl_real):
            return None
        if os.path.normcase(sl_real) != os.path.normcase(
            os.path.join(real, _SOLUTION_FILENAME)
        ):
            return None

        seen: set[str] = set()
        entries: list[tuple[str, Path]] = []
        for name, record in files.items():
            if not isinstance(name, str) or not isinstance(record, dict):
                return None
            if name != _SOLUTION_FILENAME and not _plain_csv_name(name):
                return None
            key = name.casefold()
            if key in seen:
                return None
            seen.add(key)
            size = record.get("size_bytes")
            sha = record.get("sha256")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                return None
            if not isinstance(sha, str) or not _SHA256_HEX_RE.match(sha):
                return None
            if name == _SOLUTION_FILENAME and size > _MAX_CODE_BYTES:
                return None
            path = directory / name
            lex = os.path.abspath(str(path))
            rp = os.path.realpath(str(path))
            if os.path.normcase(lex) != os.path.normcase(rp):
                return None
            if os.path.normcase(os.path.dirname(rp)) != dir_real:
                return None
            try:
                lst = os.lstat(rp)
            except OSError:
                return None
            if not stat.S_ISREG(lst.st_mode) or stat.S_ISLNK(lst.st_mode):
                return None
            if getattr(lst, "st_nlink", 1) > 1:
                return None
            if lst.st_size != size:
                return None
            try:
                if _sha256_file(Path(rp)) != sha:
                    return None
            except OSError:
                return None
            entries.append((name, Path(rp)))
        entries.sort(key=lambda item: (item[0] != _SOLUTION_FILENAME, item[0]))
        return directory, task_id, entries

    # ------------------------------------------------------------------
    # 容器命令构造
    # ------------------------------------------------------------------
    def _build_create_args(
        self,
        name: str,
        token: str,
        entries: list[tuple[str, Path]],
        output_file: Optional[Path],
        command: list[str],
    ) -> list[str]:
        cfg = self._config
        args: list[str] = [
            "create",
            "--name", name,
            "--label", "financial-agent.managed=true",
            "--label", f"financial-agent.attempt={token}",
            "--pull=never",
            "--network", "none",
            "--read-only",
            "--user", _CONTAINER_USER,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--cpus", f"{cfg.cpu_limit:g}",
            "--memory", str(cfg.memory_bytes),
            "--memory-swap", str(cfg.memory_bytes),
            "--pids-limit", str(cfg.pids_limit),
            "--ulimit", f"fsize={cfg.max_answer_bytes}:{cfg.max_answer_bytes}",
            "--ulimit", "nofile=256:256",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={cfg.tmpfs_bytes},mode=1777",
            "--log-driver", "json-file",
            "--log-opt", f"max-size={cfg.max_log_bytes}",
            "--log-opt", "max-file=1",
            "--workdir", _WORKDIR,
            "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--env", "PYTHONUTF8=1",
            "--env", "PYTHONUNBUFFERED=1",
            "--env", "HOME=/tmp",
        ]
        for filename, path in entries:
            target = f"{_WORKDIR}/{filename}"
            args += [
                "--mount",
                f"type=bind,source={path},target={target},readonly",
            ]
        if output_file is not None:
            args += [
                "--mount",
                f"type=bind,source={output_file},"
                f"target={_WORKDIR}/{_ANSWER_FILENAME}",
            ]
        args.append(self._image_id or "")
        args += list(command)
        return args

    # ------------------------------------------------------------------
    # 容器生命周期
    # ------------------------------------------------------------------
    @staticmethod
    def _remaining(deadline: float) -> float:
        return deadline - time.monotonic()

    @staticmethod
    def _parse_inspect_payload(
        raw: bytes,
        expected_cid: Optional[str],
        name: str,
        token: str,
    ) -> tuple[str, Optional[str], Optional[dict[str, Any]]]:
        try:
            data = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError):
            return "error", None, None
        if not isinstance(data, list) or len(data) != 1 \
                or not isinstance(data[0], dict):
            return "error", None, None
        item = data[0]
        cid = item.get("Id")
        if not _is_full_container_id(cid):
            return "error", None, None
        if expected_cid is not None and cid != expected_cid:
            return "error", None, None
        if item.get("Name") != "/" + name:
            return "error", None, None
        cfg = item.get("Config")
        labels = cfg.get("Labels") if isinstance(cfg, dict) else None
        if not isinstance(labels, dict):
            return "error", None, None
        if labels.get("financial-agent.attempt") != token:
            return "error", None, None
        if labels.get("financial-agent.managed") != "true":
            return "error", None, None
        state = item.get("State")
        if not isinstance(state, dict):
            return "error", None, None
        running = state.get("Running")
        exit_code = state.get("ExitCode")
        oom = state.get("OOMKilled")
        if not isinstance(running, bool):
            return "error", None, None
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            return "error", None, None
        if not isinstance(oom, bool):
            return "error", None, None
        return "ok", cid, {
            "running": running,
            "exit_code": exit_code,
            "oom": oom,
        }

    def _inspect_container(
        self, cli: Any, cid: str, name: str, token: str
    ) -> tuple[str, Optional[dict[str, Any]]]:
        res = cli.run(
            ["inspect", cid],
            timeout=_GRACE_SECONDS,
            max_stdout=1024 * 1024,
        )
        if res.error or res.timed_out:
            return "error", None
        if res.returncode != 0:
            if _is_container_not_found(res.stderr, cid):
                return "missing", None
            return "error", None
        status, found_id, info = self._parse_inspect_payload(
            res.stdout, cid, name, token
        )
        if status != "ok" or found_id != cid:
            return "error", None
        return "ok", info

    def _inspect_by_name(
        self, cli: Any, name: str, token: str
    ) -> tuple[str, Optional[str], Optional[dict[str, Any]]]:
        res = cli.run(
            ["inspect", name],
            timeout=_GRACE_SECONDS,
            max_stdout=1024 * 1024,
        )
        if res.error or res.timed_out:
            return "error", None, None
        if res.returncode != 0:
            if _is_container_not_found(res.stderr, name):
                return "missing", None, None
            return "error", None, None
        return self._parse_inspect_payload(res.stdout, None, name, token)

    def _kill_and_confirm(
        self, cli: Any, cid: str, name: str, token: str
    ) -> bool:
        status, info = self._inspect_container(cli, cid, name, token)
        if status != "ok" or info is None:
            return False
        if not info["running"]:
            return True
        cli.run(
            ["kill", "--signal=KILL", cid],
            timeout=_GRACE_SECONDS,
        )
        end = time.monotonic() + _GRACE_SECONDS
        while time.monotonic() < end:
            status2, info2 = self._inspect_container(cli, cid, name, token)
            if status2 != "ok" or info2 is None:
                return False
            if not info2["running"]:
                return True
            time.sleep(0.05)
        return False

    def _remove_container(
        self, cli: Any, cid: str, name: str, token: str
    ) -> bool:
        status, info = self._inspect_container(cli, cid, name, token)
        if status == "missing":
            return True
        if status != "ok" or info is None:
            return False
        if info["running"]:
            if not self._kill_and_confirm(cli, cid, name, token):
                return False
        res = cli.run(
            ["rm", "-f", cid],
            timeout=_GRACE_SECONDS,
        )
        if res.error or res.timed_out:
            return False
        if res.returncode != 0:
            if not _is_container_not_found(res.stderr, cid):
                return False
        status2, _ = self._inspect_container(cli, cid, name, token)
        return status2 == "missing"

    def _cleanup_record(self, cli: Any, record: dict[str, Any]) -> bool:
        name = record["name"]
        token = record["token"]
        known_cid = record.get("cid")
        trusted_cid = known_cid if _is_full_container_id(known_cid) else None
        # 始终通过本轮预先登记的唯一名称重新核实完整身份。
        status, found_id, info = self._inspect_by_name(cli, name, token)
        if status == "missing":
            if trusted_cid is None:
                # 尚未获得可信 ID：按唯一名称确认不存在即可。
                return True
            # 名称查询 missing 但已有可信完整 ID：必须再按完整 ID 核实。
            id_status, id_info = self._inspect_container(
                cli, trusted_cid, name, token
            )
            if id_status == "missing":
                return True
            if id_status != "ok" or id_info is None:
                return False
            record["cid"] = trusted_cid
            return self._remove_container(cli, trusted_cid, name, token)
        if status != "ok" or not found_id or info is None:
            return False
        if not _is_full_container_id(found_id):
            return False
        if trusted_cid is not None and found_id != trusted_cid:
            # 已确认 ID 与按名称重新核实的 ID 不一致，拒绝操作。
            return False
        record["cid"] = found_id
        return self._remove_container(cli, found_id, name, token)

    def _run_container(
        self,
        cli: Any,
        kind: str,
        name: str,
        token: str,
        entries: list[tuple[str, Path]],
        output_file: Optional[Path],
        command: list[str],
        deadline: float,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """创建并启动单个容器；创建前登记可信清理记录，清理由调用方负责。"""
        record: dict[str, Any] = {
            "name": name, "token": token, "cid": None,
        }
        records.append(record)
        args = self._build_create_args(name, token, entries, output_file, command)
        remaining = self._remaining(deadline)
        if remaining <= 0:
            return {"kind": kind, "status": _TIMEOUT, "cid": None,
                    "timed_out": True, "out_trunc": False, "err_trunc": False}
        created = cli.run(
            args,
            timeout=max(0.001, min(remaining, _DOCKER_TIMEOUT)),
            max_stdout=4096,
            max_stderr=4096,
        )
        if created.error or created.timed_out or created.returncode != 0:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": None,
                    "timed_out": False, "out_trunc": False, "err_trunc": False}
        try:
            cid = created.stdout.decode("ascii", "strict").strip()
        except UnicodeDecodeError:
            cid = ""
        if not _is_full_container_id(cid):
            # ID 截短或格式非法：仅保留名称/标签登记，交由清理阶段按名称核实。
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": None,
                    "timed_out": False, "out_trunc": False, "err_trunc": False}

        # create 返回的 ID 仅为待确认信息；inspect 核实完整 ID、名称、
        # 管理标签与本轮 attempt 标签一致后才写入可信清理记录。
        status, info = self._inspect_container(cli, cid, name, token)
        if status != "ok" or info is None:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": None,
                    "timed_out": False, "out_trunc": False, "err_trunc": False}
        record["cid"] = cid
        if info["running"]:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                    "timed_out": False, "out_trunc": False, "err_trunc": False}

        remaining = self._remaining(deadline)
        if remaining <= 0:
            return {"kind": kind, "status": _TIMEOUT, "cid": cid,
                    "timed_out": True, "out_trunc": False, "err_trunc": False}

        attached = cli.run(
            ["start", "-a", cid],
            timeout=max(0.001, remaining),
            max_stdout=self._config.max_stream_bytes,
            max_stderr=self._config.max_stream_bytes,
        )
        out_trunc = bool(attached.stdout_truncated) and not attached.error
        err_trunc = bool(attached.stderr_truncated) and not attached.error

        if attached.timed_out:
            if not self._kill_and_confirm(cli, cid, name, token):
                return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                        "timed_out": True, "out_trunc": out_trunc,
                        "err_trunc": err_trunc}
            return {"kind": kind, "status": _TIMEOUT, "cid": cid,
                    "timed_out": True, "out_trunc": out_trunc,
                    "err_trunc": err_trunc}
        if attached.error or attached.returncode is None:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                    "timed_out": False, "out_trunc": False, "err_trunc": False}

        status2, info2 = self._inspect_container(cli, cid, name, token)
        if status2 != "ok" or info2 is None:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                    "timed_out": False, "out_trunc": out_trunc,
                    "err_trunc": err_trunc}
        if info2["running"]:
            # 附加会话已返回但容器仍在运行：必须强制终止并视为后端异常。
            if not self._kill_and_confirm(cli, cid, name, token):
                return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                        "timed_out": False, "out_trunc": out_trunc,
                        "err_trunc": err_trunc}
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                    "timed_out": False, "out_trunc": out_trunc,
                    "err_trunc": err_trunc}

        exit_code = info2["exit_code"]
        # 启动失败时容器可能从未运行（State.ExitCode=0）而 CLI 返回非零；
        # 仅当 CLI 返回码与容器退出码一致时才视为可信的执行结果。
        if attached.returncode != 0 and exit_code == 0:
            return {"kind": kind, "status": _BACKEND_ERROR, "cid": cid,
                    "timed_out": False, "out_trunc": out_trunc,
                    "err_trunc": err_trunc}
        if info2["oom"]:
            result_status = _RESOURCE_LIMIT
        elif exit_code == 0:
            result_status = _COMPLETED
        elif kind == "syntax":
            result_status = _SYNTAX_ERROR
        else:
            result_status = _RUNTIME_ERROR
        return {"kind": kind, "status": result_status, "cid": cid,
                "exit_code": exit_code, "timed_out": False,
                "out_trunc": out_trunc, "err_trunc": err_trunc}

    # ------------------------------------------------------------------
    # 输出区域与产物回收
    # ------------------------------------------------------------------
    @staticmethod
    def _prepare_output_file_permissions(path: Path) -> None:
        """仅调整本轮专用答案文件的权限，不放宽宿主机目录权限。

        优先（宿主机为 root 时）将专用文件归属到容器 UID/GID 10001:10001
        并保持 0600；否则仅对该专用文件设置 0622（宿主机所有者可读写，
        容器 UID 10001 作为 other 仅可写），所在临时目录保持 0700。
        真实 Linux 权限行为仍需后续实测确认。
        """
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0 \
                    and hasattr(os, "chown"):
                try:
                    os.chown(str(path), _CONTAINER_UID, _CONTAINER_GID)
                    os.chmod(str(path), 0o600)
                    return
                except OSError:
                    pass
            os.chmod(str(path), 0o622)
        except OSError:
            pass

    def _create_output_area(self) -> Optional[tuple[Path, str, int, int]]:
        try:
            path = Path(tempfile.mkdtemp(prefix="fa_docker_out_"))
            real = os.path.realpath(str(path))
            st = os.stat(real)
        except OSError:
            return None
        if os.path.normcase(os.path.abspath(str(path))) != os.path.normcase(real):
            shutil.rmtree(str(path), ignore_errors=True)
            return None
        if not stat.S_ISDIR(st.st_mode):
            shutil.rmtree(str(path), ignore_errors=True)
            return None
        try:
            os.chmod(str(path), 0o700)
        except OSError:
            pass
        answer = path / _ANSWER_FILENAME
        try:
            fd = os.open(
                str(answer),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_BINARY", 0),
                0o600,
            )
            os.close(fd)
        except OSError:
            shutil.rmtree(str(path), ignore_errors=True)
            return None
        self._prepare_output_file_permissions(answer)
        return path, os.path.normcase(real), st.st_dev, st.st_ino

    def _cleanup_output_area(
        self, path: Path, real: str, dev: int, ino: int
    ) -> bool:
        try:
            cur_real = os.path.realpath(str(path))
            if os.path.normcase(cur_real) != real:
                return False
            if os.path.normcase(os.path.abspath(str(path))) != real:
                return False
            st = os.lstat(str(path))
        except OSError:
            return not os.path.lexists(str(path))
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) \
                or st.st_dev != dev or st.st_ino != ino:
            return False
        try:
            shutil.rmtree(str(path))
            return True
        except OSError:
            return False

    def _read_answer(
        self, output_dir: Path, out_real: str
    ) -> tuple[str, Optional[bytes]]:
        """读取本轮输出文件；返回 (code, bytes)，code 为 OK/MISSING/OVERSIZE/INVALID。"""
        path = output_dir / _ANSWER_FILENAME
        try:
            lst = os.lstat(str(path))
        except OSError:
            return "MISSING", None
        if stat.S_ISLNK(lst.st_mode):
            return "INVALID", None
        if not stat.S_ISREG(lst.st_mode):
            return "INVALID", None
        if getattr(lst, "st_nlink", 1) > 1:
            return "INVALID", None
        lexical = os.path.abspath(str(path))
        real = os.path.realpath(str(path))
        if os.path.normcase(lexical) != os.path.normcase(real):
            return "INVALID", None
        if os.path.normcase(os.path.dirname(real)) != out_real:
            return "INVALID", None
        limit = self._config.max_answer_bytes
        if lst.st_size > limit:
            return "OVERSIZE", None
        if lst.st_size == 0:
            return "MISSING", None
        try:
            with open(str(path), "rb") as fh:
                data = fh.read(limit + 1)
        except OSError:
            return "INVALID", None
        if len(data) > limit:
            return "OVERSIZE", None
        if not data:
            return "MISSING", None
        return "OK", data

    def _deliver_answer(self, directory: Path, data: bytes) -> bool:
        directory_real = os.path.realpath(str(directory))
        if os.path.normcase(os.path.abspath(str(directory))) \
                != os.path.normcase(directory_real):
            return False
        target = directory / _ANSWER_FILENAME
        lexical = os.path.abspath(str(target))
        if os.path.lexists(str(target)):
            return False
        if os.path.normcase(os.path.dirname(lexical)) \
                != os.path.normcase(directory_real):
            return False
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = -1
        try:
            fd = os.open(str(target), flags, 0o600)
            written = 0
            while written < len(data):
                written += os.write(fd, data[written:])
            try:
                os.fsync(fd)
            except OSError:
                pass
            os.close(fd)
            fd = -1
            return True
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(str(target)):
                    os.unlink(str(target))
            except OSError:
                pass
            return False

    # ------------------------------------------------------------------
    # 结果与主入口
    # ------------------------------------------------------------------
    @staticmethod
    def _result(
        status: str,
        exit_code: Optional[int] = None,
        timed_out: bool = False,
        stdout_truncated: bool = False,
        stderr_truncated: bool = False,
    ) -> dict[str, Any]:
        return {
            "status": status,
            "exit_code": exit_code if type(exit_code) is int else None,
            "timed_out": bool(timed_out),
            "stdout_truncated": bool(stdout_truncated),
            "stderr_truncated": bool(stderr_truncated),
        }

    def run(self, snapshot: Snapshot, limits: dict[str, Any]) -> dict[str, Any]:
        if not self.available or self._cli is None or not self._image_id:
            return self._result(_BACKEND_ERROR)
        cli = self._cli
        try:
            timeout = limits.get("timeout_seconds") if isinstance(limits, dict) else None
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                    or not math.isfinite(timeout) or timeout <= 0:
                return self._result(_BACKEND_ERROR)
            deadline = time.monotonic() + float(timeout)

            # 每次运行前重新确认环境绑定、本地端点与隔离条件。
            if not self._verify_runtime_binding(cli):
                return self._result(_BACKEND_ERROR)

            validated = self._validate_snapshot(snapshot)
            if validated is None:
                return self._result(_BACKEND_ERROR)
            directory, _, entries = validated

            # 每次运行前复核本地镜像身份，避免标签被替换。
            image = self._inspect_image(cli, self._config.image_ref)
            if image is None or not self._image_identity_ok(image) \
                    or image.get("Id") != self._image_id:
                return self._result(_BACKEND_ERROR)

            # 挂载路径中不得包含会破坏 --mount 语法的字符。
            for _, path in entries:
                text = str(path)
                if "," in text or "\n" in text or "\r" in text:
                    return self._result(_BACKEND_ERROR)
        except Exception:
            return self._result(_BACKEND_ERROR)

        token = secrets.token_hex(16)
        syntax_name = f"fa-syntax-{token[:24]}"
        main_name = f"fa-run-{token[24:]}"
        records: list[dict[str, Any]] = []
        output_areas: list[tuple[Path, str, int, int]] = []
        cleanup_ok = True
        final = self._result(_BACKEND_ERROR)
        answer_state = "MISSING"
        answer_data: Optional[bytes] = None

        try:
            # 第一阶段：仅挂载只读 solution.py 做语法预检，不挂载答案文件。
            syntax_entries = [
                item for item in entries if item[0] == _SOLUTION_FILENAME
            ]
            syntax = self._run_container(
                cli, "syntax", syntax_name, token, syntax_entries, None,
                ["python", "-B", "-X", "utf8", "-c", _SYNTAX_CHECK_CODE],
                deadline, records,
            )
            if syntax["status"] != _COMPLETED:
                final = self._result(
                    syntax["status"],
                    syntax.get("exit_code"),
                    syntax.get("timed_out", False),
                    syntax.get("out_trunc", False),
                    syntax.get("err_trunc", False),
                )
            else:
                # 第二阶段：正式执行使用本轮全新的独立答案输出文件。
                out_area = self._create_output_area()
                if out_area is None:
                    final = self._result(_BACKEND_ERROR)
                else:
                    output_areas.append(out_area)
                    out_path, out_real, _, _ = out_area
                    output_file = out_path / _ANSWER_FILENAME
                    main = self._run_container(
                        cli, "main", main_name, token, entries, output_file,
                        ["python", "-B", "-X", "utf8", "solution.py"],
                        deadline, records,
                    )
                    status = main["status"]
                    if status == _COMPLETED:
                        answer_state, answer_data = self._read_answer(
                            out_path, out_real
                        )
                        exit_code = main.get("exit_code")
                        out_trunc = main.get("out_trunc", False)
                        err_trunc = main.get("err_trunc", False)
                        if answer_state == "OVERSIZE":
                            final = self._result(
                                _RESOURCE_LIMIT, exit_code, False,
                                out_trunc, err_trunc,
                            )
                        elif answer_state == "INVALID":
                            final = self._result(
                                _BACKEND_ERROR, exit_code, False,
                                out_trunc, err_trunc,
                            )
                        else:
                            final = self._result(
                                _COMPLETED, exit_code, False,
                                out_trunc, err_trunc,
                            )
                    else:
                        final = self._result(
                            status,
                            main.get("exit_code"),
                            main.get("timed_out", False),
                            main.get("out_trunc", False),
                            main.get("err_trunc", False),
                        )
        except Exception:
            final = self._result(_BACKEND_ERROR)
            answer_state = "MISSING"
            answer_data = None
        finally:
            for record in records:
                try:
                    if not self._cleanup_record(cli, record):
                        cleanup_ok = False
                except Exception:
                    cleanup_ok = False
            for area in output_areas:
                try:
                    if not self._cleanup_output_area(*area):
                        cleanup_ok = False
                except Exception:
                    cleanup_ok = False

        if not cleanup_ok:
            return self._result(
                _BACKEND_ERROR,
                final.get("exit_code"),
                final.get("timed_out", False),
                final.get("stdout_truncated", False),
                final.get("stderr_truncated", False),
            )
        if final["status"] == _COMPLETED \
                and answer_state == "OK" and answer_data is not None:
            try:
                if not self._deliver_answer(directory, answer_data):
                    return self._result(_BACKEND_ERROR, final.get("exit_code"))
            except Exception:
                return self._result(_BACKEND_ERROR, final.get("exit_code"))
        return final
