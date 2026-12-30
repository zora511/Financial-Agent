"""项目基础配置。

提供 Agent 运行所需的路径与参数。支持依据本模块位置自动识别项目根目录，
也支持显式传入项目根目录或各路径，便于测试与迁移。

本模块在导入时仅做路径归一化，不创建目录、不写文件、不读取数据内容。
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# 允许读取的数据根目录（相对项目根目录，仅这两个子目录）。
_DEFAULT_DATA_SUBDIRS: tuple[str, ...] = ("data/processed", "data/stimulated")

# 公开题库默认相对路径。
_DEFAULT_TASKS_RELATIVE: str = "benchmark/tasks_50.json"

# 实验输出目录默认相对路径。
_DEFAULT_EXPERIMENTS_RELATIVE: str = "experiments"


def _default_project_root() -> Path:
    """依据本模块文件位置识别项目根目录（agent 目录的上一级）。"""
    return Path(__file__).resolve().parent.parent


def _normalize_path(value: Optional[Path], root: Path) -> Optional[Path]:
    """将相对路径基于 root 解析为绝对路径，None 原样返回。"""
    if value is None:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = root / path
    return path.resolve()


def _ensure_not_redirected(path: Path) -> None:
    """确保 path 不是符号链接或 Windows 目录联接（junction）。

    通过比较不解析链接的绝对路径与解析链接后的真实路径判断：若二者不一致，
    说明路径链中存在符号链接或目录联接，可能把数据授权范围扩大到预期目录之外。
    """
    if not path.exists():
        return
    lexical = os.path.abspath(path)
    real = os.path.realpath(path)
    if os.path.normcase(lexical) != os.path.normcase(real):
        raise ValueError(
            f"数据目录不可通过符号链接或目录联接重定向: {path}"
        )


def _validate_limits(config: "AgentConfig") -> None:
    """校验运行参数取值是否合理。"""
    if isinstance(config.max_model_calls, bool) or not isinstance(config.max_model_calls, int) \
            or config.max_model_calls <= 0:
        raise ValueError(
            f"max_model_calls 必须为正整数，实际为 {config.max_model_calls!r}"
        )
    if isinstance(config.max_repair_attempts, bool) or not isinstance(config.max_repair_attempts, int) \
            or config.max_repair_attempts < 0:
        raise ValueError(
            f"max_repair_attempts 必须为非负整数，实际为 {config.max_repair_attempts!r}"
        )
    if isinstance(config.code_execution_timeout, bool) \
            or not isinstance(config.code_execution_timeout, (int, float)) \
            or not math.isfinite(config.code_execution_timeout) \
            or config.code_execution_timeout <= 0:
        raise ValueError(
            f"code_execution_timeout 必须为有限正数，实际为 {config.code_execution_timeout!r}"
        )


@dataclass
class AgentConfig:
    """Agent 基础配置。

    属性：
        project_root: 项目根目录；为 None 时按本模块位置自动识别。
        tasks_file: 公开题库 JSON 路径；为 None 时使用默认路径。
        data_roots: 允许读取的数据根目录（固定为 processed 与 stimulated，不可覆盖）。
        experiments_root: 实验输出根目录；为 None 时使用默认路径。
        external_workspace_root: 可选外部工作目录根，便于测试时隔离项目。
        max_model_calls: 单题最多调用模型次数。
        max_repair_attempts: 单题最多修复次数。
        code_execution_timeout: 单次代码执行超时（秒）。
    """

    project_root: Optional[Path] = None
    tasks_file: Optional[Path] = None
    experiments_root: Optional[Path] = None
    external_workspace_root: Optional[Path] = None

    max_model_calls: int = 12
    max_repair_attempts: int = 3
    code_execution_timeout: float = 120.0

    # 数据根目录固定为项目根目录下的 processed 与 stimulated，不可外部覆盖。
    data_roots: tuple[Path, ...] = field(init=False)

    def __post_init__(self) -> None:
        root = _default_project_root() if self.project_root is None \
            else Path(self.project_root).resolve()
        self.project_root = root

        if self.tasks_file is None:
            self.tasks_file = (root / _DEFAULT_TASKS_RELATIVE).resolve()
        else:
            self.tasks_file = _normalize_path(self.tasks_file, root)

        self._check_data_dirs(root)
        self.data_roots = tuple(
            (root / subdir).resolve() for subdir in _DEFAULT_DATA_SUBDIRS
        )

        if self.experiments_root is None:
            self.experiments_root = (root / _DEFAULT_EXPERIMENTS_RELATIVE).resolve()
        else:
            self.experiments_root = _normalize_path(self.experiments_root, root)

        self.external_workspace_root = _normalize_path(
            self.external_workspace_root, root
        )

        _validate_limits(self)

    @staticmethod
    def _check_data_dirs(root: Path) -> None:
        """检查 data 目录及两个授权数据目录不是符号链接或目录联接。"""
        _ensure_not_redirected(root / "data")
        for subdir in _DEFAULT_DATA_SUBDIRS:
            _ensure_not_redirected(root / subdir)
