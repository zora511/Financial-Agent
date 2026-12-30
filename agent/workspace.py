"""任务工作区管理。

负责输入数据白名单校验、按题裁列、创建独立工作目录及临时资源管理。

本模块只负责任务分发阶段的访问控制与文件准备，不执行模型生成的代码，
也不构成操作系统级代码沙箱。
"""

from __future__ import annotations

import copy
import csv
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional

from .config import AgentConfig
from .task_loader import TaskLoader, is_valid_task_id


class WorkspaceError(ValueError):
    """工作区准备或路径校验失败时抛出。"""


def _is_within(path: Path, root: Path) -> bool:
    """判断规范化后的真实路径是否位于指定根目录之内。"""
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


class Workspace:
    """单题工作区，支持上下文管理器协议。

    进入上下文时完成目录创建、数据裁列与公开任务信息写入；
    临时模式在退出（含异常退出）时自动清理。
    """

    def __init__(
        self,
        manager: "WorkspaceManager",
        public_task: dict[str, Any],
        task: dict[str, Any],
        temporary: bool,
    ) -> None:
        self._manager = manager
        self._public_task = public_task
        self._task = task
        self.task_id: str = task["id"]
        self.temporary: bool = temporary
        self.directory: Optional[Path] = None
        self._input_sources: list[dict[str, Any]] = []
        self.public_task: Optional[dict[str, Any]] = None
        # 活动状态与运行代号：仅在成功准备后置为活动，退出（含异常）时关闭。
        self._active: bool = False
        self._run_id: int = 0
        # 关闭回调：用于工具侧在工作区关闭时主动释放关联缓存等资源。
        self._close_callbacks: list[Any] = []

    def __enter__(self) -> "Workspace":
        try:
            self._prepare()
        except BaseException:
            self._active = False
            self._remove_directory()
            raise
        self._active = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._active = False
        callbacks = self._close_callbacks
        self._close_callbacks = []
        for callback in callbacks:
            try:
                callback()
            except Exception:
                pass
        if self.temporary:
            self._remove_directory()
        return False

    @property
    def active(self) -> bool:
        """工作区是否处于活动状态（成功准备且尚未退出）。"""
        return self._active

    @property
    def run_id(self) -> int:
        """当前运行代号；每次进入（准备）递增，用于隔离旧工具实例的权限。"""
        return self._run_id

    def register_close_callback(self, callback: Any) -> None:
        """注册工作区关闭回调，用于在工作区退出时主动释放关联资源。"""
        self._close_callbacks.append(callback)

    def _prepare(self) -> None:
        self._run_id += 1
        prepared = [
            self._manager._prepare_input(item) for item in self._task["inputs"]
        ]
        self._manager._check_filename_conflicts(prepared)

        self.directory = self._manager._create_run_directory(
            self.task_id, self.temporary
        )
        for entry in prepared:
            self._manager._write_sliced_csv(
                entry["source"], entry["columns"], self.directory
            )
        visible = self._manager._build_visible_task(self._public_task)
        self._manager._write_public_task(visible, self.directory)

        self._input_sources = prepared
        self.public_task = visible

    def _remove_directory(self) -> None:
        if self.directory is not None and self.directory.exists():
            shutil.rmtree(self.directory)

    @property
    def input_sources(self) -> list[dict[str, Any]]:
        """可信控制端记录：每个输入文件的真实来源与允许列。"""
        return copy.deepcopy(self._input_sources)

    @property
    def input_filenames(self) -> list[str]:
        """工作区内实际投放的输入文件名。"""
        return [entry["filename"] for entry in self._input_sources]

    def __repr__(self) -> str:
        return self.__str__()

    def __str__(self) -> str:
        if self.directory is None:
            state = "未准备"
        else:
            state = "目录={}, 输入={}".format(
                self.directory.name, self.input_filenames
            )
        return "Workspace({}, temporary={}, {})".format(
            self.task_id, self.temporary, state
        )


class WorkspaceManager:
    """负责单题输入的白名单校验、裁列与独立工作目录创建。

    通过可信的 TaskLoader 读取原始题库中的真实任务定义，作为唯一的数据
    授权来源；调用方传入的 public_task 仅用于定位题号，实际投放内容以
    可信任务定义为准。
    """

    def __init__(
        self, config: AgentConfig, loader: Optional[TaskLoader] = None
    ) -> None:
        self._config = config
        self._project_root: Path = config.project_root
        self._data_roots: tuple[Path, ...] = tuple(config.data_roots)
        self._loader: TaskLoader = loader if loader is not None else TaskLoader(config)

    def prepare(
        self, public_task: dict[str, Any], temporary: bool = True
    ) -> Workspace:
        """返回单题工作区上下文。

        参数 public_task 为 TaskLoader.build_public_task 的结果。
        根据题号从可信题库获取真实任务定义并校验传入对象，仅投放可信
        定义中声明的数据授权。temporary=True 时使用临时目录并在退出后
        自动清理；temporary=False 时在实验输出根目录下创建持久目录。
        """
        task_id = self._extract_claimed_task_id(public_task)
        trusted = self._loader.build_public_task(task_id)
        self._validate_claimed(public_task, trusted, task_id)
        return Workspace(self, trusted, trusted["task"], temporary)

    # ------------------------------------------------------------------
    # 校验与解析
    # ------------------------------------------------------------------
    def _extract_claimed_task_id(self, public_task: Any) -> str:
        if not isinstance(public_task, dict):
            raise WorkspaceError("public_task 必须是字典")
        task = public_task.get("task")
        if not isinstance(task, dict):
            raise WorkspaceError("public_task 缺少 'task' 对象")
        task_id = task.get("id")
        if not is_valid_task_id(task_id):
            raise WorkspaceError(f"非法或伪造题号: {task_id!r}")
        return task_id

    def _validate_claimed(
        self,
        public_task: dict[str, Any],
        trusted: dict[str, Any],
        task_id: str,
    ) -> None:
        """校验调用方传入对象与可信任务定义一致，拒绝任何篡改。"""
        claimed_version = public_task.get("version")
        if claimed_version != trusted["version"]:
            raise WorkspaceError(
                f"任务版本不一致: {claimed_version!r} != {trusted['version']!r}"
            )

        claimed_task = public_task.get("task")
        claimed_inputs = claimed_task.get("inputs")
        trusted_inputs = trusted["task"]["inputs"]
        if not isinstance(claimed_inputs, list) \
                or len(claimed_inputs) != len(trusted_inputs):
            raise WorkspaceError(f"{task_id} 的输入文件数量与可信题库不一致")

        for index, (claimed, expected) in enumerate(
            zip(claimed_inputs, trusted_inputs)
        ):
            if not isinstance(claimed, dict):
                raise WorkspaceError(f"{task_id} 的输入项[{index}] 必须是对象")
            if claimed.get("path") != expected["path"]:
                raise WorkspaceError(
                    f"{task_id} 的输入文件路径被修改: "
                    f"{claimed.get('path')!r} != {expected['path']!r}"
                )
            if claimed.get("columns") != expected["columns"]:
                raise WorkspaceError(
                    f"{task_id} 的输入字段被修改: {expected['path']!r}"
                )

    def _prepare_input(self, item: Any) -> dict[str, Any]:
        if not isinstance(item, dict):
            raise WorkspaceError("输入项必须是对象")
        path_value = item.get("path")
        columns = item.get("columns")
        if not isinstance(path_value, str):
            raise WorkspaceError("输入项缺少合法 path")
        if not isinstance(columns, list) or not columns:
            raise WorkspaceError(f"输入 {path_value!r} 缺少合法 columns")
        for column in columns:
            if not isinstance(column, str) or not column.strip():
                raise WorkspaceError(f"输入 {path_value!r} 含非法列名: {column!r}")

        source = self._resolve_input_path(path_value)
        return {
            "path": path_value,
            "source": source,
            "filename": source.name,
            "columns": list(columns),
        }

    def _resolve_input_path(self, rel_path: str) -> Path:
        if not isinstance(rel_path, str) or not rel_path:
            raise WorkspaceError("输入路径必须是非空字符串")
        if "\x00" in rel_path:
            raise WorkspaceError("输入路径包含非法字符")

        path = Path(rel_path)
        if path.is_absolute() or path.drive or path.root:
            raise WorkspaceError(f"不允许绝对路径: {rel_path!r}")
        if ".." in path.parts:
            raise WorkspaceError(f"不允许目录穿越: {rel_path!r}")
        if path.suffix.lower() != ".csv":
            raise WorkspaceError(f"只允许 CSV 输入文件: {rel_path!r}")

        candidate = self._project_root / path
        real = candidate.resolve()
        for root in self._data_roots:
            if _is_within(real, root):
                if not real.is_file():
                    raise WorkspaceError(f"输入文件不存在: {rel_path!r}")
                return real
        raise WorkspaceError(f"输入路径不在允许的数据目录内: {rel_path!r}")

    def _check_filename_conflicts(
        self, prepared: list[dict[str, Any]]
    ) -> None:
        seen: dict[str, str] = {}
        for entry in prepared:
            name = entry["filename"]
            key = name.casefold()
            if key in seen:
                raise WorkspaceError(
                    f"输出文件名冲突（大小写不敏感）: "
                    f"{seen[key]!r} 与 {name!r}"
                )
            seen[key] = name

    # ------------------------------------------------------------------
    # 目录与文件准备
    # ------------------------------------------------------------------
    def _create_run_directory(
        self, task_id: str, temporary: bool
    ) -> Path:
        if temporary:
            base = self._config.external_workspace_root or Path(
                tempfile.gettempdir()
            )
            base.mkdir(parents=True, exist_ok=True)
            return Path(tempfile.mkdtemp(prefix=f"{task_id}_", dir=str(base)))

        task_dir = self._config.experiments_root / task_id
        task_dir.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="run_", dir=str(task_dir)))

    def _resolve_columns(
        self, header: list[str], columns: list[str], filename: str
    ) -> list[int]:
        if not header:
            raise WorkspaceError(f"CSV 表头为空: {filename}")
        index_by_name: dict[str, int] = {}
        for index, name in enumerate(header):
            if name in index_by_name:
                raise WorkspaceError(
                    f"CSV 表头存在重复列名: {filename}: {name!r}"
                )
            index_by_name[name] = index

        indices: list[int] = []
        for column in columns:
            if column not in index_by_name:
                raise WorkspaceError(
                    f"CSV 缺少指定字段: {filename}: {column!r}"
                )
            indices.append(index_by_name[column])
        return indices

    def _write_sliced_csv(
        self, source: Path, columns: list[str], dest_dir: Path
    ) -> None:
        dest = dest_dir / source.name
        with open(source, "r", encoding="utf-8-sig", newline="") as fin:
            reader = csv.reader(fin, strict=True)
            try:
                header = next(reader)
            except StopIteration:
                raise WorkspaceError(f"CSV 为空或缺少表头: {source.name}")
            except csv.Error as exc:
                raise WorkspaceError(
                    f"CSV 解析失败: {source.name} 第 {reader.line_num} 行: {exc}"
                )

            indices = self._resolve_columns(header, columns, source.name)

            with open(dest, "w", encoding="utf-8", newline="") as fout:
                writer = csv.writer(fout, lineterminator="\n")
                writer.writerow([header[i] for i in indices])
                try:
                    for row_number, row in enumerate(reader, start=2):
                        if len(row) != len(header):
                            raise WorkspaceError(
                                f"CSV 数据行结构错误: {source.name} "
                                f"第 {row_number} 行字段数 {len(row)} "
                                f"与表头 {len(header)} 不一致"
                            )
                        writer.writerow([row[i] for i in indices])
                except csv.Error as exc:
                    raise WorkspaceError(
                        f"CSV 解析失败: {source.name} 第 {reader.line_num} 行: {exc}"
                    )

    def _build_visible_task(
        self, public_task: dict[str, Any]
    ) -> dict[str, Any]:
        visible = copy.deepcopy(public_task)
        for item in visible["task"]["inputs"]:
            item["path"] = Path(item["path"]).name
        return visible

    def _write_public_task(
        self, visible: dict[str, Any], dest_dir: Path
    ) -> None:
        path = dest_dir / "task.json"
        with open(path, "w", encoding="utf-8", newline="\n") as fout:
            json.dump(visible, fout, ensure_ascii=False, indent=2)
