"""公开题库读取与校验。

负责读取 benchmark 下的 JSON 题库，校验顶层结构、任务字段与输入定义，
并提供按题号、按模块获取任务及构建单题公开信息的能力。
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Optional

from .config import AgentConfig

# 题号规范：大写 Q 加三位 ASCII 数字。
_TASK_ID_PATTERN = re.compile(r"Q[0-9]{3}")


def is_valid_task_id(value: Any) -> bool:
    """判断题号是否严格符合规范（整串为大写 Q 加三位 ASCII 数字）。"""
    return isinstance(value, str) and _TASK_ID_PATTERN.fullmatch(value) is not None


class TaskBankError(ValueError):
    """题库结构或字段不符合预期时抛出。"""


class TaskNotFoundError(KeyError):
    """题号不存在时抛出。"""


# 题库顶层必须包含的字段。
_REQUIRED_TOP_FIELDS: tuple[str, ...] = (
    "version",
    "count",
    "delivery",
    "rules",
    "tasks",
    "numeric_policy",
)

# 每道题必须包含的字段。
_REQUIRED_TASK_FIELDS: tuple[str, ...] = (
    "id",
    "module",
    "title",
    "task",
    "inputs",
    "scope",
    "method_requirements",
    "verification",
    "outputs",
    "answer_schema",
)


def _decode_json_bytes(data: bytes) -> str:
    """将字节内容解码为文本，兼容 UTF-8 与 UTF-8 BOM。"""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TaskBankError(f"题库文件不是有效的 UTF-8 编码: {exc}") from exc


def _object_no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """构造 JSON 对象，遇到重复键时直接报错而非静默覆盖。"""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TaskBankError(f"JSON 对象包含重复键: {key!r}")
        result[key] = value
    return result


class TaskLoader:
    """读取并校验公开题库，按需提供任务与公开信息。"""

    def __init__(self, config: AgentConfig) -> None:
        self._config = config
        self._raw: dict[str, Any] = self._load(config.tasks_file)
        self._validate_top(self._raw)
        self._tasks: list[dict[str, Any]] = self._validate_tasks(
            self._raw["tasks"]
        )
        self._tasks_by_id: dict[str, dict[str, Any]] = {
            task["id"]: task for task in self._tasks
        }

    # ------------------------------------------------------------------
    # 加载与校验
    # ------------------------------------------------------------------
    def _load(self, path: Path) -> dict[str, Any]:
        if not path.is_file():
            raise TaskBankError(f"题库文件不存在: {path}")
        text = _decode_json_bytes(path.read_bytes())
        try:
            obj = json.loads(text, object_pairs_hook=_object_no_duplicate_keys)
        except TaskBankError:
            raise
        except json.JSONDecodeError as exc:
            raise TaskBankError(f"题库 JSON 格式错误: {exc}") from exc
        if not isinstance(obj, dict):
            raise TaskBankError("题库顶层必须是 JSON 对象")
        return obj

    def _validate_top(self, raw: dict[str, Any]) -> None:
        missing = [field for field in _REQUIRED_TOP_FIELDS if field not in raw]
        if missing:
            raise TaskBankError(f"题库顶层缺少字段: {missing}")

        if not isinstance(raw["version"], str) or not raw["version"].strip():
            raise TaskBankError("version 必须是非空字符串")
        if isinstance(raw["count"], bool) or not isinstance(raw["count"], int):
            raise TaskBankError("count 必须是整数")
        if not isinstance(raw["tasks"], list):
            raise TaskBankError("tasks 必须是数组")
        if not isinstance(raw["delivery"], dict):
            raise TaskBankError("delivery 必须是对象")
        if not isinstance(raw["rules"], list) \
                or not all(isinstance(rule, str) for rule in raw["rules"]):
            raise TaskBankError("rules 必须是字符串数组")
        if not isinstance(raw["numeric_policy"], dict):
            raise TaskBankError("numeric_policy 必须是对象")
        if raw["count"] != len(raw["tasks"]):
            raise TaskBankError(
                f"count({raw['count']}) 与 tasks 数量({len(raw['tasks'])}) 不一致"
            )

    def _validate_tasks(self, tasks: list[Any]) -> list[dict[str, Any]]:
        seen_ids: set[str] = set()
        validated: list[dict[str, Any]] = []
        for index, task in enumerate(tasks):
            if not isinstance(task, dict):
                raise TaskBankError(f"tasks[{index}] 必须是对象")
            self._validate_task(task, index)
            task_id = task["id"]
            if task_id in seen_ids:
                raise TaskBankError(f"题号重复: {task_id!r}")
            seen_ids.add(task_id)
            validated.append(task)
        return validated

    def _validate_task(self, task: dict[str, Any], index: int) -> None:
        missing = [
            field for field in _REQUIRED_TASK_FIELDS if field not in task
        ]
        if missing:
            raise TaskBankError(f"tasks[{index}] 缺少字段: {missing}")

        task_id = task["id"]
        if not is_valid_task_id(task_id):
            raise TaskBankError(
                f"tasks[{index}] 的 id 不符合规范（应为大写Q+三位ASCII数字）: {task_id!r}"
            )

        for field in ("module", "title", "task", "scope"):
            value = task[field]
            if not isinstance(value, str) or not value.strip():
                raise TaskBankError(
                    f"{task_id} 的 {field} 必须是非空字符串（不得为空白）"
                )

        for field in ("method_requirements", "verification"):
            value = task[field]
            if not isinstance(value, list) or not value:
                raise TaskBankError(f"{task_id} 的 {field} 必须是非空字符串数组")
            if not all(isinstance(item, str) and item.strip() for item in value):
                raise TaskBankError(
                    f"{task_id} 的 {field} 的元素不得为空或仅含空白字符"
                )

        self._validate_outputs(task["outputs"], task_id)
        self._validate_answer_schema(task["answer_schema"], task_id)
        self._validate_inputs(task["inputs"], task_id)

    def _validate_outputs(self, outputs: Any, task_id: str) -> None:
        if not isinstance(outputs, list) or not outputs:
            raise TaskBankError(f"{task_id} 的 outputs 必须是非空数组")
        for index, item in enumerate(outputs):
            if not isinstance(item, dict) or not item:
                raise TaskBankError(f"{task_id} 的 outputs[{index}] 必须是非空对象")
            if not isinstance(item.get("id"), str) or not item["id"].strip():
                raise TaskBankError(f"{task_id} 的 outputs[{index}] 缺少合法 id")
            if not isinstance(item.get("path"), str) or not item["path"].strip():
                raise TaskBankError(f"{task_id} 的 outputs[{index}] 缺少合法 path")

    def _validate_answer_schema(self, schema: Any, task_id: str) -> None:
        if not isinstance(schema, dict) or not schema:
            raise TaskBankError(f"{task_id} 的 answer_schema 必须是非空对象")
        if schema.get("type") != "object":
            raise TaskBankError(f"{task_id} 的 answer_schema.type 必须为 'object'")
        properties = schema.get("properties")
        if not isinstance(properties, dict) or not properties:
            raise TaskBankError(f"{task_id} 的 answer_schema 缺少非空 properties")
        question_id = properties.get("question_id")
        if not isinstance(question_id, dict) or question_id.get("const") != task_id:
            raise TaskBankError(
                f"{task_id} 的 answer_schema.question_id 与实际题号不一致"
            )

    def _validate_inputs(self, inputs: Any, task_id: str) -> None:
        if not isinstance(inputs, list) or not inputs:
            raise TaskBankError(f"{task_id} 的 inputs 必须是非空数组")
        for index, item in enumerate(inputs):
            if not isinstance(item, dict):
                raise TaskBankError(f"{task_id} 的 inputs[{index}] 必须是对象")
            if "path" not in item:
                raise TaskBankError(f"{task_id} 的 inputs[{index}] 缺少 path")
            if "columns" not in item:
                raise TaskBankError(f"{task_id} 的 inputs[{index}] 缺少 columns")

            path = item["path"]
            if not isinstance(path, str) or not path.strip():
                raise TaskBankError(
                    f"{task_id} 的 inputs[{index}].path 必须是非空字符串"
                )

            columns = item["columns"]
            if not isinstance(columns, list) or not columns:
                raise TaskBankError(
                    f"{task_id} 的 inputs[{index}].columns 必须是非空数组"
                )
            for column in columns:
                if not isinstance(column, str) or not column.strip():
                    raise TaskBankError(
                        f"{task_id} 的 inputs[{index}].columns 含非法列名: {column!r}"
                    )
            if len(set(columns)) != len(columns):
                raise TaskBankError(
                    f"{task_id} 的 inputs[{index}].columns 存在重复列名"
                )

    # ------------------------------------------------------------------
    # 查询接口
    # ------------------------------------------------------------------
    @property
    def version(self) -> str:
        """题库版本号。"""
        return self._raw["version"]

    @property
    def count(self) -> int:
        """题库声明的题目总数。"""
        return self._raw["count"]

    def get_task_ids(self) -> list[str]:
        """返回题库中全部真实题号（按题库出现顺序）。"""
        return [task["id"] for task in self._tasks]

    def get_modules(self) -> list[str]:
        """返回题库中出现的全部模块（按首次出现顺序去重）。"""
        modules: list[str] = []
        for task in self._tasks:
            if task["module"] not in modules:
                modules.append(task["module"])
        return modules

    def get_task(self, task_id: str) -> dict[str, Any]:
        """按题号返回单题任务。

        返回对象为深拷贝，调用方修改不会破坏已加载题库。
        """
        task = self._tasks_by_id.get(task_id)
        if task is None:
            raise TaskNotFoundError(f"题号不存在: {task_id!r}")
        return copy.deepcopy(task)

    def get_tasks_by_module(self, module: str) -> list[dict[str, Any]]:
        """按模块返回该模块全部任务（深拷贝）。"""
        return [
            copy.deepcopy(task)
            for task in self._tasks
            if task["module"] == module
        ]

    def build_public_task(self, task_id: str) -> dict[str, Any]:
        """构建单题公开任务信息。

        返回内容仅包含：题库版本、当前题目的完整公开字段、delivery、
        rules 与 numeric_policy。不包含其他题目的题面、历史结果、私有
        评分规则或标准答案。返回对象为深拷贝。
        """
        task = self._tasks_by_id.get(task_id)
        if task is None:
            raise TaskNotFoundError(f"题号不存在: {task_id!r}")
        return {
            "version": self._raw["version"],
            "task": copy.deepcopy(task),
            "delivery": copy.deepcopy(self._raw["delivery"]),
            "rules": copy.deepcopy(self._raw["rules"]),
            "numeric_policy": copy.deepcopy(self._raw["numeric_policy"]),
        }
