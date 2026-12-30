"""任务6A：独立答卷结构与交付规范核验器。

AnswerValidator 接收 5B 产生的内存字节产物（solution.py、answer.json、
checks.md）与当前公开任务（ws.public_task），执行可确定的结构与交付规范
核验。本模块不运行候选代码、不访问网络、不读取工作区其他文件、不访问
标准答案或评分程序；VALIDATION_PASSED 仅表示结构与交付规范通过，不代表
金融结果正确、方法正确、评分通过或两项核验真实成立。
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import math
import re
from typing import Any, Optional

import jsonschema
from jsonschema import Draft202012Validator

__all__ = ["AnswerValidator", "JSONSCHEMA_VERSION"]

JSONSCHEMA_VERSION = getattr(jsonschema, "__version__", "unknown")

REQUIRED_ARTIFACTS: tuple[str, ...] = ("solution.py", "answer.json", "checks.md")
MAX_ANSWER_BYTES = 4 * 1024 * 1024
MAX_SOLUTION_BYTES = 256 * 1024
# 与 5B finish 协议兼容：checks 最多 30000 字符，UTF-8 最多 4 字节/字符。
MAX_CHECKS_BYTES = 30000 * 4
MAX_ERRORS = 50
MAX_WARNINGS = 50
MAX_SCHEMA_ERRORS_ENUMERATED = 1000
MAX_MESSAGE_CHARS = 300
MAX_PATH_CHARS = 300
MAX_JSON_DEPTH = 100
MAX_INT_DIGITS = 1000
MAX_DERIVED_KEY_PRODUCT = 1000

_SUPPORTED_SCHEMA = "https://json-schema.org/draft/2020-12/schema"
_FORBIDDEN_SCHEMA_KEYS = frozenset({
    "$ref", "$dynamicRef", "$recursiveRef", "$id", "$anchor", "$dynamicAnchor",
})
_ALLOWED_LAYOUTS = frozenset({"keyed", "single", "set", "ranked"})
# 控制端内部异常码：命中后顶层状态必须为 VALIDATION_ERROR，不得归为候选结构错误。
_CONTROL_ERROR_CODES = frozenset({
    "VALIDATION_ERROR", "INTERNAL_ERROR", "INTERNAL_CONSISTENCY_ERROR",
})

_STATUS_NOTE = (
    "VALIDATION_PASSED 仅表示本阶段可确定的结构与交付规范检查通过，"
    "不代表金融答案正确、评分通过、方法正确、实际复现成功或两项核验真实成立。"
)
_NUMERIC_POLICY_NOTE = (
    "整数字段按 JSON Schema 2020-12 接受整数值（包括无小数部分的浮点表示，"
    "如 2015.0）；bool 不接受为整数或数值；不自动补零、不将字符串数字转为数字、"
    "不自动纠正或重排答案。"
)

_OBSERVATION_VALUES = frozenset({"缺少输入", "不可估", "执行失败"})


# ---------------------------------------------------------------------------
# 报告辅助
# ---------------------------------------------------------------------------
def _safe_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        value = str(value)
    text = "".join(
        ch if ch >= " " and ch != "\x7f" else " "
        for ch in value
    )
    text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _pointer(parts: list[Any]) -> str:
    if not parts:
        return "/"
    segments: list[str] = []
    for part in parts:
        text = str(part).replace("~", "~0").replace("/", "~1")
        text = _safe_text(text, 80)
        segments.append(text)
    pointer = "/" + "/".join(segments)
    if len(pointer) > MAX_PATH_CHARS:
        pointer = pointer[: MAX_PATH_CHARS - 1] + "…"
    return pointer


class _Collector:
    def __init__(self) -> None:
        self.errors: list[dict[str, str]] = []
        self.warnings: list[dict[str, str]] = []
        self.error_total = 0
        self.warning_total = 0
        self.internal_failure = False

    def add_error(
        self, code: str, artifact: str, path: str, message: str
    ) -> None:
        self.error_total += 1
        if code in _CONTROL_ERROR_CODES:
            self.internal_failure = True
        if len(self.errors) >= MAX_ERRORS:
            return
        self.errors.append(self._record(code, artifact, path, message))

    def add_warning(
        self, code: str, artifact: str, path: str, message: str
    ) -> None:
        self.warning_total += 1
        if len(self.warnings) >= MAX_WARNINGS:
            return
        self.warnings.append(self._record(code, artifact, path, message))

    @staticmethod
    def _record(
        code: str, artifact: str, path: str, message: str
    ) -> dict[str, str]:
        return {
            "code": _safe_text(code, 64),
            "artifact": _safe_text(artifact, 40),
            "path": _safe_text(path, MAX_PATH_CHARS),
            "message": _safe_text(message, MAX_MESSAGE_CHARS),
        }

    @property
    def errors_truncated(self) -> bool:
        return self.error_total > len(self.errors)

    @property
    def warnings_truncated(self) -> bool:
        return self.warning_total > len(self.warnings)


class _PublicTaskError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _AnswerJSONError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _empty_checks() -> dict[str, Any]:
    return {
        "artifacts": "not_checked",
        "solution_py": "not_checked",
        "answer_json": "not_checked",
        "schema": "not_checked",
        "layouts": "not_checked",
        "checks_md": "not_checked",
        "needs_human_review": False,
    }


def _build_report(
    task_id: Optional[str],
    status: str,
    collector: _Collector,
    checks: dict[str, Any],
    summary_extra: dict[str, Any],
    needs_review: list[str],
) -> dict[str, Any]:
    review_codes = list(needs_review)
    for warning in collector.warnings:
        code = warning["code"]
        if code.endswith("_NEEDS_REVIEW") or code.startswith("CHECKS_"):
            review_codes.append(code)
    review_codes = list(dict.fromkeys(review_codes))
    checks["needs_human_review"] = bool(review_codes) or bool(collector.warnings)
    enumeration_complete = bool(
        summary_extra.get("error_enumeration_complete", True)
    )
    summary = {
        "error_count": collector.error_total,
        "errors_returned": len(collector.errors),
        "warning_count": collector.warning_total,
        "warnings_returned": len(collector.warnings),
        "errors_truncated": collector.errors_truncated,
        "warnings_truncated": collector.warnings_truncated,
        "error_enumeration_complete": enumeration_complete,
        "error_count_scope": (
            "exact" if enumeration_complete else "confirmed_lower_bound"
        ),
        "schema_errors_confirmed": summary_extra.get("schema_errors_confirmed", 0),
        "table_count": 0,
        "answer_table_count": 0,
        "tables_validated": 0,
        "record_count": 0,
        "layout_counts": {},
        "check_results": dict(checks),
        "needs_human_review": review_codes,
        "note": _STATUS_NOTE,
        "numeric_policy_note": _NUMERIC_POLICY_NOTE,
    }
    summary.update(summary_extra)
    return {
        "task_id": task_id,
        "status": status,
        "ok": status == "VALIDATION_PASSED",
        "errors": list(collector.errors),
        "warnings": list(collector.warnings),
        "checks": dict(checks),
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# 公开任务与 Schema 准备（只读副本，不修改传入对象）
# ---------------------------------------------------------------------------
def _reject_remote_refs(schema: Any) -> None:
    def walk(node: Any, depth: int, active: set[int]) -> None:
        if depth > 200:
            raise _PublicTaskError("INVALID_SCHEMA", "公开 Schema 嵌套过深")
        if isinstance(node, (dict, list)):
            node_id = id(node)
            if node_id in active:
                raise _PublicTaskError(
                    "INVALID_SCHEMA", "公开 Schema 包含循环引用"
                )
            active.add(node_id)
            try:
                if isinstance(node, dict):
                    for key, value in node.items():
                        if key in _FORBIDDEN_SCHEMA_KEYS:
                            raise _PublicTaskError(
                                "REMOTE_SCHEMA_REFERENCE",
                                "公开 Schema 包含未允许的引用关键字，拒绝解析远程引用",
                            )
                        if key == "$schema" and value != _SUPPORTED_SCHEMA:
                            raise _PublicTaskError(
                                "INVALID_SCHEMA",
                                "公开 Schema 的 $schema 不是受支持版本",
                            )
                        walk(value, depth + 1, active)
                else:
                    for item in node:
                        walk(item, depth + 1, active)
            finally:
                active.discard(node_id)

    walk(schema, 0, set())


def _strip_table_unique_items(schema: dict[str, Any]) -> None:
    """大对象数组的唯一性由自定义布局检查完成，避免 jsonschema 平方级比较。"""
    tables_schema = schema.get("properties", {}).get("tables")
    if not isinstance(tables_schema, dict):
        return
    table_props = tables_schema.get("properties")
    if not isinstance(table_props, dict):
        return
    for table_schema in table_props.values():
        if isinstance(table_schema, dict):
            table_schema.pop("uniqueItems", None)


def _tighten_anchored_patterns(node: Any) -> None:
    """内部校验副本中，仅将显式 ^...$ 的 pattern 收紧为完整字符串匹配。

    普通未锚定正则保持 JSON Schema 原有子串匹配语义；不修改公开 Schema
    原对象或提交值，也不对答案做 strip/rstrip 等自动修正。
    """
    if isinstance(node, dict):
        pattern = node.get("pattern")
        if isinstance(pattern, str) and len(pattern) >= 2 \
                and pattern.startswith("^") and pattern.endswith("$") \
                and not pattern.endswith("\\$"):
            inner = pattern[1:-1]
            node["pattern"] = r"\A(?:" + inner + r")\Z"
        for value in node.values():
            _tighten_anchored_patterns(value)
    elif isinstance(node, list):
        for item in node:
            _tighten_anchored_patterns(item)


def _has_schema_type(schema: dict[str, Any], expected: str) -> bool:
    type_value = schema.get("type")
    if type_value == expected:
        return True
    return isinstance(type_value, list) and expected in type_value


def _require_contract(condition: bool, message: str) -> None:
    if not condition:
        raise _PublicTaskError("INVALID_PUBLIC_TASK_CONTRACT", message)


def _key_schema_is_verifiable(prop_schema: Any) -> bool:
    if not isinstance(prop_schema, dict):
        return False
    if "enum" in prop_schema or "const" in prop_schema:
        return True
    type_value = prop_schema.get("type")
    scalar_types = {"string", "integer", "number", "boolean"}
    if isinstance(type_value, str):
        return type_value in scalar_types
    if isinstance(type_value, list):
        return any(item in scalar_types for item in type_value)
    return False


def _check_public_contract(schema: dict[str, Any], task_id: str) -> list[dict[str, Any]]:
    """检查本项目公开答卷 Schema 的最低合同，并返回表格元数据。"""
    _require_contract(_has_schema_type(schema, "object"), "公开 Schema 顶层类型必须为 object")
    properties = schema.get("properties")
    _require_contract(isinstance(properties, dict), "公开 Schema 顶层 properties 必须为字典")
    top_required = schema.get("required")
    _require_contract(
        isinstance(top_required, list)
        and all(isinstance(name, str) for name in top_required),
        "公开 Schema 顶层 required 必须为字符串列表",
    )
    _require_contract(
        "question_id" in top_required and "tables" in top_required,
        "公开 Schema 顶层 required 必须包含 question_id 与 tables",
    )
    _require_contract(
        set(top_required).issubset(properties.keys()),
        "公开 Schema 顶层 required 字段必须在 properties 中定义",
    )
    _require_contract(
        schema.get("additionalProperties") is False,
        "公开 Schema 顶层必须禁止额外字段",
    )
    question_schema = properties.get("question_id")
    _require_contract(
        isinstance(question_schema, dict)
        and "const" in question_schema
        and isinstance(question_schema["const"], str)
        and question_schema["const"] == task_id,
        "公开 Schema 的 question_id.const 必须严格等于当前任务题号",
    )
    tables_schema = properties.get("tables")
    _require_contract(isinstance(tables_schema, dict), "公开 Schema 的 tables 必须为对象定义")
    _require_contract(_has_schema_type(tables_schema, "object"), "公开 Schema 的 tables 类型必须为 object")
    _require_contract(
        tables_schema.get("additionalProperties") is False,
        "公开 Schema 的 tables 必须禁止额外表",
    )
    table_props = tables_schema.get("properties")
    _require_contract(
        isinstance(table_props, dict) and bool(table_props),
        "公开 Schema 的 tables.properties 必须为非空字典",
    )
    table_required = tables_schema.get("required")
    _require_contract(
        isinstance(table_required, list)
        and all(isinstance(name, str) for name in table_required),
        "公开 Schema 的 tables.required 必须为字符串列表",
    )
    _require_contract(
        set(table_required) == set(table_props.keys()),
        "公开 Schema 的 tables.required 必须与 tables.properties 定义保持一致",
    )

    table_meta: list[dict[str, Any]] = []
    for name, table_schema in table_props.items():
        _require_contract(
            isinstance(name, str) and bool(name.strip())
            and isinstance(table_schema, dict),
            "公开 Schema 的表定义无效",
        )
        _require_contract(
            _has_schema_type(table_schema, "array"),
            "公开 Schema 的表格类型必须为 array",
        )
        layout = table_schema.get("x-layout")
        _require_contract(
            layout in _ALLOWED_LAYOUTS,
            "公开 Schema 包含未支持的 x-layout",
        )
        x_key = table_schema.get("x-key")
        _require_contract(
            isinstance(x_key, list)
            and all(isinstance(item, str) and item for item in x_key),
            "公开 Schema 的 x-key 定义无效",
        )
        if layout == "single":
            _require_contract(not x_key, "single 表的 x-key 必须为空")
            min_items = table_schema.get("minItems")
            max_items = table_schema.get("maxItems")
            _require_contract(
                (min_items is None or min_items == 1)
                and (max_items is None or max_items == 1),
                "single 表的 minItems/maxItems 必须与单行布局一致",
            )
        else:
            _require_contract(bool(x_key), "非 single 表必须定义非空 x-key")
        items_schema = table_schema.get("items")
        _require_contract(isinstance(items_schema, dict), "公开 Schema 的表项 items 必须为对象")
        _require_contract(
            _has_schema_type(items_schema, "object"),
            "公开 Schema 的表项类型必须为 object",
        )
        _require_contract(
            items_schema.get("additionalProperties") is False,
            "公开 Schema 的表项必须禁止额外字段",
        )
        item_props = items_schema.get("properties")
        _require_contract(
            isinstance(item_props, dict) and bool(item_props),
            "公开 Schema 的表项 properties 必须为非空字典",
        )
        item_required = items_schema.get("required")
        _require_contract(
            isinstance(item_required, list)
            and all(isinstance(field, str) for field in item_required),
            "公开 Schema 的表项 required 必须为字符串列表",
        )
        _require_contract(
            set(item_required).issubset(item_props.keys()),
            "公开 Schema 的表项 required 字段必须在 properties 中定义",
        )
        for key in x_key:
            _require_contract(
                key in item_props,
                "公开 Schema 的 x-key 字段未在行字段定义中",
            )
            _require_contract(
                key in item_required,
                "公开 Schema 的 x-key 字段必须属于行 required，具备可验证存在性约束",
            )
            _require_contract(
                _key_schema_is_verifiable(item_props.get(key)),
                "公开 Schema 的 x-key 字段缺少可验证的类型/枚举约束",
            )
        table_meta.append({
            "name": name,
            "layout": layout,
            "x_key": list(x_key),
            "schema": table_schema,
        })
    return table_meta


def _prepare_public_task(public_task: Any) -> dict[str, Any]:
    if not isinstance(public_task, dict):
        raise _PublicTaskError("INVALID_PUBLIC_TASK", "公开任务必须是字典")
    task = public_task.get("task")
    if not isinstance(task, dict):
        raise _PublicTaskError("INVALID_PUBLIC_TASK", "公开任务缺少 task 对象")
    task_id = task.get("id")
    if not isinstance(task_id, str) or not task_id.strip() \
            or len(task_id) > 128:
        raise _PublicTaskError("INVALID_PUBLIC_TASK", "公开任务题号无效")
    raw_schema = task.get("answer_schema")
    if not isinstance(raw_schema, dict) or not raw_schema:
        raise _PublicTaskError("INVALID_PUBLIC_TASK", "公开任务缺少 answer_schema")
    schema = copy.deepcopy(raw_schema)
    _reject_remote_refs(schema)
    try:
        Draft202012Validator.check_schema(schema)
    except Exception:
        raise _PublicTaskError(
            "INVALID_SCHEMA", "公开 answer_schema 不是合法的 JSON Schema"
        ) from None
    table_meta = _check_public_contract(schema, task_id)

    verification = task.get("verification")
    verification_items = (
        [item for item in verification if isinstance(item, str)]
        if isinstance(verification, list) else []
    )
    validation_schema = copy.deepcopy(schema)
    _strip_table_unique_items(validation_schema)
    _tighten_anchored_patterns(validation_schema)
    return {
        "task_id": task_id,
        "validation_schema": validation_schema,
        "tables": table_meta,
        "verification": verification_items,
    }


# ---------------------------------------------------------------------------
# 严格 JSON 解析
# ---------------------------------------------------------------------------
def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _AnswerJSONError(
                "DUPLICATE_KEY", "answer.json 的 JSON 对象存在重复键"
            )
        obj[key] = value
    return obj


def _strict_float(token: str) -> float:
    try:
        value = float(token)
    except (ValueError, OverflowError):
        raise _AnswerJSONError("INVALID_JSON", "answer.json 数值非法") from None
    if not math.isfinite(value):
        raise _AnswerJSONError(
            "NON_FINITE_NUMBER", "answer.json 包含非有限数值（NaN/Infinity 或溢出数值）"
        )
    return value


def _strict_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_INT_DIGITS:
        raise _AnswerJSONError("NUMBER_TOO_LARGE", "answer.json 整数位数超出上限")
    try:
        return int(token)
    except ValueError:
        raise _AnswerJSONError("INVALID_JSON", "answer.json 整数非法") from None


def _reject_constant(token: str) -> Any:
    raise _AnswerJSONError(
        "NON_FINITE_NUMBER", "answer.json 包含非有限数值（NaN/Infinity）"
    )


def _exceeds_depth(value: Any, max_depth: int) -> bool:
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > max_depth:
                return True
            children = node.values() if isinstance(node, dict) else node
            for child in children:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
    return False


def _contains_lone_surrogate(value: Any) -> bool:
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node):
                return True
        elif isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str) and any(
                    0xD800 <= ord(ch) <= 0xDFFF for ch in key
                ):
                    return True
                if isinstance(child, (dict, list, str)):
                    stack.append(child)
        elif isinstance(node, list):
            for child in node:
                if isinstance(child, (dict, list, str)):
                    stack.append(child)
    return False


def _parse_answer_json(text: str) -> Any:
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_pairs,
            parse_float=_strict_float,
            parse_int=_strict_int,
            parse_constant=_reject_constant,
        )
    except _AnswerJSONError:
        raise
    except RecursionError:
        raise _AnswerJSONError("JSON_TOO_DEEP", "answer.json 嵌套深度超过上限") from None
    except (ValueError, OverflowError):
        raise _AnswerJSONError(
            "INVALID_JSON", "answer.json 不是合法的单个 JSON 文档"
        ) from None
    if _exceeds_depth(parsed, MAX_JSON_DEPTH):
        raise _AnswerJSONError("JSON_TOO_DEEP", "answer.json 嵌套深度超过上限")
    if not isinstance(parsed, dict):
        raise _AnswerJSONError(
            "TOP_LEVEL_NOT_OBJECT", "answer.json 顶层必须是 JSON 对象"
        )
    if _contains_lone_surrogate(parsed):
        raise _AnswerJSONError(
            "INVALID_UNICODE", "answer.json 包含非法 Unicode 代理字符"
        )
    return parsed


# ---------------------------------------------------------------------------
# JSON Schema 错误转译（不泄露原始提交值）
# ---------------------------------------------------------------------------
_SCHEMA_KEYWORD_MESSAGES = {
    "type": "字段类型不符合公开 Schema 要求",
    "additionalProperties": "存在公开 Schema 未允许的额外字段",
    "const": "字段值不符合公开固定要求",
    "enum": "字段值不在公开枚举范围内",
    "minimum": "数值小于公开最小值要求",
    "maximum": "数值大于公开最大值要求",
    "exclusiveMinimum": "数值不满足公开排他下界",
    "exclusiveMaximum": "数值不满足公开排他上界",
    "minLength": "字符串长度小于公开要求",
    "maxLength": "字符串长度大于公开要求",
    "pattern": "字符串格式不符合公开模式",
    "minItems": "数组元素数量小于公开要求",
    "maxItems": "数组元素数量大于公开要求",
    "uniqueItems": "数组包含重复元素",
    "items": "数组元素不符合公开表项 Schema",
    "minProperties": "对象字段数小于公开要求",
    "maxProperties": "对象字段数大于公开要求",
    "multipleOf": "数值不满足公开倍数要求",
}

_SCHEMA_KEYWORD_CODES = {
    "type": "SCHEMA_TYPE",
    "required": "SCHEMA_REQUIRED",
    "additionalProperties": "SCHEMA_ADDITIONAL_PROPERTY",
    "const": "SCHEMA_CONST",
    "enum": "SCHEMA_ENUM",
    "minimum": "SCHEMA_MINIMUM",
    "maximum": "SCHEMA_MAXIMUM",
    "exclusiveMinimum": "SCHEMA_EXCLUSIVE_MINIMUM",
    "exclusiveMaximum": "SCHEMA_EXCLUSIVE_MAXIMUM",
    "minLength": "SCHEMA_MIN_LENGTH",
    "maxLength": "SCHEMA_MAX_LENGTH",
    "pattern": "SCHEMA_PATTERN",
    "minItems": "SCHEMA_MIN_ITEMS",
    "maxItems": "SCHEMA_MAX_ITEMS",
    "uniqueItems": "SCHEMA_UNIQUE_ITEMS",
    "items": "SCHEMA_ITEMS",
}


def _describe_schema_error(error: Any) -> tuple[str, str]:
    keyword = str(getattr(error, "validator", "unknown"))
    code = _SCHEMA_KEYWORD_CODES.get(keyword, "SCHEMA_VIOLATION")
    if keyword == "required":
        missing: list[str] = []
        instance = getattr(error, "instance", None)
        schema = getattr(error, "schema", None)
        if isinstance(schema, dict):
            required = schema.get("required", [])
            if isinstance(required, list):
                present = set(instance.keys()) if isinstance(instance, dict) else set()
                missing = [
                    str(name) for name in required
                    if isinstance(name, str) and name not in present
                ]
        if missing:
            message = "缺少公开 Schema 要求的必需字段：" + "、".join(missing[:8])
        else:
            message = "缺少公开 Schema 要求的必需字段"
    else:
        message = _SCHEMA_KEYWORD_MESSAGES.get(
            keyword, "字段不符合公开 Schema 约束（关键字：" + _safe_text(keyword, 40) + "）"
        )
    return code, message


# ---------------------------------------------------------------------------
# 自定义布局与联合键核验
# ---------------------------------------------------------------------------
def _key_component(value: Any) -> Optional[tuple[str, Any]]:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("num", value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return ("num", value)
    if isinstance(value, str):
        return ("str", value)
    if value is None:
        return ("null", None)
    return None


def _row_key(row: Any, x_key: list[str]) -> Optional[tuple[Any, ...]]:
    if not isinstance(row, dict):
        return None
    components: list[tuple[str, Any]] = []
    for name in x_key:
        if name not in row:
            return None
        component = _key_component(row[name])
        if component is None:
            return None
        components.append(component)
    return tuple(components)


def _derive_domain(prop_schema: Any) -> Optional[list[tuple[str, Any]]]:
    if not isinstance(prop_schema, dict):
        return None
    if "enum" in prop_schema and isinstance(prop_schema["enum"], list):
        domain: list[tuple[str, Any]] = []
        for value in prop_schema["enum"]:
            component = _key_component(value)
            if component is None:
                return None
            domain.append(component)
        return domain if domain else None
    if prop_schema.get("type") == "integer":
        minimum = prop_schema.get("minimum")
        maximum = prop_schema.get("maximum")
        if isinstance(minimum, int) and not isinstance(minimum, bool) \
                and isinstance(maximum, int) and not isinstance(maximum, bool) \
                and maximum >= minimum:
            span = maximum - minimum + 1
            if 1 <= span <= MAX_DERIVED_KEY_PRODUCT:
                return [("num", value) for value in range(minimum, maximum + 1)]
    return None


def _derive_expected_keys(
    table_meta: dict[str, Any]
) -> Optional[list[tuple[Any, ...]]]:
    table_schema = table_meta["schema"]
    min_items = table_schema.get("minItems")
    max_items = table_schema.get("maxItems")
    if not isinstance(min_items, int) or isinstance(min_items, bool):
        return None
    if not isinstance(max_items, int) or isinstance(max_items, bool):
        return None
    if min_items != max_items or min_items <= 0:
        return None
    item_schema = table_schema.get("items", {})
    props = item_schema.get("properties", {}) if isinstance(item_schema, dict) else {}
    domains: list[list[tuple[str, Any]]] = []
    for key in table_meta["x_key"]:
        domain = _derive_domain(props.get(key))
        if domain is None:
            return None
        domains.append(domain)
    product = 1
    for domain in domains:
        product *= len(domain)
        if product > MAX_DERIVED_KEY_PRODUCT:
            return None
    if product != min_items:
        return None
    return list(itertools.product(*domains))


def _display_key(
    components: tuple[Any, ...], x_key: list[str]
) -> str:
    parts: list[str] = []
    for name, component in zip(x_key, components):
        _, value = component
        parts.append(f"{name}={value}")
    return ", ".join(parts[:6])


def _validate_layouts(
    answer: dict[str, Any],
    public: dict[str, Any],
    collector: _Collector,
) -> dict[str, Any]:
    tables = answer.get("tables")
    tables_meta = public["tables"]
    layout_counts: dict[str, int] = {
        "keyed": 0, "single": 0, "set": 0, "ranked": 0,
    }
    expected_counts: dict[str, int] = dict(layout_counts)
    for meta in tables_meta:
        expected_counts[meta["layout"]] = expected_counts.get(meta["layout"], 0) + 1
    summary_info = {
        "answer_table_count": len(tables) if isinstance(tables, dict) else 0,
        "tables_validated": 0,
        "record_count": 0,
        "layout_counts": expected_counts,
        "validated_layout_counts": layout_counts,
    }
    if not isinstance(tables, dict):
        return summary_info

    had_layout_error = False
    for meta in tables_meta:
        name = meta["name"]
        if name not in tables:
            continue
        rows = tables[name]
        if not isinstance(rows, list):
            continue
        summary_info["tables_validated"] += 1
        summary_info["record_count"] += len(rows)
        layout = meta["layout"]
        layout_counts[layout] = layout_counts.get(layout, 0) + 1
        x_key = meta["x_key"]
        table_path = _pointer(["tables", name])
        if layout == "single":
            if len(rows) != 1:
                had_layout_error = True
                collector.add_error(
                    "ROW_COUNT_MISMATCH", "answer.json", table_path,
                    f"single 布局表「{name}」必须恰好包含一行",
                )
            continue

        seen: dict[Any, int] = {}
        if layout in ("keyed", "ranked", "set"):
            for index, row in enumerate(rows):
                key = _row_key(row, x_key)
                if key is None:
                    if layout == "set" and not x_key:
                        try:
                            canonical = json.dumps(
                                row, ensure_ascii=False, allow_nan=False,
                                sort_keys=True, separators=(",", ":"),
                            )
                        except (TypeError, ValueError):
                            continue
                        key = ("json", hashlib.sha256(
                            canonical.encode("utf-8", errors="ignore")
                        ).hexdigest())
                    else:
                        continue
                if key in seen:
                    had_layout_error = True
                    code = (
                        "DUPLICATE_SET_RECORD" if layout == "set"
                        else "DUPLICATE_KEY"
                    )
                    collector.add_error(
                        code, "answer.json",
                        _pointer(["tables", name, index]),
                        f"表「{name}」第 {index + 1} 行与第 {seen[key] + 1} 行"
                        f"联合键重复（键列：{'、'.join(x_key)}）",
                    )
                else:
                    seen[key] = index
        if layout == "ranked":
            collector.add_warning(
                "RANK_ORDER_NEEDS_REVIEW", "answer.json", table_path,
                f"排名表「{name}」保持原始顺序，名次正确性无法仅凭公开 Schema "
                "判定，需后续复核",
            )
        elif layout == "keyed":
            expected = _derive_expected_keys(meta)
            if expected is not None:
                present = {
                    key for key in (
                        _row_key(row, x_key) for row in rows
                    ) if key is not None
                }
                missing = [key for key in expected if key not in present]
                if missing:
                    had_layout_error = True
                    for components in missing:
                        display = _display_key(components, x_key)
                        collector.add_error(
                            "MISSING_EXPECTED_KEY", "answer.json",
                            table_path,
                            f"表「{name}」缺少由公开 Schema 枚举/范围严格推导的"
                            f"应有联合键：{display}",
                        )
    summary_info["had_layout_error"] = had_layout_error
    return summary_info


# ---------------------------------------------------------------------------
# checks.md 与 solution.py
# ---------------------------------------------------------------------------
def _has_any(text: str, patterns: tuple[str, ...]) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
               for pattern in patterns)


def _contains_obstruction(answer: Any) -> bool:
    stack = [answer]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "缺少输入" and isinstance(value, list) and value:
                    return True
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str) and node in _OBSERVATION_VALUES:
            return True
    return False


def _analyze_checks(
    checks_text: str,
    answer: Optional[dict[str, Any]],
    public: dict[str, Any],
    collector: _Collector,
) -> None:
    artifact = "checks.md"
    item_patterns: list[tuple[str, tuple[str, ...]]] = [
        ("run_command", (
            r"python\s+solution\.py",
            r"python\s+\S*solution",
            r"运行命令",
            r"执行命令",
            r"运行方式",
            r"\brun\b",
            r"\bcommand\b",
            r"```\s*(?:bash|powershell|sh|shell|cmd)",
        )),
        ("dependencies", (
            r"依赖",
            r"版本",
            r"python\s*3",
            r"\bpandas\b",
            r"\bnumpy\b",
            r"\bscipy\b",
            r"\bstatsmodels\b",
            r"\bdependenc",
            r"\bversion",
            r"\bpackage\b",
            r"\blibrar",
            r"==",
        )),
        ("inputs_and_sample", (
            r"输入",
            r"csv",
            r"样本",
            r"口径",
            r"筛选",
            r"区间",
            r"数据文件",
            r"文件",
            r"\binput\b",
            r"\bsample\b",
            r"\bdefinition\b",
            r"\bfile\b",
        )),
        ("method", (
            r"计算方法",
            r"计算方法与口径",
            r"方法",
            r"公式",
            r"回归",
            r"\bols\b",
            r"均值",
            r"流程",
            r"步骤",
            r"计算",
            r"\bmethod\b",
            r"\bcompute\b",
            r"\bformula\b",
            r"\bcalculation\b",
            r"\bmean\b",
        )),
    ]
    for item, patterns in item_patterns:
        if not _has_any(checks_text, patterns):
            collector.add_warning(
                "CHECKS_ITEM_NOT_FOUND", artifact, "/",
                f"checks.md 未识别到交付要求项目「{item}」的明确说明，"
                "可能仅为表达差异，需人工复核",
            )

    verification_patterns = [
        (
            1,
            (
                r"核验\s*[#：:、.\-（(]?\s*(?:1|一)(?![0-9一二三四五六七八九十])",
                r"验证\s*[#：:、.\-（(]?\s*(?:1|一)",
                r"复核\s*[#：:、.\-（(]?\s*(?:1|一)",
                r"第一项(?:核验|验证)",
                r"verification\s*[#：:、.\-（(]?\s*1",
                r"(?m)^\s*(?:#{1,6}\s*)?(?:1[.、)]|一[、.)])\s*.*(?:核验|验证|检查|复核)",
            ),
        ),
        (
            2,
            (
                r"核验\s*[#：:、.\-（(]?\s*(?:2|二)(?![0-9一二三四五六七八九十])",
                r"验证\s*[#：:、.\-（(]?\s*(?:2|二)",
                r"复核\s*[#：:、.\-（(]?\s*(?:2|二)",
                r"第二项(?:核验|验证)",
                r"verification\s*[#：:、.\-（(]?\s*2",
                r"(?m)^\s*(?:#{1,6}\s*)?(?:2[.、)]|二[、.)])\s*.*(?:核验|验证|检查|复核)",
            ),
        ),
    ]
    for number, patterns in verification_patterns:
        if not _has_any(checks_text, patterns):
            collector.add_warning(
                "CHECKS_ITEM_NOT_FOUND", artifact, "/",
                f"checks.md 未识别到「核验{number}」相关说明，"
                "可能仅为编号或表达差异，不据此判错，需人工复核",
            )

    vague_tokens = (
        "已检查", "已核对", "已核验", "已验证", "检查通过", "通过",
        "无问题", "没有问题", "checked", "pass", "passed", "ok",
    )
    normalized = checks_text
    for token in vague_tokens:
        normalized = re.sub(re.escape(token), "", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"[\s#*`>\-|:：。，、；;,.!！()（）\[\]【】]+", "", normalized)
    if len(normalized) < 8 or re.fullmatch(
        r"(?:已)?(?:检查|核对|核验|验证|通过)+", normalized
    ):
        collector.add_warning(
            "CHECKS_VAGUE_VERIFICATION", artifact, "/",
            "checks.md 的核验说明疑似过于空泛，未见公式、比对方法、证据与判定，"
            "需人工复核",
        )

    obstruction = _contains_obstruction(answer)
    obstacle_patterns = (
        r"受阻", r"障碍", r"缺少输入", r"缺失", r"不可估", r"执行失败",
        r"无法", r"受影响", r"原因", r"未完成", r"不可计算",
    )
    if obstruction:
        if not _has_any(checks_text, obstacle_patterns):
            collector.add_warning(
                "CHECKS_OBSTACLE_NOT_MENTIONED", artifact, "/",
                "答案包含受阻/缺失/不可估状态，但 checks.md 未识别到障碍影响与原因说明，"
                "需人工复核",
            )
        collector.add_warning(
            "OBSTRUCTION_AUTHENTICITY_NEEDS_REVIEW", artifact, "/",
            "受阻情况是否真实及受影响范围无法由公开 Schema 自动判定，需后续复核",
        )
    collector.add_warning(
        "CHECKS_SEMANTICS_NEEDS_REVIEW", artifact, "/",
        "checks.md 的表达风格、核验真实性、方法与数值是否成立无法自动判定，"
        "需人工复核",
    )


# ---------------------------------------------------------------------------
# AnswerValidator
# ---------------------------------------------------------------------------
class AnswerValidator:
    """独立答卷结构与交付规范核验器（无跨题缓存，无磁盘与网络副作用）。"""

    def validate(
        self,
        public_task: dict,
        artifacts: dict[str, bytes],
    ) -> dict:
        task_id: Optional[str] = None
        if isinstance(public_task, dict) and isinstance(public_task.get("task"), dict):
            candidate = public_task["task"].get("id")
            if isinstance(candidate, str) and candidate.strip():
                task_id = _safe_text(candidate, 128)
        collector = _Collector()
        checks = _empty_checks()
        needs_review: list[str] = []

        try:
            public = _prepare_public_task(public_task)
        except _PublicTaskError as exc:
            collector.add_error(
                exc.code, "public_task", "/", exc.message
            )
            return _build_report(
                task_id, "INVALID_PUBLIC_TASK", collector, checks,
                {"table_count": 0}, needs_review,
            )
        except Exception:
            collector.add_error(
                "INVALID_PUBLIC_TASK", "public_task", "/",
                "公开任务结构异常，无法进入核验",
            )
            return _build_report(
                task_id, "INVALID_PUBLIC_TASK", collector, checks,
                {"table_count": 0}, needs_review,
            )

        task_id = public["task_id"]
        expected_table_count = len(public["tables"])
        expected_layouts: dict[str, int] = {
            "keyed": 0, "single": 0, "set": 0, "ranked": 0,
        }
        for meta in public["tables"]:
            expected_layouts[meta["layout"]] = (
                expected_layouts.get(meta["layout"], 0) + 1
            )

        try:
            return self._validate_prepared(
                public, artifacts, collector, checks, needs_review,
                expected_table_count, expected_layouts,
            )
        except Exception:
            collector.add_error(
                "INTERNAL_ERROR", "validator", "/",
                "核验过程中发生内部异常，已安全终止",
            )
            for key in checks:
                if key != "needs_human_review":
                    checks[key] = "failed" if checks[key] != "not_checked" else "not_checked"
            return _build_report(
                task_id, "VALIDATION_ERROR", collector, checks,
                {
                    "table_count": expected_table_count,
                    "layout_counts": expected_layouts,
                },
                needs_review,
            )

    def _validate_prepared(
        self,
        public: dict[str, Any],
        artifacts: Any,
        collector: _Collector,
        checks: dict[str, Any],
        needs_review: list[str],
        expected_table_count: int,
        expected_layouts: dict[str, int],
    ) -> dict[str, Any]:
        task_id = public["task_id"]
        summary_extra: dict[str, Any] = {
            "table_count": expected_table_count,
            "layout_counts": dict(expected_layouts),
        }

        # ---- 产物集合与文件基础核验 ----
        artifact_ok = True
        valid_contents: dict[str, bytes] = {}
        if not isinstance(artifacts, dict):
            collector.add_error(
                "INVALID_ARTIFACTS", "artifacts", "/",
                "artifacts 必须是文件名到 bytes 的字典",
            )
            artifact_ok = False
            checks["artifacts"] = "failed"
        else:
            for key in artifacts:
                if not isinstance(key, str):
                    collector.add_error(
                        "INVALID_ARTIFACT_KEY", "artifacts", "/",
                        "artifacts 包含非字符串文件名键",
                    )
                    artifact_ok = False
                elif key not in REQUIRED_ARTIFACTS:
                    if "/" in key or "\\" in key or ".." in key \
                            or ":" in key or "\x00" in key:
                        collector.add_error(
                            "INVALID_ARTIFACT_NAME", "artifacts", "/",
                            "artifacts 包含路径形式或非法文件名",
                        )
                    else:
                        collector.add_error(
                            "EXTRA_ARTIFACT", "artifacts", "/",
                            "artifacts 包含未允许的额外交付文件",
                        )
                    artifact_ok = False
            for name in REQUIRED_ARTIFACTS:
                if name not in artifacts:
                    artifact_ok = False
                    collector.add_error(
                        "MISSING_ARTIFACT", name, "/",
                        f"缺少必需产物：{name}",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                data = artifacts[name]
                if not isinstance(data, bytes):
                    artifact_ok = False
                    collector.add_error(
                        "INVALID_ARTIFACT_TYPE", name, "/",
                        f"{name} 必须是 bytes 类型",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                limit = {
                    "solution.py": MAX_SOLUTION_BYTES,
                    "answer.json": MAX_ANSWER_BYTES,
                    "checks.md": MAX_CHECKS_BYTES,
                }[name]
                if len(data) > limit:
                    artifact_ok = False
                    collector.add_error(
                        "ARTIFACT_TOO_LARGE", name, "/",
                        f"{name} 大小超过上限（{limit} 字节）",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                if not data:
                    artifact_ok = False
                    collector.add_error(
                        "EMPTY_ARTIFACT", name, "/",
                        f"{name} 不能为空文件",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    artifact_ok = False
                    collector.add_error(
                        "INVALID_ENCODING", name, "/",
                        f"{name} 不是合法 UTF-8 文本",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                if not text.strip():
                    artifact_ok = False
                    collector.add_error(
                        "WHITESPACE_ONLY", name, "/",
                        f"{name} 内容不能为纯空白",
                    )
                    checks[_artifact_check_key(name)] = "failed"
                    continue
                valid_contents[name] = data
                checks[_artifact_check_key(name)] = "passed"
            checks["artifacts"] = "passed" if artifact_ok else "failed"
        if not isinstance(artifacts, dict):
            checks["artifacts"] = "failed"

        # ---- solution.py 基础检查 ----
        if "solution.py" in valid_contents:
            checks["solution_py"] = "basic_passed"
            collector.add_warning(
                "SOLUTION_REPRO_NEEDS_REVIEW", "solution.py", "/",
                "solution.py 仅检查基础交付条件，本阶段未执行代码，"
                "实际可复现性与输出正确性需后续复核",
            )
            needs_review.append("SOLUTION_REPRO_NEEDS_REVIEW")

        # ---- checks.md 描述性检查 ----
        checks_text: Optional[str] = None
        if "checks.md" in valid_contents:
            checks_text = valid_contents["checks.md"].decode("utf-8")
            checks["checks_md"] = "checked_with_warnings"

        # ---- answer.json 严格解析 ----
        answer: Optional[dict[str, Any]] = None
        if "answer.json" in valid_contents:
            text = valid_contents["answer.json"].decode("utf-8")
            try:
                answer = _parse_answer_json(text)
                checks["answer_json"] = "passed"
            except _AnswerJSONError as exc:
                collector.add_error(
                    exc.code, "answer.json", "/", exc.message
                )
                checks["answer_json"] = "failed"

        schema_errors_confirmed = 0
        schema_enumeration_complete = True
        if answer is not None:
            question_id_has_explicit_error = False
            if "question_id" not in answer:
                question_id_has_explicit_error = True
                collector.add_error(
                    "MISSING_QUESTION_ID", "answer.json", "/question_id",
                    "answer.json 缺少 question_id",
                )
            elif not isinstance(answer["question_id"], str) \
                    or answer["question_id"] != task_id:
                question_id_has_explicit_error = True
                collector.add_error(
                    "QUESTION_ID_MISMATCH", "answer.json", "/question_id",
                    "answer.json 的 question_id 与当前公开任务题号不一致",
                )

            # ---- JSON Schema 流式核验（不完整收集 ValidationError） ----
            try:
                validator = Draft202012Validator(public["validation_schema"])
                error_iterator = validator.iter_errors(answer)
            except Exception:
                error_iterator = None
                collector.add_error(
                    "VALIDATION_ERROR", "answer.json", "/",
                    "公开 Schema 核验执行失败，已安全终止",
                )
                checks["schema"] = "failed"
                schema_enumeration_complete = False
            else:
                error = None
                try:
                    for error in error_iterator:
                        schema_errors_confirmed += 1
                        path_parts = list(getattr(error, "absolute_path", []))
                        if path_parts and path_parts[0] == "question_id" \
                                and question_id_has_explicit_error:
                            error = None
                        else:
                            code, message = _describe_schema_error(error)
                            collector.add_error(
                                code, "answer.json",
                                _pointer(path_parts), message,
                            )
                            error = None
                        if schema_errors_confirmed >= MAX_SCHEMA_ERRORS_ENUMERATED:
                            try:
                                extra_error = next(error_iterator)
                            except StopIteration:
                                schema_enumeration_complete = True
                            else:
                                extra_error = None
                                schema_enumeration_complete = False
                            break
                except Exception:
                    collector.add_error(
                        "VALIDATION_ERROR", "answer.json", "/",
                        "公开 Schema 核验执行失败，已安全终止",
                    )
                    checks["schema"] = "failed"
                    schema_enumeration_complete = False
                finally:
                    close_iterator = getattr(error_iterator, "close", None)
                    if callable(close_iterator):
                        try:
                            close_iterator()
                        except Exception:
                            pass
                    error_iterator = None
                    error = None
                if checks["schema"] != "failed":
                    checks["schema"] = (
                        "passed"
                        if schema_errors_confirmed == 0
                        and schema_enumeration_complete
                        else "failed"
                    )

            # ---- 自定义布局与联合键 ----
            layout_info = _validate_layouts(answer, public, collector)
            checks["layouts"] = (
                "failed" if layout_info.get("had_layout_error") else "passed"
            )
            summary_extra.update({
                "answer_table_count": layout_info["answer_table_count"],
                "tables_validated": layout_info["tables_validated"],
                "record_count": layout_info["record_count"],
                "layout_counts": layout_info["layout_counts"],
                "validated_layout_counts": layout_info["validated_layout_counts"],
            })
        else:
            checks["schema"] = "not_checked"
            checks["layouts"] = "not_checked"
        summary_extra["schema_errors_confirmed"] = schema_errors_confirmed
        summary_extra["error_enumeration_complete"] = schema_enumeration_complete

        if checks_text is not None:
            _analyze_checks(checks_text, answer, public, collector)
            needs_review.append("CHECKS_SEMANTICS_NEEDS_REVIEW")
        elif not isinstance(artifacts, dict) or "checks.md" not in artifacts:
            checks["checks_md"] = "failed"

        collector.add_warning(
            "ANSWER_SEMANTICS_NEEDS_REVIEW", "answer.json", "/",
            "金融结果正确性、方法选择及两项核验真实成立与否不在本阶段判定，"
            "需后续复核",
        )
        needs_review.append("ANSWER_SEMANTICS_NEEDS_REVIEW")

        deterministic_check_keys = (
            "artifacts", "solution_py", "answer_json", "schema",
            "layouts", "checks_md",
        )
        failed_checks = [
            key for key in deterministic_check_keys
            if checks.get(key) == "failed"
        ]
        if failed_checks and collector.error_total == 0:
            collector.add_error(
                "INTERNAL_CONSISTENCY_ERROR", "validator", "/",
                "确定性检查失败但缺少对应错误记录，已按失败处理，禁止通过",
            )
        deterministic_failed = bool(
            collector.error_total > 0 or failed_checks
        )
        if collector.internal_failure:
            status = "VALIDATION_ERROR"
        elif deterministic_failed:
            status = "VALIDATION_FAILED"
        else:
            status = "VALIDATION_PASSED"
        return _build_report(
            task_id, status, collector, checks, summary_extra, needs_review
        )


def _artifact_check_key(name: str) -> str:
    return {
        "solution.py": "solution_py",
        "answer.json": "answer_json",
        "checks.md": "checks_md",
    }[name]
