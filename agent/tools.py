"""任务二：本地数据探索工具系统。

在任务一已验收的 Workspace 基础上，为后续大模型提供一组只读、白名单化的
数据探索工具。工具直接绑定一个已成功准备的 Workspace，只读取当前题目授权
工作区内的 CSV，不接触项目原始数据目录，不接受任意路径，不具备写能力。

所有工具返回可直接 JSON 序列化的 Python 数据结构，并对返回长度做结构化截断。
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import json
import math
import os
import re
import traceback
from typing import Any, Optional

__all__ = ["DataTools"]


# ---------------------------------------------------------------------------
# 内部异常
# ---------------------------------------------------------------------------
class _ToolError(Exception):
    """工具调用错误，携带稳定的错误码与面向模型的可读信息。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _brief(value: Any, limit: int = 60) -> str:
    """截断用户输入/名称的回显，避免超长不可信内容进入返回。"""
    text = str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# 工具白名单与参数规格
# ---------------------------------------------------------------------------
# 参数类型：str=非空字符串；str_list=字符串数组；dict_str_str=字符串到字符串映射。
_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "list_files": {
        "params": {},
        "required": (),
    },
    "inspect_data": {
        "params": {"filename": "str"},
        "required": ("filename",),
    },
    "check_missing": {
        "params": {"filename": "str", "columns": "str_list"},
        "required": ("filename",),
    },
    "check_duplicates": {
        "params": {"filename": "str", "keys": "str_list"},
        "required": ("filename",),
    },
    "describe_numeric": {
        "params": {"filename": "str", "columns": "str_list"},
        "required": ("filename", "columns"),
    },
    "check_time_range": {
        "params": {"filename": "str", "time_column": "str"},
        "required": ("filename", "time_column"),
    },
    "check_panel": {
        "params": {"filename": "str", "entity_column": "str", "time_column": "str"},
        "required": ("filename", "entity_column", "time_column"),
    },
    "check_quality": {
        "params": {"filename": "str", "columns": "str_list", "expected_types": "dict_str_str"},
        "required": ("filename",),
    },
}

# 标识符字段名（保留字符串与前导零，禁止做数值统计）。
_IDENTIFIER_NAMES = {
    "stock_code", "stockcode", "code", "symbol", "ticker", "sec_code",
    "company_code", "股票代码", "股票编号", "证券代码", "企业编号",
    "公司代码", "编号", "代码", "证券id", "股票id", "id",
}

# 时间字段名称提示（用于区分四位整数年份与普通整数）。
_TIME_HINTS = ("year", "month", "date", "年", "月", "日", "季度", "时间",
               "日期", "period", "time")

# 默认返回长度上限（字符数，仅用于上下文量控制）。
_DEFAULT_MAX_CHARS = 6000

# 允许配置的最小字符上限，更小配置直接拒绝。
_MIN_MAX_CHARS = 512


class DataTools:
    """绑定当前已准备 Workspace 的只读数据探索工具。

    用法::

        with manager.prepare(public_task, temporary=True) as workspace:
            tools = DataTools(workspace)
            result = tools.list_files()

    支持统一分发接口 ``tools.call(tool_name, arguments)``，仅允许调用注册在
    白名单内的八项工具，并做参数与授权校验。所有工具只读，不修改任何文件。
    """

    def __init__(self, workspace: Any, max_chars: int = _DEFAULT_MAX_CHARS) -> None:
        required = ("directory", "input_sources", "active", "run_id")
        if not all(hasattr(workspace, attr) for attr in required):
            raise TypeError("DataTools 需要绑定一个已准备的 Workspace 实例")
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) \
                or max_chars < _MIN_MAX_CHARS:
            raise ValueError(f"max_chars 必须是不小于 {_MIN_MAX_CHARS} 的整数")
        if not workspace.active or workspace.directory is None:
            raise ValueError("工作区尚未准备或已关闭，无法创建数据探索工具")

        self._workspace = workspace
        self.max_chars = max_chars
        # 绑定当前运行：捕获 run_id 与目录快照，防止工作区被重新准备后旧实例越权。
        self._run_id = workspace.run_id
        self._directory = workspace.directory
        # 可信工作目录身份：绑定即校验目录未发生符号链接/目录联接重定向，
        # 并保存真实路径身份，之后每次访问都需保持一致。
        self._dir_identity = self._compute_dir_identity(self._directory)
        # 可信授权清单：来自 Workspace.input_sources（任务一的可信控制端记录），
        # 仅保留文件名与授权字段，绝不使用项目原始源文件路径。
        self._manifest: dict[str, list[str]] = {
            entry["filename"]: list(entry["columns"])
            for entry in workspace.input_sources
        }
        # 单题范围内的读取缓存：以 SHA-256 内容摘要作为一致性依据。
        self._cache: dict[str, dict[str, Any]] = {}
        # 工作区关闭时主动释放缓存。
        workspace.register_close_callback(self._clear_cache)

    # ------------------------------------------------------------------
    # 工作区就绪性
    # ------------------------------------------------------------------
    def _compute_dir_identity(self, directory: Any) -> str:
        lexical = os.path.abspath(str(directory))
        real = os.path.realpath(str(directory))
        if os.path.normcase(lexical) != os.path.normcase(real):
            raise ValueError("工作区目录已发生符号链接或目录联接重定向，无法绑定")
        return os.path.normcase(real)

    def _clear_cache(self) -> None:
        self._cache.clear()

    def _assert_ready(self) -> None:
        if not self._workspace.active:
            self._cache.clear()
            raise _ToolError("WORKSPACE_CLOSED", "工作区已关闭，无法访问任务数据")
        if self._workspace.run_id != self._run_id:
            self._cache.clear()
            raise _ToolError("WORKSPACE_CLOSED", "工作区已重新准备，当前工具实例已失效")
        lexical = os.path.abspath(str(self._directory))
        real = os.path.realpath(str(self._directory))
        if os.path.normcase(lexical) != os.path.normcase(real) \
                or os.path.normcase(real) != self._dir_identity:
            self._cache.clear()
            raise _ToolError("WORKSPACE_CLOSED", "工作区目录发生重定向或身份变化")
        if not os.path.isdir(real):
            self._cache.clear()
            raise _ToolError("WORKSPACE_CLOSED", "工作区已关闭，无法访问任务数据")

    def _assert_file_valid(self, path: Any) -> None:
        lexical = os.path.abspath(str(path))
        real = os.path.realpath(str(path))
        if os.path.normcase(lexical) != os.path.normcase(real):
            raise _ToolError("UNKNOWN_FILE", "文件本身存在链接重定向")
        if os.path.normcase(os.path.dirname(real)) != self._dir_identity:
            raise _ToolError("UNKNOWN_FILE", "文件真实路径不属于当前可信工作区")
        if not os.path.isfile(real):
            raise _ToolError("UNKNOWN_FILE", "指定文件不存在或不可读")

    # ------------------------------------------------------------------
    # 文件与字段授权校验
    # ------------------------------------------------------------------
    def _resolve_filename(self, filename: str) -> str:
        if not isinstance(filename, str) or not filename.strip():
            raise _ToolError("UNKNOWN_FILE", "文件名必须是非空字符串")
        if filename not in self._manifest:
            raise _ToolError("UNKNOWN_FILE", "指定文件不属于当前任务授权输入")
        return filename

    def _resolve_columns(
        self, filename: str, columns: Optional[list[str]], required: bool
    ) -> list[str]:
        authorized = self._manifest[filename]
        if columns is None:
            if required:
                raise _ToolError("INVALID_ARGUMENTS", "缺少必需参数 columns")
            return list(authorized)
        if not isinstance(columns, list):
            raise _ToolError("INVALID_ARGUMENTS", "columns 必须是字符串数组")
        if not all(isinstance(c, str) and c.strip() for c in columns):
            raise _ToolError("INVALID_ARGUMENTS", "columns 必须是非空字符串数组")
        if not columns and required:
            raise _ToolError("INVALID_ARGUMENTS", "columns 不能为空数组")
        if len(set(columns)) != len(columns):
            raise _ToolError("DUPLICATE_COLUMNS", "columns 存在重复字段")
        for column in columns:
            if column not in authorized:
                raise _ToolError(
                    "UNKNOWN_COLUMN",
                    f"字段 {_brief(column, 40)} 不属于当前文件授权字段",
                )
        return list(columns)

    def _resolve_keys(self, filename: str, keys: list[str]) -> list[str]:
        if not isinstance(keys, list):
            raise _ToolError("INVALID_ARGUMENTS", "keys 必须是字符串数组")
        if not all(isinstance(k, str) and k.strip() for k in keys):
            raise _ToolError("INVALID_ARGUMENTS", "keys 必须是非空字符串数组")
        if not keys:
            raise _ToolError("INVALID_ARGUMENTS", "keys 不能为空数组")
        if len(set(keys)) != len(keys):
            raise _ToolError("DUPLICATE_COLUMNS", "keys 存在重复字段")
        authorized = self._manifest[filename]
        for key in keys:
            if key not in authorized:
                raise _ToolError(
                    "UNKNOWN_COLUMN",
                    f"字段 {_brief(key, 40)} 不属于当前文件授权字段",
                )
        return list(keys)

    # ------------------------------------------------------------------
    # 数据读取（每次按需读取，单题内缓存并检测文件变化）
    # ------------------------------------------------------------------
    def _read_file(self, filename: str) -> tuple[list[str], list[list[str]]]:
        self._assert_ready()
        self._resolve_filename(filename)
        path = self._directory / filename
        self._assert_file_valid(path)
        try:
            data = path.read_bytes()
        except OSError:
            raise _ToolError("UNKNOWN_FILE", "指定文件不存在或不可读")

        digest = hashlib.sha256(data).hexdigest()
        cached = self._cache.get(filename)
        if cached is not None and cached["digest"] == digest:
            return cached["header"], cached["rows"]

        header, rows = self._parse_csv(data, filename)
        self._validate_header(header, filename)
        self._cache[filename] = {
            "digest": digest,
            "header": header,
            "rows": rows,
        }
        return header, rows

    def _parse_csv(
        self, data: bytes, filename: str
    ) -> tuple[list[str], list[list[str]]]:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise _ToolError("DATA_ERROR", f"CSV 非 UTF-8 编码或文件损坏: {filename}")
        try:
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            try:
                header = next(reader)
            except StopIteration:
                raise _ToolError("DATA_ERROR", f"CSV 为空或缺少表头: {filename}")
            rows: list[list[str]] = []
            line_number = 2
            for row in reader:
                if len(row) != len(header):
                    raise _ToolError(
                        "DATA_ERROR",
                        f"CSV 第 {line_number} 行字段数 {len(row)} "
                        f"与表头 {len(header)} 不一致: {filename}",
                    )
                rows.append(row)
                line_number += 1
        except _ToolError:
            raise
        except csv.Error as exc:
            raise _ToolError(
                "DATA_ERROR", f"CSV 读取失败: {filename} ({type(exc).__name__})"
            )
        return header, rows

    def _validate_header(self, header: list[str], filename: str) -> None:
        if len(header) != len(set(header)):
            raise _ToolError("FILE_TAMPERED", f"CSV 表头存在重复列名: {filename}")
        authorized = self._manifest[filename]
        if header != authorized:
            raise _ToolError(
                "FILE_TAMPERED", f"CSV 表头字段或顺序与授权清单不一致: {filename}"
            )

    def _column_values(
        self, header: list[str], rows: list[list[str]], column: str
    ) -> list[str]:
        index = header.index(column)
        return [row[index] for row in rows]

    # ------------------------------------------------------------------
    # 类型推断辅助
    # ------------------------------------------------------------------
    def _try_float(self, value: str) -> Optional[float]:
        text = value.strip()
        if text == "":
            return None
        try:
            return float(text)
        except (ValueError, OverflowError):
            return None

    def _is_int(self, value: str) -> bool:
        return re.fullmatch(r"[+-]?\d+", value.strip()) is not None

    def _is_identifier_name(self, name: str) -> bool:
        lowered = name.strip().lower()
        return name in _IDENTIFIER_NAMES or lowered in _IDENTIFIER_NAMES

    def _looks_like_padded_code(self, non_empty: list[str]) -> bool:
        if not non_empty:
            return False
        if not all(re.fullmatch(r"\d+", v.strip()) for v in non_empty):
            return False
        return any(len(v.strip()) >= 2 and v.strip()[0] == "0" for v in non_empty)

    def _has_time_hint(self, name: str) -> bool:
        lowered = name.strip().lower()
        return any(hint in lowered for hint in _TIME_HINTS)

    def _detect_time_format(self, non_empty: list[str]) -> Optional[str]:
        """仅依据合法时间值投票确定唯一频率；存在冲突有效频率则返回 None。"""
        if not non_empty:
            return None
        counts = {"year": 0, "month": 0, "date": 0}
        recognized = 0
        for value in non_empty:
            kind, sort_key, _norm = self._parse_time_value(value)
            if kind in counts and sort_key is not None:
                counts[kind] += 1
                recognized += 1
        if recognized == 0:
            return None
        formats = [fmt for fmt, count in counts.items() if count > 0]
        if len(formats) == 1 and counts[formats[0]] == recognized:
            return formats[0]
        return None

    def _infer_column(self, name: str, values: list[str]) -> dict[str, Any]:
        non_empty = [v for v in values if v.strip() != ""]
        if not non_empty:
            return {"inferred_type": "unknown", "kind": "unknown",
                    "note": "字段无非空值，无法推断类型"}
        if self._is_identifier_name(name):
            return {"inferred_type": "identifier", "kind": "identifier",
                    "note": "标识符字段，保留字符串格式与前导零"}
        if self._looks_like_padded_code(non_empty):
            return {"inferred_type": "identifier", "kind": "identifier",
                    "note": "疑似零填充代码，保留字符串格式与前导零"}
        fmt = self._detect_time_format(non_empty)
        if fmt == "month":
            return {"inferred_type": "month", "kind": "temporal", "note": None}
        if fmt == "date":
            return {"inferred_type": "date", "kind": "temporal", "note": None}
        if fmt == "year" and self._has_time_hint(name):
            return {"inferred_type": "year", "kind": "temporal", "note": None}
        if all(self._is_int(v) for v in non_empty):
            return {"inferred_type": "integer", "kind": "numeric", "note": None}
        parsed = [self._try_float(v) for v in non_empty]
        if all(p is not None for p in parsed):
            note = "含非有限数值" if any(not math.isfinite(p) for p in parsed) else None
            return {"inferred_type": "number", "kind": "numeric", "note": note}
        if any(p is not None for p in parsed):
            return {"inferred_type": "mixed", "kind": "mixed",
                    "note": "同时包含可解析数值与非数值内容"}
        return {"inferred_type": "text", "kind": "text", "note": None}

    # ------------------------------------------------------------------
    # 时间解析与自然周期
    # ------------------------------------------------------------------
    def _parse_time_value(
        self, value: str
    ) -> tuple[Optional[str], Optional[int], str]:
        """解析单个时间值。

        返回 (格式, 排序键, 规范化字符串)。格式为 year/month/date 之一；
        无法解析为合法时间时返回 (None, None, 原字符串)。日期统一规范化为
        ISO 格式（YYYY-MM-DD），月份规范化为 YYYY-MM。
        """
        text = value.strip()
        if re.fullmatch(r"\d{4}", text):
            return ("year", int(text), text)
        month = re.fullmatch(r"(\d{4})-(\d{2})", text)
        if month:
            year = int(month.group(1))
            mon = int(month.group(2))
            if 1 <= mon <= 12:
                return ("month", year * 12 + (mon - 1), f"{year:04d}-{mon:02d}")
            return (None, None, text)
        date = re.fullmatch(r"(\d{4})[-/](\d{2})[-/](\d{2})", text)
        if date:
            year = int(date.group(1))
            mon = int(date.group(2))
            day = int(date.group(3))
            try:
                parsed = datetime.date(year, mon, day)
            except ValueError:
                return (None, None, text)
            return ("date", parsed.toordinal(), parsed.isoformat())
        return (None, None, text)

    @staticmethod
    def _month_key_to_str(key: int) -> str:
        year, month = divmod(key, 12)
        return f"{year:04d}-{month + 1:02d}"

    @staticmethod
    def _period_output(fmt: str, norm: str) -> Any:
        if fmt == "year":
            return int(norm)
        return norm

    def _natural_gaps(self, fmt: str, keys: set[int]) -> Optional[list[Any]]:
        """按自然周期计算 [min, max] 区间内的缺失周期。date 无交易日历则不判断。"""
        if fmt not in ("year", "month") or len(keys) < 2:
            return None
        ordered = sorted(keys)
        full = set(range(ordered[0], ordered[-1] + 1))
        missing = sorted(full - set(ordered))
        if fmt == "year":
            return missing
        return [self._month_key_to_str(k) for k in missing]

    # ------------------------------------------------------------------
    # 统计辅助
    # ------------------------------------------------------------------
    @staticmethod
    def _quantile(sorted_values: list[float], q: float) -> float:
        """线性插值分位数（与 numpy 默认一致）。"""
        n = len(sorted_values)
        if n == 1:
            return sorted_values[0]
        position = q * (n - 1)
        lower = int(math.floor(position))
        upper = int(math.ceil(position))
        if lower == upper:
            return sorted_values[lower]
        weight = position - lower
        return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * weight

    @staticmethod
    def _sample_std(values: list[float], mean: float) -> Optional[float]:
        n = len(values)
        if n < 2:
            return None
        variance = sum((x - mean) ** 2 for x in values) / (n - 1)
        return math.sqrt(variance)

    def _summary_stats(self, counts: list[int]) -> dict[str, Any]:
        if not counts:
            return {"min": None, "mean": None, "median": None, "max": None}
        ordered = sorted(counts)
        return {
            "min": ordered[0],
            "max": ordered[-1],
            "mean": sum(ordered) / len(ordered),
            "median": self._quantile([float(x) for x in ordered], 0.5),
        }

    def _describe_numeric_values(self, values: list[str]) -> dict[str, Any]:
        missing = 0
        invalid = 0
        nan_count = 0
        positive_inf = 0
        negative_inf = 0
        finite: list[float] = []
        for value in values:
            text = value.strip()
            if text == "":
                missing += 1
                continue
            parsed = self._try_float(text)
            if parsed is None:
                invalid += 1
                continue
            if math.isnan(parsed):
                nan_count += 1
                continue
            if math.isinf(parsed):
                if parsed > 0:
                    positive_inf += 1
                else:
                    negative_inf += 1
                continue
            finite.append(parsed)

        result: dict[str, Any] = {
            "valid_count": len(finite),
            "missing_count": missing,
            "invalid_count": invalid,
            "nan_count": nan_count,
            "positive_inf_count": positive_inf,
            "negative_inf_count": negative_inf,
        }
        if not finite:
            result.update({
                "mean": None, "sample_std": None, "min": None,
                "q25": None, "median": None, "q75": None, "max": None,
            })
            return result
        mean = sum(finite) / len(finite)
        ordered = sorted(finite)
        result.update({
            "mean": mean,
            "sample_std": self._sample_std(finite, mean),
            "min": ordered[0],
            "max": ordered[-1],
            "q25": self._quantile(ordered, 0.25),
            "median": self._quantile(ordered, 0.5),
            "q75": self._quantile(ordered, 0.75),
        })
        return result

    # ------------------------------------------------------------------
    # 八项工具内部实现
    # ------------------------------------------------------------------
    def _tool_list_files(self) -> dict[str, Any]:
        self._assert_ready()
        files = []
        for filename in self._manifest:
            path = self._directory / filename
            self._assert_file_valid(path)
            files.append({
                "filename": filename,
                "columns": self._manifest[filename],
                "size_bytes": os.path.getsize(str(path)),
            })
        return {"file_count": len(files), "files": files}

    def _tool_inspect_data(self, filename: str) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        columns = []
        for column in header:
            values = self._column_values(header, rows, column)
            info = self._infer_column(column, values)
            columns.append({"name": column, **info})
        return {
            "row_count": len(rows),
            "column_count": len(header),
            "columns": columns,
        }

    def _tool_check_missing(
        self, filename: str, columns: Optional[list[str]]
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        cols = self._resolve_columns(filename, columns, required=False)
        total = len(rows)
        column_results = []
        for column in cols:
            values = self._column_values(header, rows, column)
            empty = sum(1 for v in values if v == "")
            whitespace = sum(1 for v in values if v != "" and v.strip() == "")
            missing = empty + whitespace
            column_results.append({
                "column": column,
                "total": total,
                "missing": missing,
                "non_missing": total - missing,
                "missing_ratio": (missing / total) if total else None,
                "empty": empty,
                "whitespace_only": whitespace,
            })
        return {
            "total_rows": total,
            "rule": ("缺失值定义为空字符串或仅含空白字符的字符串；"
                     "非空但无法解析为数值的值属于非法数值而非缺失；数值 0 为正常值。"),
            "columns": column_results,
        }

    def _tool_check_duplicates(
        self, filename: str, keys: Optional[list[str]]
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        col_index = {c: i for i, c in enumerate(header)}
        total = len(rows)

        if keys is None:
            # 完全重复：按完整原始字段元组比较全部记录，空字符串保留原位置，不排除。
            seen: dict[tuple[str, ...], int] = {}
            for row in rows:
                key = tuple(row)
                seen[key] = seen.get(key, 0) + 1
            duplicate_group_count = 0
            rows_in_duplicate_groups = 0
            duplicate_rows_beyond_first = 0
            for count in seen.values():
                if count >= 2:
                    duplicate_group_count += 1
                    rows_in_duplicate_groups += count
                    duplicate_rows_beyond_first += count - 1
            return {
                "total_rows": total,
                "keys": None,
                "duplicate_group_count": duplicate_group_count,
                "rows_in_duplicate_groups": rows_in_duplicate_groups,
                "duplicate_rows_beyond_first": duplicate_rows_beyond_first,
                "missing_key_rows": 0,
                "conflict_group_count": 0,
                "note": ("keys 为空表示按完整原始记录（含空字符串、保留原始字段位置）"
                         "判断完全重复，不因字段缺失而排除记录。"),
            }

        key_cols = self._resolve_keys(filename, keys)
        key_indices = [col_index[c] for c in key_cols]
        non_key_cols = [c for c in header if c not in set(key_cols)]

        missing_key = 0
        groups: dict[tuple[str, ...], list[list[str]]] = {}
        for row in rows:
            key_values = [row[i] for i in key_indices]
            if any(v.strip() == "" for v in key_values):
                missing_key += 1
                continue
            groups.setdefault(tuple(key_values), []).append(row)

        duplicate_group_count = 0
        rows_in_duplicate_groups = 0
        duplicate_rows_beyond_first = 0
        conflict_group_count = 0
        for group_rows in groups.values():
            if len(group_rows) < 2:
                continue
            duplicate_group_count += 1
            rows_in_duplicate_groups += len(group_rows)
            duplicate_rows_beyond_first += len(group_rows) - 1
            if non_key_cols:
                signatures = {
                    tuple(row[col_index[c]] for c in non_key_cols)
                    for row in group_rows
                }
                if len(signatures) > 1:
                    conflict_group_count += 1

        return {
            "total_rows": total,
            "keys": key_cols,
            "duplicate_group_count": duplicate_group_count,
            "rows_in_duplicate_groups": rows_in_duplicate_groups,
            "duplicate_rows_beyond_first": duplicate_rows_beyond_first,
            "missing_key_rows": missing_key,
            "conflict_group_count": conflict_group_count,
            "note": ("任一联合键字段为空或仅含空白即计为缺失键记录，单独统计且不进入"
                     "重复判断；非键字段缺失不影响联合键判定；冲突组指相同联合键但"
                     "非键字段取值不一致。"),
        }

    def _tool_describe_numeric(
        self, filename: str, columns: list[str]
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        cols = self._resolve_columns(filename, columns, required=True)
        column_results = []
        for column in cols:
            values = self._column_values(header, rows, column)
            info = self._infer_column(column, values)
            if info["kind"] == "identifier":
                column_results.append({
                    "column": column,
                    "skipped": True,
                    "reason": "标识符字段，禁止直接计算均值与标准差",
                })
                continue
            if info["kind"] == "temporal":
                column_results.append({
                    "column": column,
                    "skipped": True,
                    "reason": "时间字段，请使用 check_time_range 查看范围",
                })
                continue
            stats = self._describe_numeric_values(values)
            stats["column"] = column
            stats["skipped"] = False
            column_results.append(stats)
        return {
            "columns": column_results,
            "note": ("统计基于有限有效数值；标准差为样本标准差(ddof=1)，分位数为线性插值；"
                     "不缩尾、不删异常、不填补缺失；浮点结果适用于数据探索，"
                     "金额精确到分的正式计算应使用适当精度方案。"),
        }

    def _tool_check_time_range(
        self, filename: str, time_column: str
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        self._resolve_columns(filename, [time_column], required=True)
        values = self._column_values(header, rows, time_column)

        missing = sum(1 for v in values if v.strip() == "")
        non_empty = [v for v in values if v.strip() != ""]
        fmt = self._detect_time_format(non_empty)

        if fmt is None:
            if not non_empty:
                note = "时间字段无非空值，无法判断时间频率。"
                invalid_count = 0
            else:
                note = ("时间字段包含无法可靠识别或相互冲突的时间频率，"
                        "未做范围与缺口判断，不猜测日期格式。")
                invalid_count = len(non_empty)
            return {
                "time_column": time_column,
                "format": "unknown",
                "valid_count": 0,
                "missing_count": missing,
                "invalid_count": invalid_count,
                "earliest": None,
                "latest": None,
                "distinct_period_count": None,
                "period_counts": [],
                "gap_count": None,
                "gaps": None,
                "note": note,
            }

        valid_keys: list[tuple[int, str]] = []
        invalid = 0
        period_map: dict[str, list[Any]] = {}
        for value in values:
            text = value.strip()
            if text == "":
                continue
            kind, sort_key, norm = self._parse_time_value(text)
            if kind == fmt and sort_key is not None:
                valid_keys.append((sort_key, norm))
                previous = period_map.get(norm)
                if previous is None:
                    period_map[norm] = [sort_key, 1]
                else:
                    previous[1] += 1
            else:
                invalid += 1

        valid_keys.sort()
        earliest = self._period_output(fmt, valid_keys[0][1]) if valid_keys else None
        latest = self._period_output(fmt, valid_keys[-1][1]) if valid_keys else None
        period_counts = [
            {"period": self._period_output(fmt, norm), "count": count}
            for norm, (sort_key, count) in sorted(
                period_map.items(), key=lambda item: item[1][0]
            )
        ]
        gaps = self._natural_gaps(fmt, {k for k, _ in valid_keys})

        if fmt == "year":
            gap_note = "以自然年判断相邻期缺口。"
        elif fmt == "month":
            gap_note = "以自然年月判断跨年连续性缺口。"
        else:
            gap_note = "日期型数据缺乏交易日历，不将周末与节假日判为缺失交易日，未做缺口判断。"

        return {
            "time_column": time_column,
            "format": fmt,
            "valid_count": len(valid_keys),
            "missing_count": missing,
            "invalid_count": invalid,
            "earliest": earliest,
            "latest": latest,
            "distinct_period_count": len(period_map),
            "period_counts": period_counts,
            "gap_count": len(gaps) if gaps is not None else None,
            "gaps": gaps,
            "note": gap_note,
        }

    def _tool_check_panel(
        self, filename: str, entity_column: str, time_column: str
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        self._resolve_columns(filename, [entity_column, time_column], required=True)
        entities = self._column_values(header, rows, entity_column)
        times = self._column_values(header, rows, time_column)

        non_empty_times = [t for t in times if t.strip() != ""]
        fmt = self._detect_time_format(non_empty_times)

        total = len(rows)
        missing_key = 0
        invalid_time = 0
        all_entities: set[str] = set()
        valid_keys: list[tuple[str, int]] = []
        for entity_raw, time_raw in zip(entities, times):
            entity = entity_raw.strip()
            time_text = time_raw.strip()
            if entity != "":
                all_entities.add(entity_raw)
            if entity == "" or time_text == "":
                missing_key += 1
                continue
            kind, sort_key, _norm = self._parse_time_value(time_text)
            if kind == fmt and sort_key is not None:
                valid_keys.append((entity_raw, sort_key))
            else:
                invalid_time += 1

        unique_keys: set[tuple[str, int]] = set()
        duplicate_key_records = 0
        entity_periods: dict[str, set[int]] = {}
        for entity_raw, sort_key in valid_keys:
            key = (entity_raw, sort_key)
            if key in unique_keys:
                duplicate_key_records += 1
            else:
                unique_keys.add(key)
            entity_periods.setdefault(entity_raw, set()).add(sort_key)

        distinct_periods = len({k for _, k in valid_keys})
        period_counts = [len(s) for s in entity_periods.values()]

        balanced: Optional[bool]
        if not entity_periods:
            balanced = None
        else:
            reference = next(iter(entity_periods.values()))
            balanced = all(s == reference for s in entity_periods.values())

        if fmt in ("year", "month"):
            gap_entities = 0
            for periods in entity_periods.values():
                gaps = self._natural_gaps(fmt, periods)
                if gaps is not None and len(gaps) > 0:
                    gap_entities += 1
        else:
            gap_entities = None

        return {
            "entity_column": entity_column,
            "time_column": time_column,
            "time_format": fmt,
            "total_observations": total,
            "valid_key_records": len(valid_keys),
            "distinct_entities": len(all_entities),
            "entities_with_valid_periods": len(entity_periods),
            "entities_without_valid_time": len(all_entities) - len(entity_periods),
            "distinct_periods": distinct_periods,
            "valid_unique_keys": len(unique_keys),
            "duplicate_key_records": duplicate_key_records,
            "missing_key_records": missing_key,
            "invalid_time_records": invalid_time,
            "periods_per_entity": self._summary_stats(period_counts),
            "balanced_panel": balanced,
            "entities_with_internal_gap": gap_entities,
            "note": ("有效实体指至少含一个有效(实体,时间)键的实体；平衡性基于去重后的"
                     "有效实体时间键集合是否完全一致；重复键与内部缺口分别单独报告；"
                     "内部缺口以自然年/自然月判断，日期型数据不做缺口判断；"
                     "仅有缺失或无效时间的实体不计入时期分布与平衡性。"),
        }

    def _tool_check_quality(
        self,
        filename: str,
        columns: Optional[list[str]],
        expected_types: Optional[dict[str, str]],
    ) -> dict[str, Any]:
        header, rows = self._read_file(filename)
        cols = self._resolve_columns(filename, columns, required=False)
        if expected_types is not None:
            for column in expected_types:
                if column not in header:
                    raise _ToolError(
                        "UNKNOWN_COLUMN",
                        f"expected_types 中的字段 {_brief(column, 40)} 不属于当前文件授权字段",
                    )

        column_results = []
        for column in cols:
            values = self._column_values(header, rows, column)
            info = self._infer_column(column, values)
            empty = sum(1 for v in values if v == "")
            whitespace = sum(1 for v in values if v != "" and v.strip() == "")
            missing = empty + whitespace
            invalid = 0
            non_finite = 0
            numeric_valid = 0
            leading_trailing = 0
            for value in values:
                text = value.strip()
                if text == "":
                    continue
                if text != value:
                    leading_trailing += 1
                parsed = self._try_float(text)
                if parsed is None:
                    invalid += 1
                elif not math.isfinite(parsed):
                    non_finite += 1
                else:
                    numeric_valid += 1

            type_mixed = numeric_valid > 0 and invalid > 0
            anomalies: list[dict[str, Any]] = []
            if leading_trailing > 0:
                anomalies.append({"type": "前导或尾随空白", "count": leading_trailing})
            if info["kind"] == "identifier":
                lengths = {len(v.strip()) for v in values if v.strip() != ""}
                if len(lengths) > 1:
                    anomalies.append({"type": "标识符长度不一致", "count": len(lengths)})
            if numeric_valid > 0 or invalid > 0:
                separated = sum(
                    1 for v in values
                    if re.fullmatch(r"[+-]?\d{1,3}(,\d{3})+(\.\d+)?", v.strip())
                )
                if separated > 0:
                    anomalies.append({"type": "疑似千分位分隔符", "count": separated})

            column_results.append({
                "column": column,
                "inferred_type": info["inferred_type"],
                "empty_count": empty,
                "whitespace_count": whitespace,
                "missing_count": missing,
                "invalid_numeric_count": invalid,
                "non_finite_count": non_finite,
                "type_mixed": type_mixed,
                "format_anomalies": anomalies,
            })

        data: dict[str, Any] = {
            "total_rows": len(rows),
            "columns": column_results,
            "duplicate_hint": self._full_row_duplicate_hint(rows),
            "rule": ("空值=空字符串；空白字符串=仅含空白；非法数值=非空且无法解析为有限数值；"
                     "非有限数值=可解析为浮点但为 NaN/±Inf；"
                     "不将负利润、负权益、高杠杆或极端收益等经济现象直接判为错误。"),
        }
        if expected_types is not None:
            data["type_mismatches"] = self._expected_type_mismatches(
                column_results, expected_types
            )
        return data

    @staticmethod
    def _full_row_duplicate_hint(rows: list[list[str]]) -> dict[str, int]:
        seen: dict[tuple[str, ...], int] = {}
        for row in rows:
            key = tuple(row)
            seen[key] = seen.get(key, 0) + 1
        duplicate_group_count = 0
        rows_in_duplicate_groups = 0
        for count in seen.values():
            if count >= 2:
                duplicate_group_count += 1
                rows_in_duplicate_groups += count
        return {
            "duplicate_group_count": duplicate_group_count,
            "rows_in_duplicate_groups": rows_in_duplicate_groups,
        }

    @staticmethod
    def _expected_type_mismatches(
        column_results: list[dict[str, Any]], expected_types: dict[str, str]
    ) -> list[dict[str, str]]:
        canonical = {
            "identifier": "identifier",
            "year": "temporal", "month": "temporal", "date": "temporal",
            "integer": "numeric", "number": "numeric",
            "text": "text", "mixed": "mixed", "unknown": "unknown",
        }
        by_column = {item["column"]: item["inferred_type"] for item in column_results}
        mismatches = []
        for column, expected in expected_types.items():
            actual = by_column.get(column, "unknown")
            compatible = False
            if expected in ("numeric", "数值"):
                compatible = canonical.get(actual) == "numeric"
            elif expected in ("integer", "整数"):
                compatible = actual == "integer"
            elif expected in ("number", "float", "浮点"):
                compatible = actual in ("integer", "number")
            elif expected in ("identifier", "id", "标识符"):
                compatible = actual == "identifier"
            elif expected in ("temporal", "时间"):
                compatible = canonical.get(actual) == "temporal"
            elif expected in ("text", "string", "文本"):
                compatible = actual == "text"
            elif expected in ("year", "month", "date"):
                compatible = actual == expected
            else:
                compatible = actual == expected
            if not compatible:
                mismatches.append({
                    "column": column,
                    "expected": expected,
                    "actual": actual,
                })
        return mismatches

    # ------------------------------------------------------------------
    # 统一分发接口
    # ------------------------------------------------------------------
    def call(self, tool_name: Any, arguments: Any = None) -> dict[str, Any]:
        """受控工具分发，仅允许白名单内八项工具，并做参数校验。"""
        if not isinstance(tool_name, str) or not tool_name.strip():
            return self._error(None, "UNKNOWN_TOOL", "工具名称必须是非空字符串")
        spec = _TOOL_SPECS.get(tool_name)
        if spec is None:
            return self._error(tool_name, "UNKNOWN_TOOL", "未知工具名称")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return self._error(tool_name, "INVALID_ARGUMENTS", "arguments 必须是对象")
        try:
            self._validate_call_arguments(tool_name, arguments, spec)
        except _ToolError as exc:
            return self._error(tool_name, exc.code, exc.message)

        if tool_name == "list_files":
            return self.list_files()
        if tool_name == "inspect_data":
            return self.inspect_data(arguments["filename"])
        if tool_name == "check_missing":
            return self.check_missing(arguments["filename"], arguments.get("columns"))
        if tool_name == "check_duplicates":
            return self.check_duplicates(arguments["filename"], arguments.get("keys"))
        if tool_name == "describe_numeric":
            return self.describe_numeric(arguments["filename"], arguments["columns"])
        if tool_name == "check_time_range":
            return self.check_time_range(arguments["filename"], arguments["time_column"])
        if tool_name == "check_panel":
            return self.check_panel(
                arguments["filename"], arguments["entity_column"], arguments["time_column"]
            )
        if tool_name == "check_quality":
            return self.check_quality(
                arguments["filename"],
                arguments.get("columns"),
                arguments.get("expected_types"),
            )
        return self._error(tool_name, "UNKNOWN_TOOL", "未知工具名称")

    def _validate_call_arguments(
        self, tool_name: str, arguments: dict[str, Any], spec: dict[str, Any]
    ) -> None:
        allowed = spec["params"]
        required = set(spec["required"])
        for key in arguments:
            if key not in allowed:
                raise _ToolError(
                    "INVALID_ARGUMENTS", f"存在未知参数: {_brief(key, 40)}"
                )
        for key in required:
            if key not in arguments:
                raise _ToolError("INVALID_ARGUMENTS", f"缺少必需参数: {key}")
        for key, value in arguments.items():
            self._check_param_type(key, value, allowed[key], key in required)

    def _check_param_type(
        self, name: str, value: Any, ptype: str, required: bool
    ) -> None:
        if value is None:
            if required:
                raise _ToolError("INVALID_ARGUMENTS", f"参数 {name} 不能为空")
            return
        if ptype == "str":
            if not isinstance(value, str) or not value.strip():
                raise _ToolError("INVALID_ARGUMENTS", f"参数 {name} 必须是非空字符串")
        elif ptype == "str_list":
            if not isinstance(value, list) or not all(
                isinstance(x, str) and x.strip() for x in value
            ):
                raise _ToolError("INVALID_ARGUMENTS", f"参数 {name} 必须是字符串数组")
            if len(set(value)) != len(value):
                raise _ToolError("DUPLICATE_COLUMNS", f"参数 {name} 存在重复项")
        elif ptype == "dict_str_str":
            if not isinstance(value, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in value.items()
            ):
                raise _ToolError(
                    "INVALID_ARGUMENTS", f"参数 {name} 必须是字符串到字符串的对象"
                )

    # ------------------------------------------------------------------
    # 公共接口（直接调用）
    # ------------------------------------------------------------------
    def list_files(self) -> dict[str, Any]:
        """列出当前工作区授权可用的 CSV 输入。"""
        return self._dispatch("list_files", None, self._tool_list_files)

    def inspect_data(self, filename: str) -> dict[str, Any]:
        """返回单个授权 CSV 的数据结构概览（行数、列数、字段与推断类型）。"""
        return self._dispatch("inspect_data", filename, self._tool_inspect_data, filename)

    def check_missing(
        self, filename: str, columns: Optional[list[str]] = None
    ) -> dict[str, Any]:
        """检查指定字段或全部授权字段的缺失情况。"""
        return self._dispatch("check_missing", filename, self._tool_check_missing, filename, columns)

    def check_duplicates(
        self, filename: str, keys: Optional[list[str]] = None
    ) -> dict[str, Any]:
        """检查完全重复记录或指定联合键的重复记录。"""
        return self._dispatch("check_duplicates", filename, self._tool_check_duplicates, filename, keys)

    def describe_numeric(self, filename: str, columns: list[str]) -> dict[str, Any]:
        """对明确指定的数值字段生成描述性统计。"""
        return self._dispatch("describe_numeric", filename, self._tool_describe_numeric, filename, columns)

    def check_time_range(
        self, filename: str, time_column: str
    ) -> dict[str, Any]:
        """识别指定时间字段的观测范围与时间分布。"""
        return self._dispatch("check_time_range", filename, self._tool_check_time_range, filename, time_column)

    def check_panel(
        self, filename: str, entity_column: str, time_column: str
    ) -> dict[str, Any]:
        """检查金融面板数据的基本结构。"""
        return self._dispatch("check_panel", filename, self._tool_check_panel, filename, entity_column, time_column)

    def check_quality(
        self,
        filename: str,
        columns: Optional[list[str]] = None,
        expected_types: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        """检查指定字段的数据质量。"""
        return self._dispatch(
            "check_quality", filename, self._tool_check_quality,
            filename, columns, expected_types,
        )

    # ------------------------------------------------------------------
    # 结果封装、清洗与长度控制
    # ------------------------------------------------------------------
    def _dispatch(
        self, tool_name: str, filename: Optional[str], func: Any, *args: Any
    ) -> dict[str, Any]:
        try:
            data = func(*args)
            return self._finalize(tool_name, filename, data)
        except _ToolError as exc:
            return self._error(tool_name, exc.code, exc.message)
        except Exception:
            # 内部系统性错误：保留给可信控制端诊断，不向模型泄露堆栈。
            traceback.print_exc()
            return self._error(
                tool_name, "INTERNAL_ERROR", "工具执行发生内部错误，请调整参数后重试"
            )

    def _error(
        self, tool_name: Optional[str], code: str, message: str
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ok": False,
            "error": {"code": code, "message": _brief(message, 200)},
        }
        if isinstance(tool_name, str) and tool_name.strip() and len(tool_name) <= 60:
            result["tool"] = tool_name
        return result

    def _finalize(
        self, tool_name: str, filename: Optional[str], data: dict[str, Any]
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"ok": True, "tool": tool_name, "data": data}
        if filename is not None:
            result["file"] = filename
        result["warnings"] = []
        result["truncated"] = False
        result = self._sanitize(result)
        return self._enforce_char_limit(result)

    def _sanitize(self, obj: Any) -> Any:
        """将结果转换为标准 JSON 可序列化对象，非有限浮点转为 null。"""
        if isinstance(obj, dict):
            return {k: self._sanitize(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self._sanitize(v) for v in obj]
        if isinstance(obj, bool):
            return obj
        if isinstance(obj, int):
            return obj
        if isinstance(obj, float):
            return obj if math.isfinite(obj) else None
        return obj

    def _json_length(self, obj: Any) -> int:
        try:
            return len(json.dumps(obj, ensure_ascii=False, allow_nan=False))
        except (TypeError, ValueError):
            return self.max_chars + 1

    def _collect_lists(
        self, node: Any, path: tuple[Any, ...], out: list[tuple[tuple[Any, ...], list[Any]]]
    ) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                self._collect_lists(value, path + (key,), out)
        elif isinstance(node, list):
            out.append((path, node))
            for index, value in enumerate(node):
                self._collect_lists(value, path + (index,), out)

    @staticmethod
    def _label(path: tuple[Any, ...]) -> str:
        for part in reversed(path):
            if isinstance(part, str):
                return part
        return "明细"

    def _enforce_char_limit(self, result: dict[str, Any]) -> dict[str, Any]:
        """对成功/错误结果统一实施结构化长度上限，保证不超过 max_chars。"""
        if self._json_length(result) <= self.max_chars:
            return result

        result["truncated"] = True
        data = result.get("data")
        data_lists: list[tuple[tuple[Any, ...], list[Any]]] = []
        if isinstance(data, dict):
            self._collect_lists(data, (), data_lists)
        warnings = result.setdefault("warnings", [])
        omitted: dict[tuple[Any, ...], int] = {}

        def over() -> bool:
            return self._json_length(result) > self.max_chars

        def biggest(candidates):
            return max(
                candidates,
                key=lambda pl: len(json.dumps(pl[1], ensure_ascii=False, allow_nan=False)),
            )

        # 阶段1：裁剪 data 中的明细列表，优先保留核心指标。
        while over():
            candidates = [(p, l) for p, l in data_lists if l]
            if not candidates:
                break
            path, target = biggest(candidates)
            drop = max(1, len(target) // 10)
            del target[-drop:]
            omitted[path] = omitted.get(path, 0) + drop

        if omitted:
            warnings.append("结果超出长度上限，已截断明细：" + "、".join(
                f"{self._label(p)}省略{n}项" for p, n in omitted.items()
            ))

        # 阶段2：加入截断说明后继续收尾，必要时继续裁剪 data 或最早警告。
        while over():
            candidates = [(p, l) for p, l in data_lists if l]
            if candidates:
                path, target = biggest(candidates)
                del target[-max(1, len(target) // 10):]
                continue
            if len(warnings) > 1:
                warnings.pop(0)
                continue
            break

        if over():
            return self._error(
                result.get("tool"), "RESULT_TOO_LARGE",
                "结果无法在长度上限内完整表达，请减少请求字段或分批查询",
            )
        return result
