"""FA v2 离线原型 B（r2）：两个金融核对纯函数（严格证据版）。

r2 相对 r1 的严格化
------------------
1. numeric 只反映数值证据，method 只反映方法证据；总判定 total 按
   “明确冲突 > 证据不足 > 两者相符”给出唯一结论。status 保留为 total 的别名。
2. 模型自报 / 原表独立复算 / 执行器观测三条来源严格分开；本原型无执行器观测，
   恒为 NOT_AVAILABLE，不声称验证过任何代码执行。
3. 月度组合增加显式“形成月→持有月”映射，按规定先定成员再按证券与持有自然月
   左接；逐月核对形成名单、有效名单、有效数、缺失数，保留匿名集合差异。
4. ROA 支持期末法与相邻自然年末平均法；仅声明口径、分母缺失或不可解析时不判
   方法通过；区分“已声明输入完整却报数”与“上年资料不完整导致不可判”。
5. 差异在原始 Decimal 上计算，展示最后舍入；非有限值、极端指数、畸形月份、
   不可哈希字段、非法容差等一律返回固定原因，不回显自由文本、不抛异常。
"""

from __future__ import annotations

import datetime
import re
from decimal import Decimal, InvalidOperation, localcontext
from typing import Any, Optional

RULE_ASSET = "asset_return_v1"
RULE_PORTFOLIO = "portfolio_month_v1"

TOTALS = frozenset({"PASS", "CONFLICT", "UNKNOWN"})
NUMERIC = frozenset({"MATCH", "MISMATCH", "UNKNOWN"})
METHOD = frozenset({"MATCH", "MISMATCH", "UNVERIFIABLE", "UNKNOWN"})
SOURCE_TYPES = frozenset({"MODEL_SELF_REPORT",
                          "INDEPENDENT_TABLE_RECOMPUTE", "NOT_AVAILABLE"})

AMOUNT_UNITS = {"CNY_YUAN": Decimal(1), "CNY_10K": Decimal(10000),
                "CNY_100M": Decimal(100000000)}
RATIO_UNITS = {"PERCENT": Decimal(100), "DECIMAL": Decimal(1)}
BASES = frozenset({"PERIOD_END", "AVERAGE_TWO_YEAR_END"})
MISSING_POLICIES = frozenset({"REJECT"})
PORTFOLIO_MISSING = frozenset({"EXCLUDE_AND_COUNT", "REQUIRE_COMPLETE"})
NULL_POLICIES = frozenset({"FORBID", "ALLOW_AS_MISSING"})
WEIGHTINGS = frozenset({"EQUAL"})
DELTAS = frozenset({"A_MINUS_B", "B_MINUS_A"})
COMPLETENESS = frozenset({"DECLARED_COMPLETE", "UNKNOWN"})

NUMERIC_EVIDENCE_VERSION = "numeric_evidence_v2"
NUMERIC_MIGRATION = ("reported_* 由归一值改为原申报值；归一值见 normalized_*；"
                     "百分比收益与百分点差值按各自单位分列")

DEFAULT_TOLERANCE = Decimal("0.000001")
DISPLAY_PLACES = Decimal("0.000001")
_MAX_ABS = Decimal("1e24")

PENDING = frozenset({
    "INVALID_CONVENTION", "INVALID_TABLE", "INVALID_REPORTED",
    "RULE_VERSION_INVALID", "TARGET_INVALID", "AS_OF_INVALID",
    "TOLERANCE_INVALID", "UNIT_UNKNOWN", "DUPLICATE_KEY", "SAMPLE_NOT_FOUND",
    "TARGET_MISMATCH", "MISSING_PROFIT", "MISSING_ASSETS",
    "DENOMINATOR_NON_POSITIVE", "DENOMINATOR_UNAVAILABLE",
    "INPUT_INCOMPLETE_BUT_REPORTED", "REPORTED_VALUE_MISSING",
    "REPORTED_UNIT_MISSING", "REPORTED_VALUE_INVALID", "VALUE_OUT_OF_RANGE",
    "METHOD_EVIDENCE_ABSENT", "METHOD_DECLARATION_INVALID",
    "DENOMINATOR_EVIDENCE_ABSENT", "DENOMINATOR_EVIDENCE_INVALID",
    "DENOMINATOR_EVIDENCE_MISMATCH", "NUMERIC_MISMATCH", "METHOD_MISMATCH",
    "NUMERIC_EVIDENCE_INSUFFICIENT",
    "MISSING_FORMATION", "MISSING_MEMBERSHIP", "MAPPING_INVALID",
    "MEMBER_LIST_ABSENT", "MEMBER_SET_MISMATCH", "VALID_SET_MISMATCH",
    "VALID_LIST_ABSENT",
    "COUNT_MISMATCH", "WEIGHTING_MISMATCH", "DELTA_DIRECTION_MISMATCH",
    "MISSING_POLICY_MISMATCH", "EMPTY_GROUP_ZERO_FILLED",
    "NULL_NOT_ALLOWED", "NULL_DELTA_EMPTY_GROUP", "INCOMPLETE_DATA_UNDER_CONTRACT",
    "REPORTED_MONTH_UNKNOWN", "REPORTED_MONTH_MISSING",
    "MONTH_INVALID", "RETURN_INVALID", "EXPLICIT_MISSING", "ROW_MISSING",
    "ZERO_RETURN_VALID", "UNIT_MISMATCH", "REPORTED_METHOD_PARTIAL",
    "RULE_INVALID",
})

MONTH_CLASSES = frozenset({"VALID_ZERO", "VALID", "ROW_MISSING",
                           "EXPLICIT_MISSING", "INVALID"})


def _bounded(parsed):
    """统一限制数值量级：用 adjusted() 判断，避免 abs() 触发 Decimal 溢出。"""
    if parsed is None or not parsed.is_finite():
        return None
    if parsed == 0:
        return parsed
    try:
        if parsed.adjusted() > 24:
            return None
    except (InvalidOperation, ValueError):
        return None
    return parsed


def _decimal(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        return _bounded(value)
    if isinstance(value, int):
        try:
            return _bounded(Decimal(value))
        except (InvalidOperation, ValueError, MemoryError):
            return None
    if isinstance(value, float):
        try:
            return _bounded(Decimal(str(value)))
        except (InvalidOperation, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text or len(text) > 64:
            return None
        try:
            return _bounded(Decimal(text))
        except (InvalidOperation, ValueError):
            return None
    return None


def _fmt(value):
    if value is None:
        return None
    try:
        return f"{value.quantize(DISPLAY_PLACES):f}"
    except (InvalidOperation, ValueError, OverflowError):
        return None


def _ratio(value, unit):
    if value is None or unit not in RATIO_UNITS:
        return None
    return value / RATIO_UNITS[unit] * RATIO_UNITS[unit]


def _divides(numerator, denominator):
    if numerator is None or denominator is None or denominator == 0:
        return None
    try:
        with localcontext() as context:
            context.prec = 50
            return numerator / denominator
    except (InvalidOperation, ZeroDivisionError, OverflowError):
        return None


def _diff(left, right):
    if left is None or right is None:
        return None
    try:
        with localcontext() as context:
            context.prec = 50
            return abs(left - right)
    except (InvalidOperation, OverflowError):
        return None


_ASCII_MONTH = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])$")
_ASCII_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


def _valid_month(value):
    """月份只接受 ASCII 的 YYYY-MM，拒绝全角、上标等非 ASCII 数字。"""
    return isinstance(value, str) and bool(_ASCII_MONTH.fullmatch(value))


def _valid_date_components(value):
    if not isinstance(value, str) or not _ASCII_DATE.fullmatch(value):
        return None
    try:
        return datetime.date(int(value[:4]), int(value[5:7]), int(value[8:10]))
    except ValueError:
        return None


def _valid_date(value):
    """日期按真实日历校验：2024-02-31 之类不是合法日期。"""
    return _valid_date_components(value) is not None


def _tolerance(convention):
    raw = convention.get("tolerance")
    value = _decimal(raw) if raw is not None else DEFAULT_TOLERANCE
    if value is None or value < 0:
        return None
    return value


def _sources():
    return {"reported": "MODEL_SELF_REPORT",
            "recomputed": "INDEPENDENT_TABLE_RECOMPUTE",
            "executor_observed": "NOT_AVAILABLE"}


def _result(check, rule):
    return {
        "check": check,
        # 规则版本只回显合法枚举，任何其它文本一律不原样输出。
        "rule_version": rule if rule in (RULE_ASSET, RULE_PORTFOLIO) else "UNKNOWN",
        "status": "UNKNOWN",
        "total": "UNKNOWN",
        "numeric": "UNKNOWN",
        "method": "UNKNOWN",
        "sample": {},
        "unit": {},
        "convention": {},
        "reported": {},
        "recomputed": {},
        "evidence": {},
        "sources": _sources(),
        "pending": [],
    }


def _finish(result, numeric, method, pending):
    result["numeric"] = numeric if numeric in NUMERIC else "UNKNOWN"
    result["method"] = method if method in METHOD else "UNKNOWN"
    result["pending"] = _dedupe(pending)
    if "MISMATCH" in (result["numeric"], result["method"]):
        total = "CONFLICT"
    elif result["numeric"] == "MATCH" and result["method"] == "MATCH":
        total = "PASS"
    else:
        total = "UNKNOWN"
    result["total"] = total
    result["status"] = total
    return result


def _dedupe(values):
    out = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


# ---------------------------------------------------------------------------
# 核对 1：资产收益率
# ---------------------------------------------------------------------------
def _asset_convention(convention):
    pending = []
    if not isinstance(convention, dict):
        return False, ["INVALID_CONVENTION"]
    if convention.get("rule_version") != RULE_ASSET:
        pending.append("RULE_VERSION_INVALID")
    basis = convention.get("denominator_basis")
    if not isinstance(basis, str) or basis not in BASES:
        pending.append("INVALID_CONVENTION")
    table_unit = convention.get("table_unit")
    if not isinstance(table_unit, str) or table_unit not in AMOUNT_UNITS:
        pending.append("UNIT_UNKNOWN")
    ratio_unit = convention.get("ratio_unit")
    if not isinstance(ratio_unit, str) or ratio_unit not in RATIO_UNITS:
        pending.append("UNIT_UNKNOWN")
    # 先做类型检查再查集合：列表、字典等非法类型返回固定原因，不抛 TypeError。
    missing_policy = convention.get("missing_policy", "REJECT")
    if not isinstance(missing_policy, str)             or missing_policy not in MISSING_POLICIES:
        pending.append("INVALID_CONVENTION")
    completeness = convention.get("completeness", "UNKNOWN")
    if not isinstance(completeness, str) or completeness not in COMPLETENESS:
        pending.append("INVALID_CONVENTION")
    if "as_of" in convention and not _valid_date(convention.get("as_of")):
        pending.append("AS_OF_INVALID")
    if _tolerance(convention) is None:
        pending.append("TOLERANCE_INVALID")
    target = convention.get("target")
    if not isinstance(target, dict) \
            or not isinstance(target.get("company"), str) \
            or not target.get("company") \
            or not isinstance(target.get("year"), int) \
            or isinstance(target.get("year"), bool):
        pending.append("TARGET_INVALID")
    return (not pending), pending


def _asset_rows(table):
    if not isinstance(table, list):
        return None, ["INVALID_TABLE"]
    rows = {}
    for row in table:
        if not isinstance(row, dict):
            return None, ["INVALID_TABLE"]
        company = row.get("company")
        year = row.get("year")
        if not isinstance(company, str) or not company \
                or not isinstance(year, int) or isinstance(year, bool):
            return None, ["INVALID_TABLE"]
        key = (company, year)
        if key in rows:
            return None, ["DUPLICATE_KEY"]
        rows[key] = row
    return rows, []


def check_asset_return_rate(convention, table, reported):
    """按显式口径复算资产收益率，并分别核验数值与方法证据。"""
    result = _result("ASSET_RETURN_RATE",
                     convention.get("rule_version")
                     if isinstance(convention, dict) else None)
    ok, pending = _asset_convention(convention)
    if not ok:
        result["pending"] = _dedupe(pending)
        return result

    basis = convention["denominator_basis"]
    table_unit = convention["table_unit"]
    ratio_unit = convention["ratio_unit"]
    completeness = convention.get("completeness", "UNKNOWN")
    tolerance = _tolerance(convention)
    target = convention["target"]
    company, year = target["company"], target["year"]
    result["convention"] = {"denominator_basis": basis,
                            "missing_policy": convention.get(
                                "missing_policy", "REJECT"),
                            "completeness": completeness,
                            "tolerance": _fmt(tolerance)}
    result["unit"] = {"table": table_unit, "ratio": ratio_unit}
    result["sample"] = {"company": company, "year": year,
                        "as_of": convention.get("as_of", "UNKNOWN")}

    rows, row_pending = _asset_rows(table)
    if rows is None:
        result["pending"] = row_pending
        return result
    if not isinstance(reported, dict):
        result["pending"] = ["INVALID_REPORTED"]
        return result
    if reported.get("company") != company or reported.get("year") != year:
        result["pending"] = ["TARGET_MISMATCH"]
        return result

    row = rows.get((company, year))
    if row is None:
        result["pending"] = ["SAMPLE_NOT_FOUND"]
        return result
    profit = _decimal(row.get("net_profit"))
    end_assets = _decimal(row.get("total_assets"))
    if profit is None:
        result["pending"] = ["MISSING_PROFIT"]
        return result
    if end_assets is None:
        result["pending"] = ["MISSING_ASSETS"]
        return result

    begin_assets = None
    if basis == "AVERAGE_TWO_YEAR_END":
        prior = rows.get((company, year - 1))
        if prior is not None:
            begin_assets = _decimal(prior.get("total_assets"))
    result["evidence"] = {
        "denominator_basis": basis,
        "profit": _fmt(profit),
        "assets_end": _fmt(end_assets),
        "assets_begin": _fmt(begin_assets),
        "amount_unit": table_unit,
        "tolerance": _fmt(tolerance),
        "display_rounding": _fmt(DISPLAY_PLACES),
    }

    reported_value = _decimal(reported.get("value"))
    reported_unit = reported.get("ratio_unit")
    declared_basis = reported.get("declared_basis")
    declared_denominator = _decimal(reported.get("denominator_value"))
    result["reported"] = {
        "value": _fmt(reported_value),
        "value_normalized": None,
        "ratio_unit": reported_unit
        if isinstance(reported_unit, str) and reported_unit in RATIO_UNITS
        else None,
        "declared_basis": declared_basis
        if isinstance(declared_basis, str) and declared_basis in BASES
        else None,
        "denominator": _fmt(declared_denominator),
    }

    # 数据是否可用于计算
    unusable = None
    if profit is None or end_assets is None:
        unusable = "MISSING_ASSETS"
    elif end_assets <= 0:
        unusable = "DENOMINATOR_NON_POSITIVE"
    elif basis == "AVERAGE_TWO_YEAR_END":
        if begin_assets is None:
            unusable = "DENOMINATOR_UNAVAILABLE"
        elif begin_assets <= 0:
            unusable = "DENOMINATOR_NON_POSITIVE"

    if unusable is not None:
        pending = [unusable]
        if completeness == "DECLARED_COMPLETE" and reported_value is not None:
            pending.append("INPUT_INCOMPLETE_BUT_REPORTED")
            result["numeric"] = "UNKNOWN"
            result["method"] = "MISMATCH"
            result["pending"] = _dedupe(pending)
            result["total"] = "CONFLICT"
            result["status"] = "CONFLICT"
            return result
        result["pending"] = _dedupe(pending)
        return result

    if basis == "AVERAGE_TWO_YEAR_END":
        denominator = (begin_assets + end_assets) / Decimal(2)
    else:
        denominator = end_assets
    ratio = _divides(profit, denominator)
    if ratio is None:
        result["pending"] = ["VALUE_OUT_OF_RANGE"]
        return result
    ratio = ratio * RATIO_UNITS[ratio_unit]

    result["recomputed"] = {
        "value": _fmt(ratio),
        "value_raw": str(ratio),
        "value_rounded": _fmt(ratio),
        "denominator": _fmt(denominator),
        "profit": _fmt(profit),
        "amount_unit": table_unit,
    }

    pending = []
    numeric = "UNKNOWN"
    method = "UNKNOWN"

    if not isinstance(reported_unit, str) \
            or reported_unit not in RATIO_UNITS:
        pending.append("REPORTED_UNIT_MISSING" if reported_unit is None
                       else "UNIT_UNKNOWN")
    elif reported_value is None:
        pending.append("REPORTED_VALUE_INVALID"
                       if reported.get("value") is not None
                       else "REPORTED_VALUE_MISSING")
    else:
        normalized = reported_value / RATIO_UNITS[reported_unit] \
            * RATIO_UNITS[ratio_unit]
        result["reported"]["value_normalized"] = _fmt(normalized)
        difference = _diff(normalized, ratio)
        result["evidence"]["difference_raw"] = str(difference) \
            if difference is not None else None
        if difference is None:
            pending.append("NUMERIC_EVIDENCE_INSUFFICIENT")
        elif difference > tolerance:
            numeric = "MISMATCH"
            pending.append("NUMERIC_MISMATCH")
        else:
            numeric = "MATCH"

    if not isinstance(declared_basis, str) or not declared_basis:
        method = "UNVERIFIABLE"
        pending.append("METHOD_EVIDENCE_ABSENT")
    elif declared_basis not in BASES:
        method = "UNVERIFIABLE"
        pending.append("METHOD_DECLARATION_INVALID")
    elif declared_basis != basis:
        method = "MISMATCH"
        pending.append("METHOD_MISMATCH")
    else:
        if reported.get("denominator_value") is None:
            method = "UNVERIFIABLE"
            pending.append("DENOMINATOR_EVIDENCE_ABSENT")
        elif declared_denominator is None or declared_denominator <= 0:
            method = "UNVERIFIABLE"
            pending.append("DENOMINATOR_EVIDENCE_INVALID")
        else:
            allowed = tolerance * max(Decimal(1), abs(denominator))
            difference = _diff(declared_denominator, denominator)
            if difference is None or difference > allowed:
                method = "MISMATCH"
                pending.append("DENOMINATOR_EVIDENCE_MISMATCH")
            else:
                method = "MATCH"
    return _finish(result, numeric, method, pending)


# ---------------------------------------------------------------------------
# 核对 2：月度组合（形成月 → 持有月）
# ---------------------------------------------------------------------------
def _portfolio_convention(convention):
    pending = []
    if not isinstance(convention, dict):
        return None, ["INVALID_CONVENTION"]
    if convention.get("rule_version") != RULE_PORTFOLIO:
        pending.append("RULE_VERSION_INVALID")
    groups = convention.get("groups")
    if not isinstance(groups, list) or len(groups) != 2 \
            or not all(isinstance(item, str) and item for item in groups) \
            or groups[0] == groups[1]:
        pending.append("INVALID_CONVENTION")
        groups = None
    holding_months = convention.get("holding_months")
    if not isinstance(holding_months, list) or not holding_months:
        pending.append("MONTH_INVALID")
    elif not all(_valid_month(item) for item in holding_months):
        pending.append("MONTH_INVALID")
    elif len(set(holding_months)) != len(holding_months):
        pending.append("DUPLICATE_KEY")
    formation_map = convention.get("formation_map")
    inverse = {}
    if not isinstance(formation_map, dict) or not formation_map:
        pending.append("MAPPING_INVALID")
    else:
        for formation, holding in formation_map.items():
            if not _valid_month(formation) or not _valid_month(holding):
                pending.append("MONTH_INVALID")
                break
            if holding in inverse:
                pending.append("MAPPING_INVALID")
                break
            inverse[holding] = formation
        if isinstance(holding_months, list) and any(
                isinstance(month, str) and month not in inverse
                for month in holding_months):
            pending.append("MAPPING_INVALID")
    weighting = convention.get("weighting")
    if not isinstance(weighting, str) or weighting not in WEIGHTINGS:
        pending.append("INVALID_CONVENTION")
    delta = convention.get("delta")
    if not isinstance(delta, str) or delta not in DELTAS:
        pending.append("INVALID_CONVENTION")
    missing_policy = convention.get("missing_policy")
    if not isinstance(missing_policy, str) \
            or missing_policy not in PORTFOLIO_MISSING:
        pending.append("INVALID_CONVENTION")
    null_policy = convention.get("null_policy", "FORBID")
    if not isinstance(null_policy, str) or null_policy not in NULL_POLICIES:
        pending.append("INVALID_CONVENTION")
    ratio_unit = convention.get("ratio_unit")
    if not isinstance(ratio_unit, str) or ratio_unit not in RATIO_UNITS:
        pending.append("UNIT_UNKNOWN")
    if _tolerance(convention) is None:
        pending.append("TOLERANCE_INVALID")
    if pending or groups is None:
        return None, _dedupe(pending) or ["INVALID_CONVENTION"]
    return {"groups": groups, "holding_months": list(holding_months),
            "inverse": inverse,
            "weighting": convention["weighting"],
            "delta": convention["delta"],
            "missing_policy": convention["missing_policy"],
            "null_policy": convention.get("null_policy", "FORBID"),
            "ratio_unit": convention["ratio_unit"],
            "tolerance": _tolerance(convention)}, []


def _index_membership(membership):
    if not isinstance(membership, list):
        return None, ["INVALID_TABLE"]
    index = {}
    for row in membership:
        if not isinstance(row, dict):
            return None, ["INVALID_TABLE"]
        month = row.get("formation_month")
        group = row.get("group")
        members = row.get("members")
        if not _valid_month(month) or not isinstance(group, str) \
                or not group or not isinstance(members, list) \
                or not all(isinstance(item, str) and item for item in members):
            return None, ["INVALID_TABLE"]
        if len(set(members)) != len(members):
            return None, ["DUPLICATE_KEY"]
        key = (month, group)
        if key in index:
            return None, ["DUPLICATE_KEY"]
        index[key] = list(members)
    return index, []


def _index_returns(returns):
    if not isinstance(returns, list):
        return None, ["INVALID_TABLE"]
    index = {}
    for row in returns:
        if not isinstance(row, dict):
            return None, ["INVALID_TABLE"]
        month = row.get("holding_month")
        code = row.get("code")
        if not _valid_month(month) or not isinstance(code, str) or not code:
            return None, ["INVALID_TABLE"]
        key = (month, code)
        if key in index:
            return None, ["DUPLICATE_KEY"]
        if "return" not in row or row.get("return") is None:
            index[key] = ("EXPLICIT_MISSING", None)
            continue
        value = _decimal(row.get("return"))
        if value is None:
            index[key] = ("INVALID", None)
        elif value == 0:
            index[key] = ("VALID_ZERO", value)
        else:
            index[key] = ("VALID", value)
    return index, []


def _mean(values):
    if not values:
        return None
    total = Decimal(0)
    for value in values:
        total += value
    try:
        with localcontext() as context:
            context.prec = 50
            return total / Decimal(len(values))
    except (InvalidOperation, ZeroDivisionError, OverflowError):
        return None


def _set_diff(reported, recomputed):
    reported_set = set(reported)
    recomputed_set = set(recomputed)
    return {
        "shared": len(reported_set & recomputed_set),
        "only_reported": len(reported_set - recomputed_set),
        "only_recomputed": len(recomputed_set - reported_set),
    }


def _explicit_null(row, key):
    """只有键存在且值显式为 null 才算“显式空值”，缺键一律不算。"""
    return key in row and row.get(key) is None


def _compare_month(evidence, row, recomputed, convention, pending):
    """单月数值比对；返回 (状态, 空值证据)。

    缺键与显式空值严格分开：缺键记 REPORTED_VALUE_MISSING 并阻断合同符合；
    空值证据只在本月记录，最终合同状态留到数值与方法证据全部核对后判定。
    """
    null_info = {"empty_legs": [], "allowed": False, "blocked": False}
    unit = row.get("ratio_unit")
    if unit is None:
        # 行内未声明单位时，按约定中已显式声明的比率单位换算。
        unit = convention["ratio_unit"]
    elif not isinstance(unit, str) or unit not in RATIO_UNITS:
        pending.append("UNIT_UNKNOWN")
        null_info["blocked"] = True
        return "UNKNOWN", null_info
    status = "MATCH"
    evidence["reported_unit"] = unit
    evidence["normalized_unit"] = convention["ratio_unit"]
    scale = RATIO_UNITS[convention["ratio_unit"]] / RATIO_UNITS[unit]
    allow_null = convention["null_policy"] == "ALLOW_AS_MISSING"
    for field_name in ("mean_a", "mean_b", "delta"):
        expected = recomputed.get(field_name)
        if field_name not in row:
            pending.append("REPORTED_VALUE_MISSING")
            null_info["blocked"] = True
            if status == "MATCH":
                status = "UNKNOWN"
            continue
        raw = row.get(field_name)
        if raw is None:
            if expected is None:
                if allow_null:
                    # 约定允许空值：先记录证据，整月核对完成后再定合同状态。
                    pending.append("NULL_DELTA_EMPTY_GROUP")
                    null_info["allowed"] = True
                else:
                    pending.append("NULL_NOT_ALLOWED")
                if status == "MATCH":
                    status = "UNKNOWN"
            else:
                pending.append("REPORTED_VALUE_MISSING")
                null_info["blocked"] = True
                if status == "MATCH":
                    status = "UNKNOWN"
            continue
        reported_value = _decimal(raw)
        if reported_value is None:
            pending.append("REPORTED_VALUE_INVALID")
            return "MISMATCH", null_info
        if expected is None:
            pending.append("EMPTY_GROUP_ZERO_FILLED"
                           if reported_value == 0 else "NUMERIC_MISMATCH")
            return "MISMATCH", null_info
        normalized = reported_value * scale
        difference = _diff(normalized, expected)
        # numeric_evidence_v2：申报值按原单位保存，归一值单列，不再混在同一字段。
        # 迁移规则：旧 reported_* 存的是归一值，自本版本起改为原申报值；需要旧
        # 口径时读取 normalized_*（同值同单位）。
        evidence["reported_" + field_name] = _fmt(reported_value)
        evidence["reported_" + field_name + "_unit"] = unit
        evidence["normalized_" + field_name] = _fmt(normalized)
        evidence["normalized_" + field_name + "_unit"] = convention["ratio_unit"]
        evidence["recomputed_" + field_name] = _fmt(expected)
        evidence["tolerance_" + field_name] = _fmt(convention["tolerance"])
        evidence["raw_diff_" + field_name] = (None if difference is None
                                              else str(difference))
        if difference is None:
            pending.append("NUMERIC_EVIDENCE_INSUFFICIENT")
            if status == "MATCH":
                status = "UNKNOWN"
            continue
        if difference > convention["tolerance"]:
            pending.append("NUMERIC_MISMATCH")
            return "MISMATCH", null_info
    if allow_null and null_info["allowed"]:
        for key in ("a", "b"):
            if recomputed.get("mean_" + key) is None:
                null_info["empty_legs"].append(key)
    return status, null_info


def _contract_conforming_null(row, recomputed, null_info,
                              numeric_state, method_state):
    """整月数值与方法证据都核对完成后才判定是否符合空值约定。

    需同时满足：约定允许空值、确有空腿、空腿均值与差值两个键都在且显式为
    null、非空腿证据相符且未被判为不一致、方法名单完整且无冲突。
    """
    empty_legs = null_info.get("empty_legs") or []
    if not empty_legs or null_info.get("blocked"):
        return False
    if numeric_state == "MISMATCH" or method_state != "MATCH":
        return False
    if not _explicit_null(row, "delta"):
        return False
    for key in empty_legs:
        if not _explicit_null(row, "mean_" + key):
            return False
    for key in ("a", "b"):
        if key in empty_legs:
            continue
        # 非空腿必须真有复算均值，且其申报值已在数值比对中核对一致。
        if recomputed.get("mean_" + key) is None:
            return False
    return True


def _compare_month_method(evidence, row, members, convention, pending):
    """单月方法证据比对；返回 MATCH / MISMATCH / UNVERIFIABLE。"""
    status = "MATCH"
    declared = row.get("method")
    if not isinstance(declared, dict) or not declared:
        pending.append("METHOD_EVIDENCE_ABSENT")
        status = "UNVERIFIABLE"
    else:
        required = ("weighting", "delta", "missing_policy")
        if any(declared.get(key) is None for key in required):
            pending.append("REPORTED_METHOD_PARTIAL")
            status = "UNVERIFIABLE"
        if declared.get("weighting") is not None \
                and declared.get("weighting") != convention["weighting"]:
            pending.append("WEIGHTING_MISMATCH")
            return "MISMATCH"
        if declared.get("delta") is not None \
                and declared.get("delta") != convention["delta"]:
            pending.append("DELTA_DIRECTION_MISMATCH")
            return "MISMATCH"
        if declared.get("missing_policy") is not None \
                and declared.get("missing_policy") != convention["missing_policy"]:
            pending.append("MISSING_POLICY_MISMATCH")
            return "MISMATCH"

    for group, key in ((convention["groups"][0], "a"),
                       (convention["groups"][1], "b")):
        reported_members = row.get(f"members_{key}")
        if not isinstance(reported_members, list) \
                or not all(isinstance(item, str) and item
                           for item in reported_members) \
                or len(set(reported_members)) != len(reported_members):
            pending.append("MEMBER_LIST_ABSENT")
            if status == "MATCH":
                status = "UNVERIFIABLE"
        else:
            diff = _set_diff(reported_members, members[group])
            evidence["set_diff"]["members_" + key] = diff
            if diff["only_reported"] or diff["only_recomputed"]:
                pending.append("MEMBER_SET_MISMATCH")
                return "MISMATCH"
        reported_valid = row.get(f"valid_{key}")
        if reported_valid is None:
            # 未申报有效名单时无法核对成员级方法证据，不得判 MATCH。
            pending.append("VALID_LIST_ABSENT")
            if status == "MATCH":
                status = "UNVERIFIABLE"
        elif not isinstance(reported_valid, list) \
                or not all(isinstance(item, str) and item
                           for item in reported_valid):
            pending.append("VALID_SET_MISMATCH")
            return "MISMATCH"
        elif len(set(reported_valid)) != len(reported_valid):
            # 重复证券不得靠集合去重消失。
            pending.append("VALID_SET_MISMATCH")
            return "MISMATCH"
        else:
            diff = _set_diff(reported_valid, evidence.get("valid_list_" + key) or [])
            evidence["set_diff"]["valid_" + key] = diff
            if diff["only_reported"] or diff["only_recomputed"]:
                pending.append("VALID_SET_MISMATCH")
                return "MISMATCH"
        for count_key, evidence_key in (
                (f"n_valid_{key}", f"valid_{key}"),
                (f"n_missing_{key}", f"missing_{key}"),
        ):
            if row.get(count_key) is None:
                if isinstance(reported_valid, list):
                    # 名单已给全时人数可由名单推算，并标明来源。
                    evidence["count_source_" + key] = "DERIVED_FROM_LIST"
                continue
            reported_count = row.get(count_key)
            if not isinstance(reported_count, int) \
                    or isinstance(reported_count, bool) \
                    or reported_count != evidence.get(evidence_key):
                pending.append("COUNT_MISMATCH")
                return "MISMATCH"
    return status


def check_monthly_portfolio(convention, membership, returns, reported):
    """先按形成月定成员，再按证券与持有自然月左接收益并独立复算。"""
    result = _result("PORTFOLIO_MONTH",
                     convention.get("rule_version")
                     if isinstance(convention, dict) else None)
    config, pending = _portfolio_convention(convention)
    if config is None:
        result["pending"] = _dedupe(pending)
        return result
    result["convention"] = {"weighting": config["weighting"],
                            "delta": config["delta"],
                            "missing_policy": config["missing_policy"],
                            "null_policy": config["null_policy"],
                            "holding_months": len(config["holding_months"]),
                            "tolerance": _fmt(config["tolerance"])}
    result["unit"] = {"ratio": config["ratio_unit"]}
    result["sample"] = {"groups": list(config["groups"]),
                        "months": list(config["holding_months"])}

    member_index, member_pending = _index_membership(membership)
    if member_index is None:
        result["pending"] = member_pending
        return result
    return_index, return_pending = _index_returns(returns)
    if return_index is None:
        result["pending"] = return_pending
        return result
    if not isinstance(reported, list):
        result["pending"] = ["INVALID_REPORTED"]
        return result

    reported_by_month = {}
    for row in reported:
        if not isinstance(row, dict):
            result["pending"] = ["INVALID_REPORTED"]
            return result
        month = row.get("holding_month")
        if not _valid_month(month):
            result["pending"] = ["MONTH_INVALID"]
            return result
        if month in reported_by_month:
            result["pending"] = ["DUPLICATE_KEY"]
            return result
        reported_by_month[month] = row

    groups = config["groups"]
    pending_codes = []
    month_evidence = []
    numeric_states = []
    method_states = []

    for holding in config["holding_months"]:
        formation = config["inverse"].get(holding)
        evidence = {"holding_month": holding,
                    "formation_month": formation if formation else "UNKNOWN",
                    "set_diff": {}, "status": "PASS"}
        if formation is None:
            pending_codes.append("MISSING_FORMATION")
            evidence["status"] = "UNKNOWN"
            month_evidence.append(evidence)
            numeric_states.append("UNKNOWN")
            method_states.append("UNVERIFIABLE")
            continue
        members = {}
        missing_group = False
        for group in groups:
            group_members = member_index.get((formation, group))
            if group_members is None:
                pending_codes.append("MISSING_MEMBERSHIP")
                missing_group = True
                members[group] = []
            else:
                members[group] = list(group_members)
        if missing_group:
            evidence["status"] = "UNKNOWN"
            month_evidence.append(evidence)
            numeric_states.append("UNKNOWN")
            method_states.append("UNVERIFIABLE")
            continue

        recomputed = {}
        for group, key in ((groups[0], "a"), (groups[1], "b")):
            valid_values = []
            valid_codes = []
            missing = 0
            row_missing = 0
            explicit_missing = 0
            invalid = 0
            zero_count = 0
            for code in members[group]:
                item = return_index.get((holding, code))
                if item is None:
                    row_missing += 1
                    missing += 1
                    continue
                classification, value = item
                if classification == "VALID":
                    valid_values.append(value)
                    valid_codes.append(code)
                elif classification == "VALID_ZERO":
                    valid_values.append(value)
                    valid_codes.append(code)
                    zero_count += 1
                elif classification == "EXPLICIT_MISSING":
                    explicit_missing += 1
                    missing += 1
                else:
                    invalid += 1
            evidence["members_" + key] = len(members[group])
            evidence["valid_" + key] = len(valid_values)
            evidence["valid_list_" + key] = valid_codes
            evidence["missing_" + key] = missing
            evidence["row_missing_" + key] = row_missing
            evidence["explicit_missing_" + key] = explicit_missing
            evidence["invalid_" + key] = invalid
            evidence["zero_" + key] = zero_count
            recomputed["mean_" + key] = _mean(valid_values)
            evidence["mean_" + key] = _fmt(recomputed["mean_" + key])
            if invalid:
                pending_codes.append("RETURN_INVALID")
            if missing and config["missing_policy"] == "REQUIRE_COMPLETE":
                pending_codes.append("INCOMPLETE_DATA_UNDER_CONTRACT")

        mean_a = recomputed.get("mean_a")
        mean_b = recomputed.get("mean_b")
        delta = None
        if mean_a is not None and mean_b is not None:
            delta = mean_a - mean_b if config["delta"] == "A_MINUS_B" \
                else mean_b - mean_a
        recomputed["delta"] = _delta_abs(delta)
        evidence["delta"] = _fmt(delta)
        evidence["direction"] = config["delta"]
        month_evidence.append(evidence)

        row = reported_by_month.get(holding)
        if row is None:
            pending_codes.append("REPORTED_MONTH_MISSING")
            numeric_states.append("UNKNOWN")
            method_states.append("UNVERIFIABLE")
            evidence["status"] = "UNKNOWN"
            continue

        month_pending = []
        null_info = {"empty_legs": [], "allowed": False, "blocked": True}
        if evidence.get("invalid_a") or evidence.get("invalid_b"):
            numeric_state = "UNKNOWN"
        elif config["missing_policy"] == "REQUIRE_COMPLETE" \
                and (evidence.get("missing_a") or evidence.get("missing_b")):
            numeric_state = "UNKNOWN"
        else:
            numeric_state, null_info = _compare_month(evidence, row, recomputed,
                                                      config, month_pending)
        method_state = _compare_month_method(evidence, row, members, config,
                                             month_pending)
        if _contract_conforming_null(row, recomputed, null_info,
                                     numeric_state, method_state):
            evidence["contract"] = "CONTRACT_CONFORMING_NULL"
        for code in month_pending:
            if code not in pending_codes:
                pending_codes.append(code)
        numeric_states.append(numeric_state)
        method_states.append(method_state)
        if "MISMATCH" in (numeric_state, method_state):
            evidence["status"] = "CONFLICT"
        elif "UNKNOWN" in (numeric_state, method_state) \
                or "UNVERIFIABLE" in (numeric_state, method_state):
            evidence["status"] = "UNKNOWN"

    for month in reported_by_month:
        if month not in config["holding_months"]:
            pending_codes.append("REPORTED_MONTH_UNKNOWN")
            method_states.append("MISMATCH")

    # 整表符合需要同时满足：至少一个月按约定报空、每个预期月份都已查明且为
    # 正常通过或符合报空条件、没有合同外月份、也没有其它数值/方法冲突。
    # 逐月标记保留不动，汇总标记单独判定。
    conforming_months = any(item.get("contract") == "CONTRACT_CONFORMING_NULL"
                            for item in month_evidence)
    resolved = all(item.get("status") == "PASS"
                   or item.get("contract") == "CONTRACT_CONFORMING_NULL"
                   for item in month_evidence)
    extra_months = any(month not in config["holding_months"]
                       for month in reported_by_month)
    conflicted = ("MISMATCH" in numeric_states
                  or "MISMATCH" in method_states or extra_months)
    result["contract"] = ("CONTRACT_CONFORMING_NULL"
                          if conforming_months and resolved and not conflicted
                          else "NOT_APPLICABLE")
    result["reported"] = {"months": sorted(reported_by_month)}
    result["recomputed"] = {"months": month_evidence}
    result["evidence"] = {"ratio_unit": config["ratio_unit"],
                          "display_unit": config["ratio_unit"],
                          "direction": config["delta"],
                          "group_order": list(groups),
                          "tolerance": _fmt(config["tolerance"]),
                          "display_rounding": _fmt(DISPLAY_PLACES),
                          "numeric_evidence_version": NUMERIC_EVIDENCE_VERSION,
                          "numeric_migration": NUMERIC_MIGRATION}

    numeric = "MATCH"
    if "MISMATCH" in numeric_states:
        numeric = "MISMATCH"
    elif "UNKNOWN" in numeric_states:
        numeric = "UNKNOWN"
    method = "MATCH"
    if "MISMATCH" in method_states:
        method = "MISMATCH"
    elif "UNVERIFIABLE" in method_states or "UNKNOWN" in method_states:
        method = "UNVERIFIABLE"
    return _finish(result, numeric, method, pending_codes)


def _delta_abs(value):
    return value
