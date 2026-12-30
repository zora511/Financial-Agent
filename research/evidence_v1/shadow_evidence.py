"""金融证据（离线、只读）：把已有核验结果整理成可独立复查的证据对象。

约束
----
- 纯函数：只接收当前合成合同、表/成员/收益与申报，不使用 expect、标题等真值。
- 不补造：未提供的申报不按合同补齐，缺键与显式空值分开，方法声明缺失时
  方法证据记为不可核实。
- 不封存：synthetic=True、sealed=None、release_allowed=False；
  executor_observed 恒为 NOT_AVAILABLE，来源分为模型自报与独立复算。
- 不进入模型请求前的调用路径；仅离线生成与复查。
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os

EVIDENCE_VERSION = "finance_evidence_v1"
_MISSING = object()
_MODULES = {}


def _load(name):
    if name not in _MODULES:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            name + ".py")
        spec = importlib.util.spec_from_file_location("shadow_ev_" + name, path)
        if spec is None or spec.loader is None:
            raise ImportError(name)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULES[name] = module
    return _MODULES[name]


def _digest(value):
    raw = json.dumps(value, ensure_ascii=True, sort_keys=True,
                     separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _code_fingerprint():
    """代码指纹：只记录本证据链路两个模块的字节哈希。"""
    modules = {}
    base = os.path.dirname(os.path.abspath(__file__))
    for name in ("finance_checks.py", "shadow_evidence.py"):
        try:
            with open(os.path.join(base, name), "rb") as handle:
                modules[name] = hashlib.sha256(handle.read()).hexdigest()
        except OSError:
            modules[name] = None
    return {"algorithm": "SHA-256", "modules": modules}


def _common(result, source, inputs):
    return {
        "schema": EVIDENCE_VERSION,
        "synthetic": True,
        "sealed": None,
        "release_allowed": False,
        "check": result.get("check"),
        "rule_version": result.get("rule_version"),
        "input_version": {
            "rule": result.get("rule_version"),
            "numeric_evidence": (result.get("evidence") or {}).get(
                "numeric_evidence_version", "UNKNOWN"),
        },
        "unit": dict(result.get("unit") or {}),
        "sample": copy.deepcopy(result.get("sample") or {}),
        "sources": dict(result.get("sources") or {}),
        "source_table": source,
        "reported": copy.deepcopy(result.get("reported") or {}),
        "recomputed": copy.deepcopy(result.get("recomputed") or {}),
        "numeric": result.get("numeric"),
        "method": result.get("method"),
        "total": result.get("total"),
        "reasons": list(result.get("pending") or []),
        "pending": list(result.get("pending") or []),
        "input_fingerprint": {"algorithm": "SHA-256", "digest": _digest(inputs)},
        "code_fingerprint": _code_fingerprint(),
    }


def _asset_rows(table, company, years):
    keys = []
    for row in table if isinstance(table, list) else []:
        if not isinstance(row, dict):
            continue
        if row.get("company") != company or row.get("year") not in years:
            continue
        keys.append({"company": row.get("company"), "year": row.get("year"),
                     "fields": ["net_profit", "total_assets"]})
    return keys


def asset_evidence(convention, table, reported, *,
                   source_ref="SYNTHETIC_FIXTURE"):
    """资产收益率证据：申报值、独立复算值、方法证据与来源分开列出。"""
    finance = _load("finance_checks")
    result = finance.check_asset_return_rate(
        copy.deepcopy(convention), copy.deepcopy(table), copy.deepcopy(reported))
    target = convention.get("target") or {}
    basis = convention.get("denominator_basis")
    years = [target.get("year")]
    if basis == "AVERAGE_TWO_YEAR_END" and isinstance(target.get("year"), int):
        years.insert(0, target["year"] - 1)
    inputs = {"convention": convention, "table": table, "reported": reported}
    evidence = _common(result, {
        "ref": source_ref,
        "rows": "SYNTHETIC_ASSET_TABLE",
        "fields": ["company", "year", "net_profit", "total_assets"],
    }, inputs)
    evidence.update({
        "formula": {"expression": "net_profit / denominator * ratio",
                    "denominator_basis": basis},
        "period": {"as_of": convention.get("as_of"),
                   "target_year": target.get("year")},
        "row_keys": _asset_rows(table, target.get("company"), years),
        "null_flags": {"months": [], "table": None},
        "evidence": copy.deepcopy(result.get("evidence") or {}),
    })
    return evidence


def _reported_row(rows, month):
    if not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, dict) and row.get("holding_month") == month:
            return row
    return None


def _member_diff(row, item):
    """定位差异成员：申报名单与独立复算名单逐项对比，不只留数量。"""
    diffs = []
    if not isinstance(row, dict):
        return diffs
    for key in ("a", "b"):
        reported = row.get("valid_" + key, _MISSING)
        recomputed = item.get("valid_list_" + key)
        if reported is _MISSING:
            diffs.append({"field": "valid_" + key, "month": item.get("holding_month"),
                          "status": "NOT_REPORTED", "only_reported": [],
                          "only_recomputed": [],
                          "sources": {"reported": "MODEL_SELF_REPORT",
                                      "recomputed": "INDEPENDENT_TABLE_RECOMPUTE"}})
            continue
        if not isinstance(reported, list) or not all(
                isinstance(code, str) for code in reported):
            diffs.append({"field": "valid_" + key, "month": item.get("holding_month"),
                          "status": "INVALID_REPORTED", "only_reported": [],
                          "only_recomputed": [], "sources": {}})
            continue
        recomputed = recomputed if isinstance(recomputed, list) else []
        only_reported = sorted(set(reported) - set(recomputed))
        only_recomputed = sorted(set(recomputed) - set(reported))
        if only_reported or only_recomputed:
            diffs.append({"field": "valid_" + key,
                          "month": item.get("holding_month"),
                          "status": "MEMBER_SET_DIFF",
                          "only_reported": only_reported,
                          "only_recomputed": only_recomputed,
                          "sources": {"reported": "MODEL_SELF_REPORT",
                                      "recomputed": "INDEPENDENT_TABLE_RECOMPUTE"}})
    return diffs


def _month_view(item, row):
    view = {
        "holding_month": item.get("holding_month"),
        "formation_month": item.get("formation_month"),
        "members_a": item.get("members_a"), "members_b": item.get("members_b"),
        "valid_a": item.get("valid_a"), "valid_b": item.get("valid_b"),
        "missing_a": item.get("missing_a"), "missing_b": item.get("missing_b"),
        "zero_a": item.get("zero_a"), "zero_b": item.get("zero_b"),
        "mean_a": item.get("mean_a"), "mean_b": item.get("mean_b"),
        "delta": item.get("delta"), "status": item.get("status"),
        "contract": item.get("contract"),
        "member_diff": _member_diff(row, item),
    }
    if isinstance(row, dict):
        for field in ("mean_a", "mean_b", "delta"):
            if field in row:
                view["reported_" + field] = row.get(field)
                view["reported_" + field + "_unit"] = item.get(
                    "reported_unit")
            if ("normalized_" + field) in item:
                view["normalized_" + field] = item.get("normalized_" + field)
                view["normalized_" + field + "_unit"] = item.get(
                    "normalized_" + field + "_unit")
            if ("recomputed_" + field) in item:
                view["recomputed_" + field] = item.get("recomputed_" + field)
            if ("raw_diff_" + field) in item:
                view["raw_diff_" + field] = item.get("raw_diff_" + field)
    else:
        view["reported_state"] = "NO_ROW"
    return view


def portfolio_evidence(convention, membership, returns, reported, *,
                       source_ref="SYNTHETIC_FIXTURE"):
    """月度组合证据：逐月数值/方法/合同标记、成员差异与整表空值标记。"""
    finance = _load("finance_checks")
    result = finance.check_monthly_portfolio(
        copy.deepcopy(convention), copy.deepcopy(membership),
        copy.deepcopy(returns), copy.deepcopy(reported))
    recomputed = (result.get("recomputed") or {}).get("months") or []
    rows = reported if isinstance(reported, list) else []
    months = [_month_view(item, _reported_row(rows, item.get("holding_month")))
              for item in recomputed]
    inputs = {"convention": convention, "membership": membership,
              "returns": returns, "reported": reported}
    evidence = _common(result, {
        "ref": source_ref,
        "rows": "SYNTHETIC_PORTFOLIO_TABLE",
        "fields": ["holding_month", "formation_month", "group", "members",
                   "code", "return"],
    }, inputs)
    evidence.update({
        "formula": {"expression": "mean(group) and delta by declared direction",
                    "weighting": (result.get("convention") or {}).get("weighting"),
                    "direction": (result.get("convention") or {}).get("delta")},
        "period": {"months": list((result.get("sample") or {}).get("months")
                                  or [])},
        "row_keys": [{"holding_month": item.get("holding_month"),
                      "formation_month": item.get("formation_month"),
                      "securities_a": item.get("valid_list_a"),
                      "securities_b": item.get("valid_list_b")}
                     for item in recomputed],
        "months": months,
        "null_flags": {
            "months": [{"holding_month": month["holding_month"],
                        "contract": month.get("contract")}
                       for month in months],
            "table": result.get("contract"),
        },
        "evidence": copy.deepcopy(result.get("evidence") or {}),
    })
    return evidence


def build_evidence():
    """两个正常演示（F1 资产、Q1 组合）；只取合同/表/申报，不用真值字段。"""
    fixtures = _load("fixtures")
    fixtures_v2 = _load("fixtures_v2")
    asset_case = next(case for case in fixtures.ASSET_CASES
                      if case.get("id") == "F1")
    portfolio_case = next(case for case in fixtures_v2.NEW_PORTFOLIO_CASES
                          if case.get("id") == "Q1")
    return {
        "asset_return_rate": asset_evidence(
            asset_case["convention"], asset_case["table"],
            asset_case["reported"], source_ref="SYNTHETIC_FIXTURE_F1"),
        "portfolio_month": portfolio_evidence(
            portfolio_case["convention"], portfolio_case["membership"],
            portfolio_case["returns"], portfolio_case["reported"],
            source_ref="SYNTHETIC_FIXTURE_Q1"),
    }
