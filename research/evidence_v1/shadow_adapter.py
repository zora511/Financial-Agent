"""只读旁路适配器（shadow v1）：把已有观察/建议函数包成可独立核验的纯函数。

边界
----
- 纯函数：不接入真实 Harness，不写文件，不发请求，不消费预算，不修改入参。
- 默认关闭（enabled=False）直接返回 None，且不加载任何核验模块。
- 启用后只支持两个时点：
  * BEFORE_REQUEST：在真正准备下一次模型请求之前，用控制器快照的 report 与
    budget；scenario / next_request / controller_pending 属于测试侧对照，绝不
    作为算法入参。
  * FINAL：单个完整报告（replays.json 中的一条），不伪造任何中间预算。
- 快照构造与是否调用由控制器负责：无历史的首次调用、validation 与 ACCEPTED
  之间、以及终态之后都不应另外发起请求，本模块自身从不发请求。
- 输出只含固定白名单字段与可枚举字符串；不回显原始 ID、路径、消息、代码、
  原文或异常文本。建议字段仅供审计记录，drives_action 恒为 False。
- 严格开关：只有 enabled is True 才启用；"false"、1、None 等非布尔真值一律
  视为关闭并返回 None。
- 字段含义（v2）：
  * validated 是“最近一次验证的结果”，属于历史；旧尝试失败不会改写成当前新
    候选失败。若要表达当前尝试的结论，应另设字段，不篡改历史。
  * controller_accepted 表示控制器是否接受过 finish；accepted_with_validation
    是“接受且验证通过”的联合确认；sealed 无记录器证据恒为 null。
  * FINAL 仅在明确 STRUCTURE_VALIDATED、原链验证与接受均成立、且请求/执行/
    修复计数与事件一致时才正向确认；状态缺失、未知、仍待验证、链矛盾、布尔
    计数或请求数大于可解释事件时，按固定错误码置未知。
"""

from __future__ import annotations

import copy
import importlib.util
import os

SCHEMA = "shadow_snapshot_v1"
PHASES = ("BEFORE_REQUEST", "FINAL")
UNOBSERVED_PHASE = "UNOBSERVED"

# report / budget 的独立拷贝白名单：只取观察器需要的字段。
_REPORT_FIELDS = ("rounds", "validation_history", "latest_valid_attempt_id",
                  "status", "model_calls", "execution_count", "repair_count",
                  "validation_count", "validation_failure_count",
                  "final_validation_status", "model_calls_remaining",
                  "repair_attempts_remaining")
_BUDGET_FIELDS = ("requests_remaining", "repair_attempts_remaining")

ERROR_CODES = frozenset({"E_REPORT", "E_PHASE", "E_BUDGET", "E_PHASE_BUDGET",
                         "E_IMPORT", "E_INTERNAL", "E_FINAL_STATUS",
                         "E_FINAL_COUNT", "E_FINAL_CHAIN"})
FIXED_ACTIONS = frozenset({"NO_CONCLUSION_UNKNOWN", "NO_ACTION_TERMINAL"})

_MODULES = {}


def _lab_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _load(name):
    """按文件路径加载同级模块，避免依赖 sys.path；失败交给调用方固定错误码。"""
    if name not in _MODULES:
        path = os.path.join(_lab_dir(), name + ".py")
        spec = importlib.util.spec_from_file_location("shadow_lab_" + name, path)
        if spec is None or spec.loader is None:
            raise ImportError(name)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULES[name] = module
    return _MODULES[name]


def _copy_report(report):
    if not isinstance(report, dict) or not isinstance(report.get("rounds"), list):
        return None, "E_REPORT"
    snapshot = {}
    for field in _REPORT_FIELDS:
        if field in report:
            snapshot[field] = copy.deepcopy(report[field])
    return snapshot, None


def _copy_budget(budget):
    if not isinstance(budget, dict):
        return None, "E_BUDGET"
    snapshot = {}
    for field in _BUDGET_FIELDS:
        value = budget.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, "E_BUDGET"
        snapshot[field] = value
    return snapshot, None


def _unavailable(code, phase=UNOBSERVED_PHASE):
    """固定错误码 + 不可行动结果：明确表达“未观测”，不冒充否定。"""
    return {
        "schema": SCHEMA,
        "phase": phase,
        "action": "NO_CONCLUSION_UNKNOWN",
        "feasible": False,
        "drives_action": False,
        "candidate": None,
        "controller_accepted": None,
        "validated": None,
        "accepted_with_validation": None,
        "sealed": None,
        "issues": [],
        "error": code,
    }


def _tristate(value):
    return value if isinstance(value, bool) else None


def _snapshot(report, phase, budget):
    if not isinstance(phase, str) or phase not in PHASES:
        return _unavailable("E_PHASE")
    snapshot, problem = _copy_report(report)
    if problem is not None:
        return _unavailable(problem, phase)
    if phase == "FINAL":
        # FINAL 只接受完整报告；不伪造中间预算。
        if budget is not None:
            return _unavailable("E_PHASE_BUDGET", phase)
        budget_copy = None
    else:
        budget_copy, problem = _copy_budget(budget)
        if problem is not None:
            return _unavailable(problem, phase)
    try:
        observer = _load("round_observer")
    except Exception:
        return _unavailable("E_IMPORT", phase)
    try:
        observation = observer.observe_rounds(snapshot, budget=budget_copy)
        advice = observer.suggest_next_step(observation)
        actions = observer.ADVISORY_ACTIONS
        chain_codes = observer.CHAIN_ISSUES
    except Exception:
        return _unavailable("E_INTERNAL", phase)

    # 终态快照（FINAL）一律不可驱动、不建议重试；时点内建议仅作审计记录。
    action = advice.get("action")
    if not isinstance(action, str) or action not in actions:
        action = "NO_CONCLUSION_UNKNOWN"
    if phase == "FINAL":
        action = "NO_ACTION_TERMINAL"
    feasible = False if phase == "FINAL" else advice.get("feasible") is True

    issues = []
    for code in (observation.get("chain") or {}).get("issues") or []:
        if isinstance(code, str) and code in chain_codes and code not in issues:
            issues.append(code)

    candidate = (observation.get("candidate") or {}).get("value")
    validated = (observation.get("structure") or {}).get("validated")
    accepted = (observation.get("acceptance") or {}).get("controller_accepted")
    with_validation = (observation.get("accepted_with_validation")
                       or {}).get("value")
    view = {
        "schema": SCHEMA,
        "phase": phase,
        "action": action,
        "feasible": feasible,
        "drives_action": False,
        "candidate": _tristate(candidate),
        "controller_accepted": _tristate(accepted),
        "validated": _tristate(validated),
        "accepted_with_validation": _tristate(with_validation),
        # 无记录器证据时封存恒为未观测。
        "sealed": None,
        "issues": issues,
        "error": None,
    }
    if phase == "FINAL":
        return _final_view(snapshot, observation, observer, view)
    return view


def _mark(view, code):
    """未知或矛盾：既不确认，也不把历史验证结果当成当前尝试的结论。"""
    view["error"] = code
    view["validated"] = None
    view["accepted_with_validation"] = None
    return view


def _final_view(snapshot, observation, observer, view):
    """FINAL 只在证据完整且一致时正向确认；合法失败终报保留原结论。"""
    status = snapshot.get("status")
    if not isinstance(status, str) \
            or status not in observer.TERMINAL_REPORT_STATUSES:
        return _mark(view, "E_FINAL_STATUS")
    if status != "STRUCTURE_VALIDATED":
        if status in observer.DELIVERY_BLOCKING_TERMINAL \
                or status in observer.CONTROLLER_EXHAUSTED_TERMINAL:
            return view
        return _mark(view, "E_FINAL_STATUS")
    accounting = observation.get("accounting") or {}
    counts_ok = all((accounting.get(key) or {}).get("evidence") == "CONSISTENT"
                    for key in ("requests", "executions", "repairs"))
    if not counts_ok:
        return _mark(view, "E_FINAL_COUNT")
    if not (view["accepted_with_validation"] is True
            and view["validated"] is True
            and view["controller_accepted"] is True
            and not view["issues"]):
        return _mark(view, "E_FINAL_CHAIN")
    return view


def observe_snapshot(report, *, phase, budget=None, enabled=False):
    """只读快照检查入口；默认关闭时返回 None 且不加载任何核验模块。

    enabled=False -> None
    其余情况始终返回严格 JSON 可序列化的小字典，异常不外泄。
    """
    if enabled is not True:
        return None
    try:
        return _snapshot(report, phase, budget)
    except Exception:
        return _unavailable("E_INTERNAL")
