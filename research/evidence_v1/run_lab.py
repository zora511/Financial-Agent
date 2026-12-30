r"""FA v2 离线原型 r2 的严格可复跑测试入口（项目外，Windows 离线）。

运行方式（只需标准库，无需安装）::

    D:\Anaconda\python.exe -I -B run_lab.py
    D:\Anaconda\python.exe -I -B run_lab.py --out control_name

严格约定
--------
- 任一轮次案例或金融案例出现逐案 failures、预期与实测不符、漏检、误拦、
  意外未知、明细缺失或重复、边界失败、必需依赖缺失或清单校验错误，均非零退出。
- 数值、方法、手算、来源任一不符时不得标为 CORRECT。
- 按预期为 UNKNOWN 且实测 UNKNOWN 仍算正确；另列各状态数与预期×实测矩阵。
- 产物 SHA-256 按写完的实际字节计算（含末尾换行），并复读清单逐条核验；
  清单区分 SOURCE（相对 lab）与 ARTIFACT（相对本次运行目录）。
- 默认新建独占运行目录；--out 只接受简单子目录名，拒绝重定向到 lab 外部。
- 异常只给固定错误码，不输出堆栈、输入内容或绝对路径。
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import stat
import sys
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN

sys.dont_write_bytecode = True

LAB_NAME = "FA_v2_offline_lab_r2"
LAB_DIR = os.path.dirname(os.path.abspath(__file__))
WORK_DIR = os.path.join(LAB_DIR, "_work")
if LAB_DIR not in sys.path:
    sys.path.insert(0, LAB_DIR)

EXIT_OK = 0
EXIT_RUNTIME = 2
EXIT_MANIFEST = 3
EXIT_CASES = 4
EXIT_BOUNDARY = 5
EXIT_ARGS = 6
EXIT_DEPENDENCY = 7

# r1 起点文件哈希（复制到 r2 时记录，用于证明起点与后续修订范围）。
SOURCE_BASELINE = {
    "round_observer.py": "7b190d304b36b4927e72192d2aa137a137d640acbbdb9fdd560d2867e75e4594",
    "finance_checks.py": "9dffd01c1bea414baf8a5cfcd69b16efa8069f71969a777dc8146238c051538f",
    "fixtures.py": "ebcd87a3c3f7b093b516f93df880aba3ad25f962b2edb900c157dc2da25aa750",
    "run_lab.py": "613e403fc49aae30432444200cecb375cb77c93c6feb93bcfd3d5d6bb0058a6b",
}
UNCHANGED_COPY = ("fixtures.py",)
REVISED_COPY = ("round_observer.py", "finance_checks.py", "run_lab.py")
LAB_SOURCES = ("round_observer.py", "finance_checks.py", "fixtures.py",
               "fixtures_v2.py", "run_lab.py", "negative_controls.py")

# r2 交付时的输入哈希（本补丁的起点，用于记录补丁差异）。
R2_BASELINE = {
    "round_observer.py": "ae9aa21b50f1aff99df0887af34255cde7ad4b57844364bdf81818983c850bb6",
    "finance_checks.py": "0ed5f45b65d9d0e49b87f082d24e983166a7c2c867a6c721415e2f50dde97962",
    "fixtures.py": "ebcd87a3c3f7b093b516f93df880aba3ad25f962b2edb900c157dc2da25aa750",
    "fixtures_v2.py": "33701409cf1aa1e30fe8dcc152328bb8827bb4dbcaefd2a1cb07448be2cf2c67",
    "run_lab.py": "094dc919bf8e21c783897ad5d4bb54e20933d2390f265a031a5f6eba9e051528",
    "negative_controls.py": "8f759933c6f463782b373f2999e3e9f34ad72f9bdca91dd30853ac7a912f1284",
}

# 预登记用例集合：与运行列表无关，固定为 r2 交付的 114 案。
EXPECTED_ROUND_IDS = (
    "C1", "C2", "C3", "C4", "C5", "C6", "C6B", "C7", "C8", "C9",
    "H1", "H2", "H3", "H4",
    "N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9", "N10",
    "N11", "N12", "N13", "N14", "N15", "N16", "N17",
    "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9",
    "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12",
)
EXPECTED_FINANCE_IDS = (
    "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11",
    "F12", "F13", "F14", "F15", "F16", "F17",
    "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11",
    "G12", "G13",
    "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11",
    "A12", "A13", "A14",
    "Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7", "Q8", "Q9", "Q10", "Q11",
    "Q12", "Q13", "Q14", "Q15", "Q16", "Q17", "Q18",
)
EXPECTED_IDS = EXPECTED_ROUND_IDS + EXPECTED_FINANCE_IDS
RECEIPT_NAME = "receipt.json"

FORBIDDEN_TOKENS = (
    "import subprocess", "from subprocess", "import socket", "from socket",
    "import requests", "from requests", "import urllib", "from urllib",
    "import ctypes", "import http", "os.system", "os.popen", "eval(",
    "exec(", "compile(", "__import__", "Popen", "urlopen", "from agent",
    "import agent",
)

OUT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

IMPORT_FAILURES = []
try:
    import fixtures  # noqa: E402
    import fixtures_v2  # noqa: E402
    import finance_checks  # noqa: E402
    import round_observer  # noqa: E402
except Exception:
    IMPORT_FAILURES.append("E_IMPORT")

LAST_RESULT = {}

# 兼容协议与新协议之间的已知语义差异说明（案例 -> 理由）。
COMPAT_REASONS = {
    "C6": "校验通过时旧字段不再表示“非仅核验失败”，checks-only 分类只来自失败校验的位置证据",
    "H3": "报告执行计数多于可见事件属证据冲突：不推断旧候选有效，改给不给肯定结论的建议",
    "N3": "报告终止但验证历史索引不一致，冲突证据优先于终止归因，改给不给肯定结论的建议",
    "N5": "checks-only 只由精确 checks.md 位置或独立可信参数判定，忽略报告自带控制标记；"
          "失败属说明缺失，保留候选并只需重交 finish",
    "N6": "连续同类错误缺少参数证据时不声称根因相同，改为普通修复建议",
    "N16": "submitted 不再等同于已封存；无记录器证据时封存恒为未知，故新值为 null",
    "F4": "方法证据不足（缺分母证据）时不再按数值相符判通过，总判定降为 UNKNOWN",
    "F14": "自报缺比率单位属方法证据不可核实，方法状态记为 UNVERIFIABLE",
    "F15": "自报缺数值属方法证据不可核实，方法状态记为 UNVERIFIABLE",
    "G1": "旧样例缺成员名单与有效名单，方法证据不可核实，PASS 降为 UNKNOWN",
    "G2": "缺成员名单时方法证据不可核实；跨年错接导致的数值差异仍判 MISMATCH",
    "G3": "缺成员名单时方法证据不可核实；空组填零仍判数值不符",
    "G5": "缺成员名单时方法证据不可核实；漏掉零收益成员导致的数值差异仍判不符",
    "G6": "缺成员名单时方法证据不可核实；等量换成员导致的数值差异仍判不符",
    "G7": "缺成员名单时方法证据不可核实；差值方向反转仍判数值不符",
    "G8": "旧样例缺成员名单，零收益数值相符但方法不可核实，PASS 降为 UNKNOWN",
    "G9": "自报多出约定月份属明确合同偏离，判 CONFLICT（数值仍相符、方法不符）",
    "G10": "成员表断月时方法证据不可核实、数值未知，总判定仍为 UNKNOWN",
    "G11": "有效样本数不一致属方法/计数证据冲突，数值本身相符，故数值 MATCH、总 CONFLICT",
    "G12": "缺成员名单且自报空值：数值未知、方法不可核实，不填零差值",
    "G13": "自报权重口径与约定不符属方法证据冲突，数值本身相符，故数值 MATCH、总 CONFLICT",
}

_DEFAULT_COMPAT_REASON = "UNCLASSIFIED"


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    try:
        with open(path, "rb") as handle:
            return _sha256_bytes(handle.read())
    except OSError:
        return None


def _digest(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      allow_nan=False, separators=(",", ":"))
    return _sha256_bytes(text.encode("utf-8"))


def _utc_stamp():
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y%m%dT%H%M%S%fZ")


def _dec(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        return value
    try:
        result = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    if not result.is_finite():
        return None
    return result


def _fmt6(value):
    if value is None:
        return None
    try:
        return format(value.quantize(Decimal("0.000001"),
                                     rounding=ROUND_HALF_EVEN), "f")
    except (InvalidOperation, ValueError):
        return None


def _real_dir(path):
    """确认是真实目录：拒绝符号链接与 Windows 重解析点。"""
    if not os.path.isdir(path) or os.path.islink(path):
        return False
    try:
        attributes = os.stat(path).st_file_attributes
    except (AttributeError, OSError):
        attributes = 0
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return not (attributes & reparse)


def _new_out_dir(name):
    root = os.path.abspath(WORK_DIR)
    lab = os.path.abspath(LAB_DIR)
    if os.path.exists(root):
        if not _real_dir(root) or os.path.commonpath([lab, root]) != lab:
            return None, "E_WORK_OWNERSHIP"
    else:
        try:
            os.makedirs(root)
        except OSError:
            return None, "E_WORK_OWNERSHIP"
    if name is None:
        candidate = os.path.join(root, "run_" + _utc_stamp())
    else:
        if not isinstance(name, str) or not OUT_NAME_RE.match(name):
            return None, "E_ARG_NAME"
        candidate = os.path.join(root, name)
    candidate = os.path.abspath(candidate)
    if os.path.commonpath([root, candidate]) != root or candidate == root:
        return None, "E_ARG_OUTSIDE"
    if os.path.exists(candidate):
        return None, "E_ARG_EXISTS"
    try:
        # 用 mkdir 而不是 makedirs：父目录必须是已确认归属的真实 _work。
        os.mkdir(candidate)
    except OSError:
        return None, "E_ARG_EXISTS"
    return candidate, None


# ---------------------------------------------------------------------------
# 逐案严格判定
# ---------------------------------------------------------------------------
def case_outcome(expected_total, observed_total):
    if expected_total == observed_total:
        return "CORRECT"
    if expected_total == "PASS" and observed_total == "CONFLICT":
        return "MISBLOCK"
    if expected_total == "CONFLICT" and observed_total == "PASS":
        return "MISSED"
    if expected_total != "UNKNOWN" and observed_total == "UNKNOWN":
        return "UNEXPECTED_UNKNOWN"
    if expected_total == "UNKNOWN" and observed_total != "UNKNOWN":
        return "UNEXPECTED_CONFIDENT"
    return "VERDICT_MISMATCH"


_TERMINAL_ADVISORY = ("NO_ACTION_TERMINAL", "MODEL_TRANSIENT_NO_RETRY",
                      "MODEL_AUTH_BLOCK", "MODEL_BALANCE_BLOCK",
                      "MODEL_NETWORK_BLOCK", "NO_CONCLUSION_UNKNOWN",
                      "STOP_INSUFFICIENT_BUDGET")


def _round_failures(observation, advice, expect, before, after):
    failures = []

    def check(condition, code):
        if not condition:
            failures.append(code)

    check(before == after, "REPORT_MUTATED")
    check(observation["status"] == expect["status"], "STATUS_MISMATCH")
    check(observation["terminal_state"] == expect["terminal"],
          "TERMINAL_MISMATCH")
    check(observation["candidate"]["value"] == expect["candidate"],
          "CANDIDATE_MISMATCH")
    check(observation["candidate"]["basis"] == expect["candidate_basis"],
          "CANDIDATE_BASIS_MISMATCH")
    check(observation["checks_only"]["value"] == expect["checks"],
          "CHECKS_ONLY_MISMATCH")
    check(observation["acceptance"]["controller_accepted"]
          == expect["accepted"], "ACCEPTED_MISMATCH")
    check(observation["structure"]["validated"] == expect["validated"],
          "VALIDATED_MISMATCH")
    check(observation["accepted_with_validation"]["value"] == expect["awv"],
          "AWV_MISMATCH")
    check(advice["action"] == expect["advisory"], "ADVISORY_MISMATCH")
    check(advice["feasible"] == expect["feasible"], "FEASIBLE_MISMATCH")
    check(advice["consumes"] == "NONE", "ADVISORY_CONSUMES")
    check("EXECUTE" in advice["does_not"], "ADVISORY_MUST_NOT_EXECUTE")
    check(advice["drives_action"] is False, "ADVISORY_DRIVES_ACTION")
    check(observation["budget"]["per_round"] == "NOT_DERIVED",
          "PER_ROUND_BUDGET_FILLED")
    check(observation["sealing"]["sealed"] is None
          and observation["sealing"]["basis"] == "NO_RECORDER_EVIDENCE",
          "SEALING_CLAIMED")
    if expect.get("note"):
        check(expect["note"] in advice["notes"], "NOTE_MISSING")
    if expect.get("shortage"):
        check(expect["shortage"] in advice["shortage"], "SHORTAGE_MISSING")
    if expect.get("unknown"):
        check(expect["unknown"] in json.dumps(observation, ensure_ascii=False),
              "UNKNOWN_TOKEN_MISSING")
    if observation["terminal_state"] in ("EVENT_TERMINAL", "REPORT_TERMINAL",
                                         "CONFLICT"):
        check(advice["action"] in _TERMINAL_ADVISORY, "TERMINAL_ADVISORY")
        check(advice["action"] not in ("SUBMIT_FINISH", "REPAIR_THEN_RERUN",
                                       "RESUBMIT_CHECKS_ONLY"),
              "TERMINAL_ADVISORY_ACTION")
    if expect.get("strict_awv_only"):
        check(observation["submitted"]["basis"] == "NOT_RECORDER_SEALED",
              "SUBMITTED_BASIS")
    return failures


def _finance_failures(result, expect, pending=None, hand=None, hand_month=None):
    failures = []
    expected_total, expected_numeric, expected_method = expect
    if result.get("total") != expected_total:
        failures.append("TOTAL")
    if result.get("numeric") != expected_numeric:
        failures.append("NUMERIC")
    if result.get("method") != expected_method:
        failures.append("METHOD")
    if pending and pending not in (result.get("pending") or []):
        failures.append("PENDING:" + pending)
    sources = result.get("sources") or {}
    if sources.get("recomputed") != "INDEPENDENT_TABLE_RECOMPUTE":
        failures.append("SOURCE_RECOMPUTED")
    if sources.get("executor_observed") != "NOT_AVAILABLE":
        failures.append("SOURCE_EXECUTOR")
    if hand:
        recomputed = result.get("recomputed") or {}
        if recomputed.get("value") != hand.get("value"):
            failures.append("HAND_VALUE")
        if hand.get("denominator") is not None \
                and recomputed.get("denominator") != hand.get("denominator"):
            failures.append("HAND_DENOMINATOR")
    if hand_month:
        months = (result.get("recomputed") or {}).get("months") or []
        for month, values in hand_month.items():
            evidence = next((item for item in months
                             if item.get("holding_month", item.get("month"))
                             == month), None)
            if evidence is None:
                failures.append("HAND_MONTH_MISSING")
                continue
            for key, value in values.items():
                if key.startswith("n_"):
                    if evidence.get(key) != value:
                        failures.append("HAND_" + key.upper())
                elif _dec(evidence.get(key)) != _dec(value):
                    failures.append("HAND_" + key.upper())
    return failures


# ---------------------------------------------------------------------------
# 边界与不变量
# ---------------------------------------------------------------------------
def _import_path_failures():
    failures = []
    lab = os.path.abspath(LAB_DIR)
    for module in (fixtures, fixtures_v2, finance_checks, round_observer):
        path = os.path.abspath(getattr(module, "__file__", "") or "")
        try:
            inside = os.path.commonpath([lab, path]) == lab
        except ValueError:
            inside = False
        if not inside:
            failures.append("OUTSIDE_LAB:" + getattr(module, "__name__", "?"))
    return failures


def _baseline_failures():
    failures = []
    for name in UNCHANGED_COPY:
        if _sha256_file(os.path.join(LAB_DIR, name)) != SOURCE_BASELINE[name]:
            failures.append("BASELINE_DRIFT:" + name)
    for name in REVISED_COPY:
        if _sha256_file(os.path.join(LAB_DIR, name)) == SOURCE_BASELINE[name]:
            failures.append("NOT_REVISED:" + name)
    return failures


def _module_boundary_failures():
    failures = []
    for name in ("round_observer.py", "finance_checks.py", "fixtures_v2.py"):
        path = os.path.join(LAB_DIR, name)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            failures.append("READ_FAIL:" + name)
            continue
        for token in FORBIDDEN_TOKENS:
            if token == "compile(":
                # 只禁止内置 compile()，允许标准库 re.compile()。
                if text.count("compile(") > text.count("re.compile("):
                    failures.append(name + ":" + token)
                continue
            if token in text:
                failures.append(name + ":" + token)
    return failures


def _whitelist_failures():
    required = {
        "empty_response", "authentication_error", "connection_error",
        "network_error", "timeout", "insufficient_balance",
        "OUTPUT_TRUNCATED", "NO_DECISION_TEXT", "CLIENT_EXCEPTION",
        "INVALID_RESULT", "request_error", "rate_limited",
        "redirect_blocked", "server_error", "http_error",
        "invalid_response", "incomplete_response",
    }
    known = set(round_observer.MODEL_STATUSES)
    invalid_output = set(round_observer.STATUS_TABLE.get("invalid_output") or ())
    failures = [code for code in required
                if code not in known and code not in invalid_output]
    for code in ("auth_error", "invalid_request"):
        if code in known:
            failures.append("STALE_TOKEN:" + code)
    return failures


def _hand_asset_failures():
    failures = []
    for case in fixtures.ASSET_CASES:
        hand = case.get("hand")
        if not hand:
            continue
        convention = case["convention"]
        target = convention["target"]
        rows = {}
        for row in case["table"]:
            if isinstance(row, dict):
                rows[(row.get("company"), row.get("year"))] = row
        row = rows.get((target["company"], target["year"]))
        prior = rows.get((target["company"], target["year"] - 1))
        if row is None:
            failures.append("HAND_ROW_MISSING:" + case["id"])
            continue
        profit = _dec(row.get("net_profit"))
        end = _dec(row.get("total_assets"))
        begin = _dec(prior.get("total_assets")) if prior is not None else None
        if convention["denominator_basis"] == "AVERAGE_TWO_YEAR_END":
            if begin is None or end is None:
                failures.append("HAND_DENOMINATOR_MISSING:" + case["id"])
                continue
            denominator = (begin + end) / Decimal(2)
        else:
            if end is None:
                failures.append("HAND_DENOMINATOR_MISSING:" + case["id"])
                continue
            denominator = end
        if profit is None:
            failures.append("HAND_PROFIT_MISSING:" + case["id"])
            continue
        value = profit / denominator * Decimal(100)
        if _fmt6(value) != hand.get("value"):
            failures.append("HAND_VALUE:" + case["id"])
        if _fmt6(denominator) != hand.get("denominator"):
            failures.append("HAND_DENOMINATOR:" + case["id"])
    return failures


def _portfolio_means(convention, membership, returns):
    inverse = {}
    for formation, holding in convention["formation_map"].items():
        inverse[holding] = formation
    index = {}
    for row in membership:
        index[(row["formation_month"], row["group"])] = list(row["members"])
    values = {}
    for row in returns:
        if row.get("return") is None:
            continue
        value = _dec(row["return"])
        if value is None:
            continue
        values[(row["holding_month"], row["code"])] = value
    out = {}
    for holding in convention["holding_months"]:
        formation = inverse.get(holding)
        if formation is None:
            continue
        means = {}
        for group in convention["groups"]:
            codes = index.get((formation, group))
            if codes is None:
                continue
            numbers = [values[(holding, code)] for code in codes
                       if (holding, code) in values]
            if not numbers:
                continue
            total = Decimal(0)
            for number in numbers:
                total += number
            means[group] = (total / Decimal(len(numbers)), len(numbers))
        out[holding] = means
    return out


def _hand_portfolio_failures():
    failures = []
    months = list(fixtures.PORTFOLIO_CONVENTION["months"])
    convention = {"formation_map": {month: month for month in months},
                  "holding_months": months,
                  "groups": list(fixtures.PORTFOLIO_CONVENTION["groups"])}
    membership = [{"formation_month": row["month"], "group": row["group"],
                   "members": list(row["members"])}
                  for row in fixtures.BASE_MEMBERSHIP]
    returns = [{"holding_month": row["month"], "code": row["code"],
                "return": row["return"]} for row in fixtures.BASE_RETURNS]
    computed = _portfolio_means(convention, membership, returns)
    for month, hand in fixtures.HAND_PORTFOLIO.items():
        means = computed.get(month) or {}
        for group, key in (("A", "a"), ("B", "b")):
            if group not in means:
                failures.append("HAND_MONTH_MISSING:" + month)
                continue
            mean, count = means[group]
            if _fmt6(mean) != hand["mean_" + key]:
                failures.append("HAND_MEAN:" + month + ":" + key)
            if count != hand["n_valid_" + key]:
                failures.append("HAND_COUNT:" + month + ":" + key)
        if "A" in means and "B" in means:
            delta = means["A"][0] - means["B"][0]
            if _fmt6(delta) != hand["delta"]:
                failures.append("HAND_DELTA:" + month)
    q_computed = _portfolio_means(fixtures_v2.Q_CONV,
                                  fixtures_v2.Q_MEMBERSHIP,
                                  fixtures_v2.Q_RETURNS)
    for month, hand in fixtures_v2.Q_HAND.items():
        means = q_computed.get(month) or {}
        for group, key in (("A", "a"), ("B", "b")):
            if group not in means:
                failures.append("HAND_Q_MONTH_MISSING:" + month)
                continue
            mean, count = means[group]
            if _fmt6(mean) != hand["mean_" + key]:
                failures.append("HAND_Q_MEAN:" + month + ":" + key)
            if count != hand["n_valid_" + key]:
                failures.append("HAND_Q_COUNT:" + month + ":" + key)
        if "A" in means and "B" in means:
            delta = means["A"][0] - means["B"][0]
            if _fmt6(delta) != hand["delta"]:
                failures.append("HAND_Q_DELTA:" + month)
    return failures


def _invariance_asset_failures():
    failures = []
    case = fixtures.ASSET_CASES[1]
    base = finance_checks.check_asset_return_rate(
        case["convention"], case["table"], case["reported"])
    scale = Decimal(1000)
    scaled_table = []
    for row in reversed(case["table"]):
        if row.get("company") != "C01":
            continue
        profit = _dec(row.get("net_profit"))
        assets = _dec(row.get("total_assets"))
        if profit is None or assets is None:
            continue
        scaled_table.append({"company": "RENAMED", "year": row["year"],
                             "net_profit": str(profit * scale),
                             "total_assets": str(assets * scale)})
    convention = dict(case["convention"])
    convention["target"] = {"company": "RENAMED", "year": 2024}
    reported = {"company": "RENAMED", "year": 2024, "value": "10.434783",
                "ratio_unit": "PERCENT",
                "declared_basis": "AVERAGE_TWO_YEAR_END",
                "denominator_value": "11500000"}
    scaled = finance_checks.check_asset_return_rate(convention, scaled_table,
                                                   reported)
    if scaled["total"] != base["total"]:
        failures.append("STATUS_CHANGED")
    if scaled["recomputed"].get("value") != base["recomputed"].get("value"):
        failures.append("VALUE_CHANGED")
    return failures


def _invariance_portfolio_failures():
    failures = []
    case = next(item for item in fixtures.PORTFOLIO_CASES
                if item["id"] == "G1")
    convention, membership, returns, reported = fixtures_v2.legacy_portfolio(case)
    base = finance_checks.check_monthly_portfolio(convention, membership,
                                                 returns, reported)
    rename = {"S": "T"}
    scaled_membership = []
    for row in reversed(membership):
        scaled_membership.append({
            "formation_month": row["formation_month"], "group": row["group"],
            "members": [rename[code[0]] + code[1:]
                        for code in row["members"]],
        })
    scaled_returns = []
    scale = Decimal("1.5")
    for row in reversed(returns):
        value = _dec(row["return"])
        if value is None:
            continue
        scaled_returns.append({
            "holding_month": row["holding_month"],
            "code": rename[row["code"][0]] + row["code"][1:],
            "return": str(value * scale),
        })
    scaled_reported = []
    for row in reported:
        item = dict(row)
        for key in ("mean_a", "mean_b", "delta"):
            value = _dec(row.get(key))
            if value is not None:
                item[key] = str(value * scale)
        scaled_reported.append(item)
    scaled = finance_checks.check_monthly_portfolio(
        convention, scaled_membership, scaled_returns, scaled_reported)
    if scaled["total"] != base["total"]:
        failures.append("STATUS_CHANGED")
    if scaled["numeric"] != base["numeric"]:
        failures.append("NUMERIC_CHANGED")
    base_months = base["recomputed"].get("months") or []
    scaled_months = scaled["recomputed"].get("months") or []
    if len(base_months) != len(scaled_months):
        failures.append("MONTH_COUNT_CHANGED")
    else:
        for left, right in zip(base_months, scaled_months):
            expected = _dec(left.get("mean_a"))
            actual = _dec(right.get("mean_a"))
            if expected is None or actual is None:
                failures.append("MONTH_VALUE_MISSING")
                break
            if _fmt6(actual) != _fmt6(expected * scale):
                failures.append("SCALING_MISMATCH")
                break
    return failures


def _determinism_failures(round_cases, finance_cases):
    failures = []
    for case, expect in round_cases:
        first = round_observer.observe_rounds(case["report"], case["budget"],
                                              case.get("trusted"))
        second = round_observer.observe_rounds(case["report"], case["budget"],
                                               case.get("trusted"))
        if _digest(first) != _digest(second):
            failures.append("ROUND_NONDETERMINISTIC:" + case["id"])
        if _digest(round_observer.suggest_next_step(first)) \
                != _digest(round_observer.suggest_next_step(second)):
            failures.append("ADVICE_NONDETERMINISTIC:" + case["id"])
    for kind, case, args in finance_cases:
        if kind == "ASSET":
            first = finance_checks.check_asset_return_rate(*args)
            second = finance_checks.check_asset_return_rate(*args)
        else:
            first = finance_checks.check_monthly_portfolio(*args)
            second = finance_checks.check_monthly_portfolio(*args)
        if _digest(first) != _digest(second):
            failures.append("FINANCE_NONDETERMINISTIC:" + case["id"])
    return failures


def _advisory_purity_failures(rows):
    failures = []
    for row in rows:
        advice = row["advice"]
        if advice["consumes"] != "NONE":
            failures.append("CONSUMES:" + row["id"])
        if "EXECUTE" not in advice["does_not"]:
            failures.append("NOT_LISTED:" + row["id"])
        if advice["drives_action"] is not False:
            failures.append("DRIVES_ACTION:" + row["id"])
        if row["observation"]["sealing"]["sealed"] is not None:
            failures.append("SEALING:" + row["id"])
    return failures


# ---------------------------------------------------------------------------
# 案例执行
# ---------------------------------------------------------------------------
RECORD_CLASS_BY_ORIGIN = {
    # 旧 C/H 轨迹是按冻结控制流转录的合成记录，不是真实模型实机实验。
    "R2_SYNTHETIC_EXPECTATION": "TRANSCRIBED_SYNTHETIC_TRAJECTORY",
    "LAB_SYNTHETIC": "INDEPENDENT_SIMULATION",
}


def _record_class(origin):
    return RECORD_CLASS_BY_ORIGIN.get(origin, "UNCLASSIFIED")


def _run_round_case(case, expect):
    report = case["report"]
    before = _digest(report)
    observation = round_observer.observe_rounds(report, case.get("budget"),
                                                case.get("trusted"))
    after = _digest(report)
    advice = round_observer.suggest_next_step(observation)
    failures = _round_failures(observation, advice, expect, before, after)
    try:
        round_observer.assert_observation_clean(
            observation, fixtures.FORBIDDEN_TEXTS, [])
        round_observer.assert_observation_clean(
            advice, fixtures.FORBIDDEN_TEXTS, [])
    except Exception:
        failures.append("TEXT_LEAK")
    if observation.get("report_markers_ignored") \
            != (report.get("control_markers") is not None):
        failures.append("MARKERS_NOT_IGNORED")
    return {
        "id": case["id"],
        "group": "ROUND",
        "title": case["title"],
        "origin": case.get("origin", "LAB_SYNTHETIC"),
        "record_class": _record_class(case.get("origin", "LAB_SYNTHETIC")),
        "expected": dict(expect),
        "observed": {
            "status": observation["status"],
            "terminal": observation["terminal_state"],
            "candidate": observation["candidate"]["value"],
            "candidate_basis": observation["candidate"]["basis"],
            "checks_only": observation["checks_only"]["value"],
            "accepted": observation["acceptance"]["controller_accepted"],
            "validated": observation["structure"]["validated"],
            "awv": observation["accepted_with_validation"]["value"],
            "advisory": advice["action"],
            "feasible": advice["feasible"],
            "evidence_grade": observation["evidence_grade"],
            "chain_issues": observation["chain"]["issues"],
            "unknowns": observation["unknowns"],
        },
        "failures": failures,
        "outcome": "CORRECT" if not failures else "FAIL",
        "observation": observation,
        "advice": advice,
    }


def _run_finance_case(kind, case, expect, pending=None, hand=None,
                      hand_month=None):
    if kind == "ASSET":
        args = (case["convention"], case["table"], case["reported"])
        result = finance_checks.check_asset_return_rate(*args)
    else:
        args = (case["convention"], case["membership"], case["returns"],
                case["reported"])
        result = finance_checks.check_monthly_portfolio(*args)
    failures = _finance_failures(result, expect, pending, hand, hand_month)
    verdict = case_outcome(expect[0], result["total"])
    if verdict != "CORRECT":
        outcome = verdict
    else:
        # 总判定相同但数值/方法/手算/来源不符时不得标为 CORRECT。
        outcome = "CORRECT" if not failures else "FAIL"
    return {
        "id": case["id"],
        "group": kind,
        "record_class": "INDEPENDENT_SIMULATION",
        "title": case.get("title") or case.get("note") or "",
        "expected": {"total": expect[0], "numeric": expect[1],
                     "method": expect[2]},
        "observed": {"total": result["total"], "numeric": result["numeric"],
                     "method": result["method"],
                     "pending": result["pending"]},
        "failures": failures,
        "outcome": outcome,
        "detail": result,
        "args": args,
    }


# ---------------------------------------------------------------------------
# 兼容协议对比（旧预期 vs 新协议结果）
# ---------------------------------------------------------------------------
def _compat_entry(case_id, field, old, new):
    reason = COMPAT_REASONS.get(case_id, _DEFAULT_COMPAT_REASON)
    return {"id": case_id, "field": field, "old": old, "new": new,
            "reason": reason}


def _compat_round(row, legacy_expect):
    diffs = []
    observed = row["observed"]
    fields = (
        ("status", legacy_expect.get("status"), observed["status"]),
        ("candidate", legacy_expect.get("candidate"), observed["candidate"]),
        ("candidate_basis", legacy_expect.get("candidate_basis"),
         observed["candidate_basis"]),
        ("checks_only", legacy_expect.get("checks_only"),
         observed["checks_only"]),
        ("advisory", legacy_expect.get("advisory"), observed["advisory"]),
        ("feasible", legacy_expect.get("feasible"), observed["feasible"]),
    )
    for field, old, new in fields:
        if field in legacy_expect and old != new:
            diffs.append(_compat_entry(row["id"], field, old, new))
    if "submitted" in legacy_expect:
        new_submitted = row["observation"]["submitted"]["value"]
        if legacy_expect["submitted"] != new_submitted:
            diffs.append(_compat_entry(row["id"], "submitted",
                                       legacy_expect["submitted"],
                                       new_submitted))
    return diffs


def _compat_finance(row, legacy_case, use_expect):
    diffs = []
    observed = row["observed"]
    pairs = (("status", use_expect.get("expect"), observed["total"]),
             ("numeric", use_expect.get("numeric"), observed["numeric"]),
             ("method", use_expect.get("method"), observed["method"]))
    for field, old, new in pairs:
        if old is not None and old != new:
            diffs.append(_compat_entry(row["id"], field, old, new))
    return diffs


# ---------------------------------------------------------------------------
# 矩阵与计数
# ---------------------------------------------------------------------------
def _matrix(pairs):
    counts = {}
    for expected, observed in pairs:
        key = "%s|%s" % (expected, observed)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _count_values(values):
    counts = {}
    for value in values:
        counts[str(value)] = counts.get(str(value), 0) + 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# 输出与清单
# ---------------------------------------------------------------------------
def _inside_lab(path):
    lab = os.path.abspath(LAB_DIR)
    try:
        return os.path.commonpath([lab, os.path.abspath(path)]) == lab
    except ValueError:
        return False


def _registry_failures(results):
    """按预登记 ID 集合校验实际用例，而不是从运行列表倒推。"""
    failures = []
    ids = [row["id"] for row in results]
    expected = list(EXPECTED_IDS)
    if len(ids) != len(expected):
        failures.append("REGISTRY_SIZE:%d!=%d" % (len(ids), len(expected)))
    counts = {}
    for case_id in ids:
        counts[case_id] = counts.get(case_id, 0) + 1
    for case_id, count in counts.items():
        if count > 1:
            failures.append("REGISTRY_DUPLICATE:" + case_id)
    for case_id in expected:
        if case_id not in counts:
            failures.append("REGISTRY_MISSING:" + case_id)
    for case_id in counts:
        if case_id not in expected:
            failures.append("REGISTRY_UNEXPECTED:" + case_id)
    return failures


def _patch_diff():
    changed, unchanged, missing = [], [], []
    for name in LAB_SOURCES:
        digest = _sha256_file(os.path.join(LAB_DIR, name))
        if digest is None:
            missing.append(name)
        elif digest == R2_BASELINE.get(name):
            unchanged.append(name)
        else:
            changed.append(name)
    return {"changed": sorted(changed), "unchanged": sorted(unchanged),
            "missing": sorted(missing)}


def _import_paths():
    paths = {}
    for module in (fixtures, fixtures_v2, finance_checks, round_observer):
        path = getattr(module, "__file__", "") or ""
        paths[module.__name__] = {"file": os.path.basename(path),
                                  "inside_lab": _inside_lab(path)}
    return paths


def _build_payloads(results, samples, summary):
    public = {key: value for key, value in summary.items()
              if key not in ("manifest_failures", "manifest_errors")}
    public["manifest_status"] = "PENDING_VERIFICATION"
    return {
        "results.json": {"lab": LAB_NAME, "scope": "OFFLINE_PROTOTYPE_ONLY",
                         "cases": results, "summary": public},
        "samples/observer_samples.json": [item for item in samples
                                          if item["kind"] == "ROUND"],
        "samples/finance_samples.json": [item for item in samples
                                         if item["kind"] != "ROUND"],
    }


def _write_payload(path, payload):
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      allow_nan=False, indent=1)
    data = (text + "\n").encode("utf-8")
    with open(path, "wb") as handle:
        handle.write(data)
    return data


def _safe_entry_name(name):
    """清单条目只允许简单相对路径：拒绝绝对路径、盘符、上级目录与反斜杠。"""
    if not isinstance(name, str) or not name or name != name.strip():
        return False
    if name.startswith(("/", "\\")) or "\\" in name or ":" in name:
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _write_and_verify(out_dir, payloads, faults):
    failures = []
    entries = []
    seen = set()
    for name, payload in payloads.items():
        if not _safe_entry_name(name) or name in seen:
            failures.append("MANIFEST_ARTIFACT_NAME:" + str(name))
            continue
        seen.add(name)
        path = os.path.join(out_dir, name.replace("/", os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        _write_payload(path, payload)
        entries.append(("ARTIFACT", name, _sha256_file(path)))
    skipped = faults.get("missing_source")
    for name in LAB_SOURCES:
        if name == skipped:
            # 已声明的源码不能因为缺失而被静默跳过。
            failures.append("MANIFEST_DECLARED_SOURCE_MISSING:" + name)
            continue
        digest = _sha256_file(os.path.join(LAB_DIR, name))
        if digest is None:
            failures.append("MANIFEST_DECLARED_SOURCE_MISSING:" + name)
            continue
        entries.append(("SOURCE", name, digest))

    manifest_path = os.path.join(out_dir, "SHA256SUMS.txt")
    lines = []
    written = set()
    for kind, name, digest in sorted(entries, key=lambda item: (item[0],
                                                                item[1])):
        key = (kind, name)
        if key in written:
            failures.append("MANIFEST_DUPLICATE:" + name)
            continue
        written.add(key)
        lines.append("%s  %-8s  %s" % (digest, kind, name))
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")

    if faults.get("bytes"):
        target = os.path.join(out_dir, "results.json")
        with open(target, "ab") as handle:
            handle.write(b" ")

    try:
        with open(manifest_path, "r", encoding="utf-8") as handle:
            read_lines = handle.read().splitlines()
    except OSError:
        failures.append("MANIFEST_READ_FAIL")
        return failures
    recorded = {}
    for line in read_lines:
        parts = line.split(None, 2)
        if len(parts) != 3 or parts[1] not in ("ARTIFACT", "SOURCE"):
            failures.append("MANIFEST_FORMAT")
            continue
        _, kind, name = parts
        if not _safe_entry_name(name):
            failures.append("MANIFEST_PATH_UNEXPECTED:" + name)
            continue
        if (kind, name) in recorded:
            failures.append("MANIFEST_DUPLICATE:" + name)
            continue
        recorded[(kind, name)] = parts[0]
    for key in written:
        if key not in recorded:
            failures.append("MANIFEST_ENTRY_MISSING:" + key[1])
    for key, digest in recorded.items():
        kind, name = key
        if kind == "ARTIFACT":
            path = os.path.join(out_dir, name.replace("/", os.sep))
        else:
            path = os.path.join(LAB_DIR, name)
        actual = _sha256_file(path)
        if actual is None:
            failures.append("MANIFEST_FILE_MISSING:" + name)
        elif actual != digest:
            failures.append("MANIFEST_HASH_MISMATCH:" + name)
    for name in _artifacts_on_disk(out_dir):
        if ("ARTIFACT", name) not in recorded:
            failures.append("MANIFEST_EXTRA_ARTIFACT:" + name)
    return failures


def _artifacts_on_disk(out_dir):
    found = []
    for root, _dirs, files in os.walk(out_dir):
        for name in files:
            path = os.path.join(root, name)
            rel = os.path.relpath(path, out_dir).replace(os.sep, "/")
            if rel in ("SHA256SUMS.txt", RECEIPT_NAME):
                continue
            found.append(rel)
    return sorted(found)


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def _round_cases(faults):
    overrides = faults.get("round_expect") or {}
    cases = []
    for case in fixtures.ALL_ROUND_CASES:
        expect = dict(fixtures_v2.V2_ROUND_EXPECT[case["id"]])
        expect.update(overrides.get(case["id"]) or {})
        cases.append((case, expect))
    for case in fixtures_v2.NEW_ROUND_CASES:
        expect = dict(case["expect"])
        expect.update(overrides.get(case["id"]) or {})
        cases.append((case, expect))
    return cases


def _finance_cases(faults):
    overrides = faults.get("finance_expect") or {}
    cases = []
    for case in fixtures.ASSET_CASES:
        expect = fixtures_v2.V2_ASSET_EXPECT[case["id"]]
        expect = tuple(overrides.get(case["id"], expect))
        cases.append(("ASSET", case, expect, None, case.get("hand"), None))
    for case in fixtures.PORTFOLIO_CASES:
        expect = fixtures_v2.V2_PORTFOLIO_EXPECT[case["id"]]
        expect = tuple(overrides.get(case["id"], expect))
        cases.append(("PORTFOLIO", case, expect, None, None, None))
    for case in fixtures_v2.NEW_ASSET_CASES:
        expect = tuple(overrides.get(case["id"], case["expect"]))
        cases.append(("ASSET", case, expect, case.get("pending"), None, None))
    for case in fixtures_v2.NEW_PORTFOLIO_CASES:
        expect = tuple(overrides.get(case["id"], case["expect"]))
        cases.append(("PORTFOLIO", case, expect, case.get("pending"), None,
                      None))
    return cases


def run(out_dir, faults=None):
    faults = faults or {}
    summary = {
        "lab": LAB_NAME,
        "scope": "OFFLINE_PROTOTYPE_ONLY",
        "case_failures": 0,
        "boundary_failures": 0,
        "manifest_failures": 0,
        "dependency_failures": 0,
        "cases": 0,
        "rounds": 0,
        "finance": 0,
    }
    results = []
    samples = []
    boundary = {}
    round_rows = []
    finance_rows = []
    compat = []

    round_cases = _round_cases(faults)
    for case, expect in round_cases:
        row = _run_round_case(case, expect)
        results.append(row)
        round_rows.append(row)
        samples.append({"id": row["id"], "kind": "ROUND",
                        "payload": {"observation": row["observation"],
                                    "advice": row["advice"]}})
        if case["id"] in fixtures_v2.V2_ROUND_EXPECT:
            compat.extend(_compat_round(row, case["expect"]))

    finance_cases = _finance_cases(faults)
    for kind, case, expect, pending, hand, hand_month in finance_cases:
        if kind == "PORTFOLIO" and case["id"] in fixtures_v2.V2_PORTFOLIO_EXPECT:
            convention, membership, returns, reported = \
                fixtures_v2.legacy_portfolio(case)
            adapted = dict(case)
            adapted.update({"convention": convention,
                            "membership": membership, "returns": returns,
                            "reported": reported})
            row = _run_finance_case(kind, adapted, expect, pending, hand,
                                    hand_month)
        else:
            row = _run_finance_case(kind, case, expect, pending, hand,
                                    hand_month)
        results.append(row)
        finance_rows.append(row)
        samples.append({"id": row["id"], "kind": kind,
                        "payload": row["detail"]})
        if case["id"] in fixtures_v2.V2_ASSET_EXPECT:
            compat.extend(_compat_finance(row, case, {
                "expect": case["expect"], "numeric": case["numeric"],
                "method": case["method"]}))
        elif case["id"] in fixtures_v2.V2_PORTFOLIO_EXPECT:
            compat.extend(_compat_finance(row, case, {
                "expect": case["expect"], "numeric": case["numeric"],
                "method": case["method"]}))

    duplicate = faults.get("duplicate_detail")
    if duplicate:
        target = next((item for item in samples if item["id"] == duplicate),
                      None)
        if target is not None:
            samples.append(dict(target))
    drop = faults.get("drop_detail")
    if drop:
        samples = [item for item in samples if item["id"] != drop]

    dropped_case = faults.get("drop_case")
    if dropped_case:
        # 模拟“用例、结果、明细同时少一条”：三者一起消失。
        results = [row for row in results if row["id"] != dropped_case]
        samples = [item for item in samples if item["id"] != dropped_case]
        round_rows = [row for row in round_rows if row["id"] != dropped_case]
        finance_rows = [row for row in finance_rows
                        if row["id"] != dropped_case]

    detail_failures = []
    ids = [row["id"] for row in results]
    seen = {}
    for case_id in ids:
        seen[case_id] = seen.get(case_id, 0) + 1
    for case_id, count in seen.items():
        if count > 1:
            detail_failures.append("DETAIL_DUPLICATE:" + case_id)
    sample_ids = [item["id"] for item in samples]
    for case_id in ids:
        if sample_ids.count(case_id) == 0:
            detail_failures.append("DETAIL_MISSING:" + case_id)
        elif sample_ids.count(case_id) > 1:
            detail_failures.append("DETAIL_DUPLICATE:" + case_id)
    for case_id in sample_ids:
        if case_id not in seen:
            detail_failures.append("DETAIL_ORPHAN:" + case_id)

    boundary["import_paths"] = _import_path_failures()
    boundary["baseline_copy"] = _baseline_failures()
    boundary["module_boundary"] = _module_boundary_failures()
    boundary["model_whitelist"] = _whitelist_failures()
    boundary["hand_asset"] = _hand_asset_failures()
    boundary["hand_portfolio"] = _hand_portfolio_failures()
    boundary["invariance_asset"] = _invariance_asset_failures()
    boundary["invariance_portfolio"] = _invariance_portfolio_failures()
    boundary["determinism"] = _determinism_failures(
        round_cases,
        [("ASSET", case, (case["convention"], case["table"], case["reported"]))
         for _kind, case, _expect, _pending, _hand, _hm in finance_cases
         if "convention" in case and "table" in case]
        + [("PORTFOLIO", case,
            (case["convention"], case["membership"], case["returns"],
             case["reported"]))
           for _kind, case, _expect, _pending, _hand, _hm in finance_cases
           if "convention" in case and "membership" in case])
    boundary["advisory_purity"] = _advisory_purity_failures(round_rows)

    injected = faults.get("boundary")
    if injected and injected in boundary:
        boundary[injected].append("INJECTED_FAILURE")

    outcome_counts = _count_values([row["outcome"] for row in results])
    summary["cases"] = len(results)
    summary["rounds"] = len(round_rows)
    summary["finance"] = len(finance_rows)
    summary["outcome_counts"] = outcome_counts
    summary["case_failures"] = sum(
        1 for row in results if row["failures"] or row["outcome"] != "CORRECT"
    ) + len(detail_failures)
    summary["boundary_failures"] = sum(len(value) for value in boundary.values())
    summary["dependency_failures"] = len(IMPORT_FAILURES)
    summary["detail_failures"] = detail_failures
    summary["states"] = {
        "rounds_status": _count_values(row["observed"]["status"]
                                       for row in round_rows),
        "rounds_terminal": _count_values(row["observed"]["terminal"]
                                         for row in round_rows),
        "rounds_advisory": _count_values(row["observed"]["advisory"]
                                         for row in round_rows),
        "finance_total": _count_values(row["observed"]["total"]
                                       for row in finance_rows),
        "finance_numeric": _count_values(row["observed"]["numeric"]
                                         for row in finance_rows),
        "finance_method": _count_values(row["observed"]["method"]
                                        for row in finance_rows),
    }
    summary["matrices"] = {
        "rounds_advisory": _matrix(
            (row["expected"]["advisory"], row["observed"]["advisory"])
            for row in round_rows),
        "finance_total": _matrix(
            (row["expected"]["total"], row["observed"]["total"])
            for row in finance_rows),
        "finance_numeric": _matrix(
            (row["expected"]["numeric"], row["observed"]["numeric"])
            for row in finance_rows),
        "finance_method": _matrix(
            (row["expected"]["method"], row["observed"]["method"])
            for row in finance_rows),
    }
    record_counts = _count_values(row["record_class"] for row in results)
    summary["record_classes"] = record_counts
    summary["real_machine_runs"] = 0
    if record_counts.get("UNCLASSIFIED"):
        summary["case_failures"] += record_counts["UNCLASSIFIED"]
    summary["unknowns"] = {
        "finance_expected_unknown": sum(
            1 for row in finance_rows if row["expected"]["total"] == "UNKNOWN"),
        "finance_observed_unknown": sum(
            1 for row in finance_rows if row["observed"]["total"] == "UNKNOWN"),
        "rounds_expected_no_conclusion": sum(
            1 for row in round_rows
            if row["expected"]["advisory"] == "NO_CONCLUSION_UNKNOWN"),
        "rounds_observed_no_conclusion": sum(
            1 for row in round_rows
            if row["observed"]["advisory"] == "NO_CONCLUSION_UNKNOWN"),
        "rounds_candidate_none": sum(
            1 for row in round_rows if row["observed"]["candidate"] is None),
        "rounds_validated_none": sum(
            1 for row in round_rows if row["observed"]["validated"] is None),
        "rounds_sealed_none": len(round_rows),
    }
    unexplained = [item for item in compat
                   if item["reason"] == _DEFAULT_COMPAT_REASON]
    summary["compat"] = {
        "different": len(compat),
        "unexplained": len(unexplained),
        "differences": compat,
    }
    if unexplained:
        summary["case_failures"] += len(unexplained)

    registry = _registry_failures(results)
    summary["registry"] = {"expected": len(EXPECTED_IDS),
                           "observed": len(results),
                           "failures": registry}
    summary["case_failures"] += len(registry)
    summary["patch"] = _patch_diff()
    summary["import_paths"] = _import_paths()

    payloads = _build_payloads(results, samples, summary)
    manifest_failures = _write_and_verify(out_dir, payloads, faults)
    summary["manifest_failures"] = len(manifest_failures)
    summary["manifest_errors"] = manifest_failures
    code = exit_code(summary)
    receipt = {
        "status": "PASS" if code == EXIT_OK else "FAIL",
        "exit_code": code,
        "case_failures": summary["case_failures"],
        "boundary_failures": summary["boundary_failures"],
        "registry_failures": registry,
        "manifest_status": "VERIFIED" if not manifest_failures else "FAILED",
        "manifest_errors": manifest_failures,
        "manifest_digest": _sha256_file(os.path.join(out_dir,
                                                     "SHA256SUMS.txt")),
        "artifacts": sorted(payloads),
        "sources": list(LAB_SOURCES),
    }
    _write_payload(os.path.join(out_dir, RECEIPT_NAME), receipt)
    summary["receipt_written"] = True

    LAST_RESULT.clear()
    LAST_RESULT.update({"summary": summary, "cases": results,
                        "boundary": boundary, "out_dir": out_dir,
                        "receipt": receipt})
    return summary


def exit_code(summary):
    if summary.get("dependency_failures"):
        return EXIT_DEPENDENCY
    if summary.get("manifest_failures"):
        return EXIT_MANIFEST
    if summary.get("boundary_failures"):
        return EXIT_BOUNDARY
    if summary.get("case_failures"):
        return EXIT_CASES
    return EXIT_OK


def _print_summary(summary, code):
    print("LAB=" + LAB_NAME)
    print("CASES=%d ROUNDS=%d FINANCE=%d"
          % (summary["cases"], summary["rounds"], summary["finance"]))
    print("OUTCOMES=" + json.dumps(summary["outcome_counts"],
                                   ensure_ascii=False, sort_keys=True))
    print("STATUS=" + json.dumps(summary["states"], ensure_ascii=False,
                                 sort_keys=True))
    print("MATRIX_TOTAL=" + json.dumps(summary["matrices"]["finance_total"],
                                       ensure_ascii=False, sort_keys=True))
    print("MATRIX_ADVISORY=" + json.dumps(
        summary["matrices"]["rounds_advisory"], ensure_ascii=False,
        sort_keys=True))
    print("UNKNOWNS=" + json.dumps(summary["unknowns"], ensure_ascii=False,
                                   sort_keys=True))
    print("RECORD_CLASSES=" + json.dumps(summary["record_classes"],
                                         ensure_ascii=False, sort_keys=True))
    print("REAL_MACHINE_RUNS=%d" % summary["real_machine_runs"])
    print("COMPAT_DIFF=%d COMPAT_UNEXPLAINED=%d"
          % (summary["compat"]["different"], summary["compat"]["unexplained"]))
    print("CASE_FAILURES=%d BOUNDARY_FAILURES=%d MANIFEST_FAILURES=%d"
          " DEPENDENCY_FAILURES=%d"
          % (summary["case_failures"], summary["boundary_failures"],
             summary["manifest_failures"], summary["dependency_failures"]))
    for name, failures in sorted(LAST_RESULT.get("boundary", {}).items()):
        if failures:
            print("BOUNDARY " + name + " " + ",".join(failures))
    for row in LAST_RESULT.get("cases", []):
        if row["failures"] or row["outcome"] != "CORRECT":
            print("CASE %-5s %-12s %s" % (row["id"], row["outcome"],
                                          ",".join(row["failures"])))
    for name in summary.get("manifest_errors") or ():
        print("MANIFEST " + name)
    print("EXIT=%d" % code)


def main(argv=None, faults=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    name = None
    quiet = False
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--quiet":
            quiet = True
            index += 1
        elif token == "--out":
            if index + 1 >= len(argv):
                print("E_ARG_OUT")
                return EXIT_ARGS
            name = argv[index + 1]
            index += 2
        else:
            print("E_ARG_UNKNOWN")
            return EXIT_ARGS
    if IMPORT_FAILURES:
        print("E_IMPORT")
        return EXIT_DEPENDENCY
    out_dir, error = _new_out_dir(name)
    if error:
        print(error)
        return EXIT_ARGS
    try:
        summary = run(out_dir, faults)
    except Exception:
        print("E_RUNTIME")
        return EXIT_RUNTIME
    code = exit_code(summary)
    if not quiet:
        _print_summary(summary, code)
    return code


if __name__ == "__main__":
    sys.exit(main())
