"""任务 7B / 7C：独立 Python 命令行入口。

用法（在正式项目根目录运行）::

    python -B -X utf8 -m agent.main --help
    python -B -X utf8 -m agent.main list
    python -B -X utf8 -m agent.main list --json
    python -B -X utf8 -m agent.main check --json
    python -B -X utf8 -m agent.main check --task-id Q001 --model <模型ID>
    python -B -X utf8 -m agent.main inspect --experiment-id e --system-id s --task-id Q001
    python -B -X utf8 -m agent.main verify  --experiment-id e --system-id s --task-id Q001
    python -B -X utf8 -m agent.main run --experiment-id e --system-id s \\
        --task-id Q001 --model <模型ID> [--allow-real-run] [Docker 配置]
    python -B -X utf8 -m agent.main batch-plan --experiment-id e --system-id s \\
        --model <模型ID> --task-ids Q003 Q011 [--json]
    python -B -X utf8 -m agent.main batch-run  --experiment-id e --system-id s \\
        --model <模型ID> --all [--allow-real-run] [预算参数] [Docker 配置]
    python -B -X utf8 -m agent.main summary --experiment-id e --system-id s [--json]

本模块只负责参数解析、输出与退出码；单题编排在 ``agent.runner``，
批量编排与统计在 ``agent.batch``。
导入本模块不联网、不探测 Docker、不读写实验目录、不调用模型。
真实凭据仍由 ``LLMClient`` 从既有环境变量读取，命令行不接受明文密钥。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from .batch import (
    BATCH_EXIT_HELP,
    BatchOptions,
    BatchRunner,
)
from .config import AgentConfig
from .runner import (
    CheckOptions,
    EXIT_CODE_HELP,
    EXIT_INTEGRITY,
    EXIT_OK,
    EXIT_PREFLIGHT,
    EXIT_USAGE,
    RunOptions,
    RunnerError,
    TaskRunner,
)
from .task_loader import TaskBankError, TaskNotFoundError

__all__ = ["main", "build_parser"]

_EPILOG_LINES = "\n".join(
    f"  {code}: {text}" for code, text in EXIT_CODE_HELP
)
_BATCH_EPILOG_LINES = "\n".join(
    f"  {code}: {text}" for code, text in BATCH_EXIT_HELP
)

_DESCRIPTION = (
    "Financial-Agent 单题与批量运行命令行入口。\n"
    "默认离线只读；run / batch-run 未经 --allow-real-run 显式授权时安全拒绝产生真实模型请求。"
)


class _ArgumentParser(argparse.ArgumentParser):
    """关闭参数缩写，并把参数错误转为固定安全文案（不回显原始参数）。"""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _argument_error(message)


def _argument_error(message: str) -> RunnerError:
    """把 argparse 原文映射为稳定、不含用户取值的错误。"""
    lowered = str(message).lower()
    if "required" in lowered:
        return RunnerError("ARGUMENT_MISSING", "缺少必需参数")
    if "unrecognized arguments" in lowered:
        return RunnerError("ARGUMENT_UNKNOWN", "包含无法识别的参数")
    if "ambiguous" in lowered:
        return RunnerError("ARGUMENT_AMBIGUOUS", "参数缩写存在歧义，请使用完整参数名")
    if "invalid choice" in lowered:
        return RunnerError("ARGUMENT_INVALID", "子命令取值非法")
    if "invalid" in lowered:
        return RunnerError("ARGUMENT_INVALID", "参数取值非法")
    return RunnerError("ARGUMENT_ERROR", "命令行参数不合法")


def _add_identity(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--experiment-id", required=True, help="实验标识（字母数字开头，最多 64 位）")
    parser.add_argument("--system-id", required=True, help="系统标识（字母数字开头，最多 64 位）")
    parser.add_argument("--task-id", required=True, help="题号，例如 Q001")


def _add_docker(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("可信后端配置（真实运行前必须显式提供）")
    group.add_argument("--docker-enabled", action="store_true",
                       help="显式启用 Docker 后端（仍需真实环境核验）")
    group.add_argument("--docker-executable", default="",
                       help="Docker 可执行文件绝对路径（留空表示由 PATH 固定解析）")
    group.add_argument("--image-ref", default="financial-agent/python-runtime:3b",
                       help="目标镜像引用")
    group.add_argument("--expected-image-id", default="",
                       help="预期镜像 ID（sha256:...），必须与真实核验一致")
    group.add_argument("--expected-image-digest", default="",
                       help="预期镜像摘要（可选，sha256:...）")


def _add_task_selection(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--task-ids", nargs="+", default=None,
                       help="显式题号列表（空格或逗号分隔），与 --all 互斥")
    group.add_argument("--all", dest="run_all", action="store_true",
                       help="选择公开题库全部真实题号，与 --task-ids 互斥")


def _add_batch_budget(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--max-model-calls", type=int, default=12,
                        help="单题最多模型调用次数（沿用 7B 预算）")
    parser.add_argument("--max-repair-attempts", type=int, default=3,
                        help="单题最多结构修复次数")
    parser.add_argument("--code-execution-timeout", type=float, default=120.0,
                        help="单次代码执行超时（秒）")
    parser.add_argument("--model-timeout-seconds", type=float, default=60.0,
                        help="单次模型请求超时（秒）")
    parser.add_argument("--max-tokens", type=int, default=2048,
                        help="单次模型响应最大 Token 数")
    parser.add_argument("--max-total-model-calls", type=int, default=None,
                        help="批量累计模型调用上限（跨重启按台账累计）")


def _split_task_ids(values: Optional[Sequence[str]]) -> tuple[str, ...]:
    """把命令行题号展平并去空；格式与重复校验交给 BatchOptions。"""
    if not values:
        return ()
    items: list[str] = []
    for value in values:
        for part in str(value).split(","):
            text = part.strip()
            if text:
                items.append(text)
    return tuple(items)



def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="python -m agent.main",
        description=_DESCRIPTION,
        epilog="退出码：\n" + _EPILOG_LINES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--json", action="store_true",
                        help="以单一 JSON 对象输出，便于后续程序读取")
    parser.add_argument("--experiments-root", default=None,
                        help="实验输出根目录（默认使用项目内 experiments）")
    subparsers = parser.add_subparsers(
        dest="command",
        metavar="{list,check,inspect,verify,run,batch-plan,batch-run,summary}",
    )

    list_parser = subparsers.add_parser(
        "list", help="列出公开题库真实题号与元信息",
        description="列出公开题库中的真实题号、模块、标题与输入输出数量（只读，不创建目录）。",
    )
    list_parser.add_argument("--json", action="store_true", help="输出 JSON")

    check_parser = subparsers.add_parser(
        "check", help="运行前离线检查（不联网、不探测 Docker、不调用模型）",
        description="执行有明确边界的离线运行前检查；真实 API 认证与 Docker 可用性需真实环境确认。",
    )
    check_parser.add_argument("--json", action="store_true", help="输出 JSON")
    check_parser.add_argument("--task-id", default=None, help="可选：指定题号")
    check_parser.add_argument("--experiment-id", default=None, help="可选：实验标识")
    check_parser.add_argument("--system-id", default=None, help="可选：系统标识")
    check_parser.add_argument("--model", default=None, help="可选：模型 ID")
    check_parser.add_argument("--max-model-calls", type=int, default=None)
    check_parser.add_argument("--max-repair-attempts", type=int, default=None)
    check_parser.add_argument("--code-execution-timeout", type=float, default=None)
    check_parser.add_argument("--probe-workspace", action="store_true",
                              help="可选：用临时工作区检查授权输入投放并清理")
    _add_docker(check_parser)

    inspect_parser = subparsers.add_parser(
        "inspect", help="只读查看单题综合状态",
        description="综合 Recorder 与运行预登记状态，输出未开始/进行中/已完成/待处理等状态。",
    )
    inspect_parser.add_argument("--json", action="store_true", help="输出 JSON")
    _add_identity(inspect_parser)

    verify_parser = subparsers.add_parser(
        "verify", help="只读校验已封存答卷完整性",
        description="复用 Recorder.verify，并核对当前题库版本与封存版本是否一致。",
    )
    verify_parser.add_argument("--json", action="store_true", help="输出 JSON")
    _add_identity(verify_parser)

    run_parser = subparsers.add_parser(
        "run", help="单题运行（默认安全拒绝真实付费调用）",
        description="编排一次单题运行；未显式 --allow-real-run 时不会产生真实模型请求。",
    )
    run_parser.add_argument("--json", action="store_true", help="输出 JSON")
    _add_identity(run_parser)
    run_parser.add_argument("--model", required=True, help="显式模型 ID（无默认付费模型）")
    run_parser.add_argument("--max-model-calls", type=int, default=12)
    run_parser.add_argument("--max-repair-attempts", type=int, default=3)
    run_parser.add_argument("--code-execution-timeout", type=float, default=120.0)
    run_parser.add_argument("--model-timeout", type=float, default=60.0)
    run_parser.add_argument("--max-tokens", type=int, default=2048)
    run_parser.add_argument("--model-version", default=None, help="可选模型版本（仅在无实际响应模型时使用）")
    run_parser.add_argument("--code-version", default=None, help="可选代码版本标识")
    run_parser.add_argument("--allow-real-run", action="store_true",
                            help="显式授权真实付费运行（必须同时提供可信后端配置）")
    _add_docker(run_parser)

    plan_parser = subparsers.add_parser(
        "batch-plan", help="只读批量计划（不创建目录、不登记、不调用模型）",
        description="读取真实题库与既有 7A/7B 状态，输出批量计划；完全只读。",
        epilog="批量退出码：\n" + _BATCH_EPILOG_LINES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    plan_parser.add_argument("--json", action="store_true", help="输出 JSON")
    plan_parser.add_argument("--experiment-id", required=True, help="实验标识")
    plan_parser.add_argument("--system-id", required=True, help="系统标识")
    plan_parser.add_argument("--model", required=True, help="显式模型 ID")
    _add_task_selection(plan_parser)
    _add_batch_budget(plan_parser)
    plan_parser.add_argument("--model-version", default=None, help="可选模型版本")
    plan_parser.add_argument("--code-version", default=None, help="可选代码版本")
    plan_parser.add_argument("--allow-real-run", action="store_true",
                             help="仅用于展示真实运行授权状态；计划本身不产生调用")
    _add_docker(plan_parser)

    batch_run_parser = subparsers.add_parser(
        "batch-run", help="串行批量运行（默认安全拒绝真实付费调用）",
        description="复用 7B 单题链路串行执行；默认拒绝真实付费调用。",
        epilog="批量退出码：\n" + _BATCH_EPILOG_LINES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    batch_run_parser.add_argument("--json", action="store_true", help="输出 JSON")
    batch_run_parser.add_argument("--experiment-id", required=True, help="实验标识")
    batch_run_parser.add_argument("--system-id", required=True, help="系统标识")
    batch_run_parser.add_argument("--model", required=True, help="显式模型 ID")
    _add_task_selection(batch_run_parser)
    _add_batch_budget(batch_run_parser)
    batch_run_parser.add_argument("--model-version", default=None, help="可选模型版本")
    batch_run_parser.add_argument("--code-version", default=None, help="可选代码版本")
    batch_run_parser.add_argument("--allow-real-run", action="store_true",
                                  help="显式授权真实付费运行（必须同时提供可信后端配置）")
    _add_docker(batch_run_parser)

    summary_parser = subparsers.add_parser(
        "summary", help="只读实验汇总（不调用模型、不执行代码、不启动 Docker）",
        description="依据 7A/7B 真实持久化记录、manifest 与批量台账输出统计。",
        epilog="批量退出码：\n" + _BATCH_EPILOG_LINES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    summary_parser.add_argument("--json", action="store_true", help="输出 JSON")
    summary_parser.add_argument("--experiment-id", required=True, help="实验标识")
    summary_parser.add_argument("--system-id", required=True, help="系统标识")
    summary_parser.add_argument("--task-ids", nargs="+", default=None,
                                help="可选：显式题号列表（缺省为公开题库全部题号）")
    summary_parser.add_argument("--batch-id", default=None,
                                help="可选：明确批次 ID，用于区分本轮新增与历史完成")

    return parser


def _config(args: argparse.Namespace) -> AgentConfig:
    root = Path(args.experiments_root) if args.experiments_root else None
    return AgentConfig(experiments_root=root)


def _docker_config(args: argparse.Namespace) -> Any:
    from .docker_backend import DockerBackendConfig
    provided = (
        getattr(args, "docker_enabled", False)
        or bool(getattr(args, "docker_executable", ""))
        or bool(getattr(args, "expected_image_id", ""))
        or bool(getattr(args, "expected_image_digest", ""))
    )
    if not provided:
        return None
    return DockerBackendConfig(
        enabled=bool(getattr(args, "docker_enabled", False)),
        docker_executable=getattr(args, "docker_executable", "") or "",
        image_ref=getattr(args, "image_ref", ""),
        expected_image_id=getattr(args, "expected_image_id", "") or "",
        expected_image_digest=getattr(args, "expected_image_digest", "") or "",
    )


def _emit_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _emit_lines(lines: Sequence[str]) -> None:
    for line in lines:
        sys.stdout.write(f"{line}\n")


def _print_list(payload: dict) -> None:
    _emit_lines([
        f"公开题库版本: {payload.get('tasks_version')}",
        f"题目数量: {payload.get('count')}",
    ])
    for item in payload.get("tasks") or []:
        _emit_lines([
            f"- {item['task_id']} | {item.get('module')} | {item.get('title')}"
            f" | 输入 {item.get('input_count')} | 输出 {item.get('output_count')}"
        ])


def _print_check(payload: dict) -> None:
    state_text = {
        "passed": "已检查通过",
        "failed": "检查失败",
        "not_checked": "尚未检查",
        "needs_real_environment": "需要真实环境确认",
    }
    _emit_lines([f"检查结论: {payload.get('status')}"])
    for item in payload.get("checks") or []:
        _emit_lines([
            f"- [{state_text.get(item['state'], item['state'])}] "
            f"{item['name']}: {item['detail']}"
        ])
    _emit_lines([payload.get("note", "")])


def _print_status(payload: dict) -> None:
    _emit_lines([
        f"状态: {payload.get('status')}",
        f"题号: {payload.get('task_id')}",
        f"实验: {payload.get('experiment_id')} / {payload.get('system_id')}",
        f"说明: {payload.get('detail')}",
    ])
    if payload.get("reason"):
        _emit_lines([f"原因: {payload['reason']}"])
    if payload.get("execution_id"):
        _emit_lines([f"运行身份: {payload['execution_id']}"])


def _print_run(payload: dict) -> None:
    _print_status(payload)
    _emit_lines([
        f"模型调用次数: {payload.get('model_calls')}",
        f"是否已提交: {payload.get('committed')}",
        f"是否需人工复核: {payload.get('requires_review')}",
    ])
    if payload.get("warnings"):
        _emit_lines(["警告: " + ", ".join(payload["warnings"])])
    _emit_lines([f"退出码: {payload.get('exit_code')}"])


def _print_failure(payload: dict) -> bool:
    """批量/汇总在参数或条件不合法时只输出稳定失败信息。"""
    if payload.get("status") not in ("CONTRACT_INVALID", "PREFLIGHT_FAILED"):
        return False
    if payload.get("reason"):
        _emit_lines([f"原因: {payload['reason']}"])
    _emit_lines([
        f"状态: {payload.get('status')}",
        f"说明: {payload.get('detail')}",
        f"退出码: {payload.get('exit_code')}",
    ])
    return True


def _print_batch_plan(payload: dict) -> None:
    if _print_failure(payload):
        return
    selection = payload.get("selection") or {}
    counts = payload.get("counts") or {}
    budget = payload.get("budget") or {}
    backend = payload.get("backend") or {}
    _emit_lines([
        f"计划状态: {payload.get('status')}",
        f"实验: {payload.get('experiment_id')} / {payload.get('system_id')}",
        f"选择方式: {selection.get('mode')} | 题目数量: {selection.get('count')}",
        f"计划新运行: {payload.get('planned_new_runs')} | 预计最大模型调用: {payload.get('planned_max_model_calls')}",
        f"已有可信结果: {counts.get('committed_trusted')} | 已有失败: {counts.get('failed_recorded')}",
        f"待人工复核: {counts.get('needs_manual_review')} | 进行中/中断: {counts.get('busy_or_interrupted')}",
        f"批量上限: {budget.get('max_total_model_calls')} | 已确认累计调用: {budget.get('confirmed_model_calls')}",
        f"后端模式: {backend.get('mode')} | 真实运行授权: {backend.get('real_run_authorized')}",
    ])
    if payload.get("warnings"):
        _emit_lines(["警告: " + ", ".join(payload["warnings"])])
    _emit_lines([str(payload.get("note") or "")])


def _print_batch_run(payload: dict) -> None:
    if _print_failure(payload):
        return
    counters = payload.get("counts") or {}
    session = payload.get("session") or {}
    budget = payload.get("budget") or {}
    _emit_lines([
        f"状态: {payload.get('status')}",
        f"实验: {payload.get('experiment_id')} / {payload.get('system_id')}",
        f"说明: {payload.get('detail')}",
    ])
    if payload.get("reason"):
        _emit_lines([f"停止原因: {payload['reason']}"])
    _emit_lines([
        f"新运行 {counters.get('ran', 0)} | 提交 {counters.get('committed', 0)}"
        f" | 失败 {counters.get('failed', 0)}"
        f" | 跳过(已有) {counters.get('skipped_committed', 0)}"
        f" | 跳过(失败) {counters.get('skipped_failed', 0)}",
        f"忙碌 {counters.get('busy', 0)} | 待人工 {counters.get('manual', 0)}"
        f" | 预算停止 {counters.get('budget_stopped', 0)}",
        f"本轮模型调用: {session.get('model_calls', 0)}"
        f" | 累计确认调用: {budget.get('confirmed_model_calls', 0)}",
    ])
    for item in payload.get("tasks") or []:
        if item.get("action") == "SKIP_COMMITTED":
            continue
        _emit_lines([
            f"- {item.get('task_id')} [{item.get('action')}] {item.get('status')}"
            f" calls={item.get('model_calls')}"
        ])
    if payload.get("warnings"):
        _emit_lines(["警告: " + ", ".join(payload["warnings"])])
    _emit_lines([f"退出码: {payload.get('exit_code')}"])


def _print_summary(payload: dict) -> None:
    if _print_failure(payload):
        return
    counts = payload.get("counts") or {}
    metering = payload.get("metering") or {}
    tokens = metering.get("tokens") or {}
    newly = counts.get("newly_completed")
    newly_text = "未知" if newly is None else str(newly)
    _emit_lines([
        f"汇总状态: {payload.get('status')}",
        f"实验: {payload.get('experiment_id')} / {payload.get('system_id')}",
        f"选择题目: {counts.get('selected')} | 尚未开始: {counts.get('not_started')}",
        f"已有可信完成: {counts.get('existing_trusted_completed')}"
        f" | 累计可信完成: {counts.get('completed_trusted_total')}"
        f" | 批量新完成: {newly_text}",
        f"失败记录: {counts.get('failed_recorded')} | 忙碌/中断: {counts.get('busy_or_interrupted')}",
        f"待人工复核: {counts.get('needs_manual_review')} | 不可信/不完整: {counts.get('untrusted_or_incomplete')}",
        f"独立运行次数: {metering.get('executions')} | 模型调用: {metering.get('model_calls')}"
        f" | 执行次数: {metering.get('execution_count')} | 修复次数: {metering.get('repair_count')}",
        f"统计完整: {payload.get('statistics_complete')}",
    ])
    batch_scope = (payload.get("batch") or {}).get("scope") or {}
    if batch_scope.get("note"):
        _emit_lines([f"完成口径: {batch_scope.get('note')}"])
    for name in (
        "prompt_tokens", "completion_tokens", "total_tokens",
        "prompt_cache_hit_tokens", "prompt_cache_miss_tokens", "reasoning_tokens",
    ):
        item = tokens.get(name) or {}
        _emit_lines([
            f"- {name}: sum={item.get('sum')} known={item.get('known_count')}"
            f" missing={item.get('missing_count')} coverage={item.get('coverage')}"
        ])
    if payload.get("incomplete_reasons"):
        _emit_lines(["统计不完整原因: " + ", ".join(payload["incomplete_reasons"])])
    _emit_lines([str(payload.get("note") or ""), f"退出码: {payload.get('exit_code')}"])


def _report_error(want_json: bool, status: str, reason: str, detail: str,
                  exit_code: int) -> int:
    payload = {
        "status": status,
        "reason": reason,
        "detail": detail,
        "exit_code": exit_code,
    }
    if want_json:
        _emit_json(payload)
    else:
        _emit_lines([f"状态: {status}", f"原因: {reason}", f"说明: {detail}"])
    return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    """命令行主入口：返回进程退出码（不自行 sys.exit）。"""
    arguments = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in arguments
    parser = build_parser()
    try:
        args = parser.parse_args(arguments)
    except SystemExit as exc:  # --help 等标准退出
        return int(exc.code or 0)
    except RunnerError as exc:
        return _report_error(want_json, "CONTRACT_INVALID", exc.code,
                             str(exc), EXIT_USAGE)

    if args.command is None:
        parser.print_help()
        return EXIT_USAGE

    want_json = bool(getattr(args, "json", False) or want_json)

    try:
        config = _config(args)
        runner = TaskRunner(config)
    except (RunnerError, OSError, ValueError) as exc:
        code = getattr(exc, "code", "CONFIG_INVALID")
        return _report_error(want_json, "CONTRACT_INVALID", str(code),
                             "项目配置无效", EXIT_USAGE)

    try:
        if args.command == "list":
            payload = runner.list_tasks()
            if want_json:
                _emit_json(payload)
            else:
                _print_list(payload)
            return int(payload.get("exit_code", EXIT_OK))
        if args.command == "check":
            options = CheckOptions(
                task_id=args.task_id,
                experiment_id=args.experiment_id,
                system_id=args.system_id,
                model=args.model,
                max_model_calls=args.max_model_calls,
                max_repair_attempts=args.max_repair_attempts,
                code_execution_timeout=args.code_execution_timeout,
                docker=_docker_config(args),
                probe_workspace=bool(args.probe_workspace),
            )
            payload = runner.check(options)
            if want_json:
                _emit_json(payload)
            else:
                _print_check(payload)
            return int(payload.get("exit_code", EXIT_OK))
        if args.command == "inspect":
            payload = runner.inspect_task(
                experiment_id=args.experiment_id,
                system_id=args.system_id,
                task_id=args.task_id,
            )
            if want_json:
                _emit_json(payload)
            else:
                _print_status(payload)
            return int(payload.get("exit_code", EXIT_OK))
        if args.command == "verify":
            payload = runner.verify_task(
                experiment_id=args.experiment_id,
                system_id=args.system_id,
                task_id=args.task_id,
            )
            if want_json:
                _emit_json(payload)
            else:
                _print_status(payload)
            return int(payload.get("exit_code", EXIT_OK))
        if args.command == "run":
            options = RunOptions(
                experiment_id=args.experiment_id,
                system_id=args.system_id,
                task_id=args.task_id,
                model=args.model,
                max_model_calls=args.max_model_calls,
                max_repair_attempts=args.max_repair_attempts,
                code_execution_timeout=args.code_execution_timeout,
                model_timeout_seconds=args.model_timeout,
                max_tokens=args.max_tokens,
                allow_real_run=bool(args.allow_real_run),
                docker=_docker_config(args),
                model_version=args.model_version,
                code_version=args.code_version,
            )
            payload = runner.run(options)
            if want_json:
                _emit_json(payload)
            else:
                _print_run(payload)
            return int(payload.get("exit_code", EXIT_INTEGRITY))
        if args.command in ("batch-plan", "batch-run"):
            options = BatchOptions(
                experiment_id=args.experiment_id,
                system_id=args.system_id,
                model=args.model,
                task_ids=_split_task_ids(getattr(args, "task_ids", None)),
                run_all=bool(getattr(args, "run_all", False)),
                max_model_calls=args.max_model_calls,
                max_repair_attempts=args.max_repair_attempts,
                code_execution_timeout=args.code_execution_timeout,
                model_timeout_seconds=args.model_timeout_seconds,
                max_tokens=args.max_tokens,
                max_total_model_calls=args.max_total_model_calls,
                allow_real_run=bool(args.allow_real_run),
                docker=_docker_config(args),
                model_version=args.model_version,
                code_version=args.code_version,
            )
            batch = BatchRunner(config)
            if args.command == "batch-plan":
                payload = batch.plan(options)
                if want_json:
                    _emit_json(payload)
                else:
                    _print_batch_plan(payload)
            else:
                payload = batch.run(options)
                if want_json:
                    _emit_json(payload)
                else:
                    _print_batch_run(payload)
            return int(payload.get("exit_code", EXIT_INTEGRITY))
        if args.command == "summary":
            raw_selection = getattr(args, "task_ids", None)
            selected = _split_task_ids(raw_selection)
            payload = BatchRunner(config).summary(
                args.experiment_id, args.system_id,
                task_ids=selected if raw_selection is not None else None,
                batch_id=getattr(args, "batch_id", None),
            )
            if want_json:
                _emit_json(payload)
            else:
                _print_summary(payload)
            return int(payload.get("exit_code", EXIT_INTEGRITY))
    except RunnerError as exc:
        return _report_error(want_json, "CONTRACT_INVALID", exc.code,
                             str(exc), EXIT_USAGE)
    except TaskNotFoundError:
        return _report_error(want_json, "PREFLIGHT_FAILED", "TASK_NOT_FOUND",
                             "题号不存在于公开题库", EXIT_PREFLIGHT)
    except TaskBankError:
        return _report_error(want_json, "PREFLIGHT_FAILED", "TASK_BANK_UNAVAILABLE",
                             "公开题库不可加载", EXIT_PREFLIGHT)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return _report_error(want_json, "PREFLIGHT_FAILED", "UNEXPECTED_STATE",
                             "运行条件无法确认，已安全终止", EXIT_PREFLIGHT)
    parser.print_help()
    return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
