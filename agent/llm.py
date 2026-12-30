"""大模型 API 接口层（任务四）。

提供可脱离 Trae 独立运行的 DeepSeek Chat Completions 同步、非流式客户端，
为后续 Harness 自主决策循环提供统一调用接口。

安全与成本约束：
- 导入模块、构建客户端时不发起网络请求，也不读取 API Key。
- API Key 仅在 ``LLMClient.chat`` 实际发起请求时从 ``DEEPSEEK_API_KEY`` 获取。
- 请求目标固定为官方 HTTPS 接口，不随消息或工具参数变化；保持 TLS 证书校验，
  并禁止自动重定向。
- 单次请求策略，不自动重试。
- 结果仅包含脱敏且长度受限的诊断信息，不输出服务端原始错误正文或异常堆栈。
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Optional

import requests

__all__ = ["LLMConfig", "LLMClient"]

# 固定官方端点：不由模型消息、工具参数或外部环境改变。
_API_URL = "https://api.deepseek.com/chat/completions"

# API Key 环境变量名：仅在调用时读取。
_API_KEY_ENV = "DEEPSEEK_API_KEY"

# 参数与响应长度边界。
_MAX_MODEL_LENGTH = 128
_MAX_TIMEOUT_SECONDS = 300.0
_MAX_OUTPUT_TOKENS = 65536
_MAX_MESSAGES = 512
_MAX_TOTAL_CONTENT_CHARS = 2_000_000
_MAX_RESPONSE_CHARS = 2_000_000
_DIAGNOSTIC_DETAIL_LIMIT = 200
_MAX_JSON_DEPTH = 64
_MAX_JSON_INT_DIGITS = 1000

# 支持的消息角色。
_ALLOWED_ROLES: tuple[str, ...] = ("system", "user", "assistant")

# 允许由调用方传入的消息字段（白名单，防止通过消息注入请求目标等参数）。
_ALLOWED_MESSAGE_KEYS = frozenset({"role", "content"})

# 诊断信息中用于兜底脱敏的常见密钥形态。
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"), "Bearer ***"),
    (re.compile(r"sk-[A-Za-z0-9_\-]{4,}"), "sk-***"),
)


class _RequestError(ValueError):
    """本地请求参数校验失败。"""


class _ResponseError(Exception):
    """服务端响应结构或字段类型不符合预期。"""

    def __init__(self, message: str, status: str = "invalid_response") -> None:
        super().__init__(message)
        self.status = status


class _StrictJsonError(ValueError):
    """响应 JSON 含重复键、非有限数值或非法数值。"""


def _empty_result(requested_model: str, elapsed_seconds: float) -> dict[str, Any]:
    """构造结构统一、可严格 JSON 序列化的失败/基础结果。"""
    return {
        "ok": False,
        "status": "error",
        "content": None,
        "reasoning_content": None,
        "tool_calls": None,
        "finish_reason": None,
        "requested_model": requested_model,
        "response_model": None,
        "request_id": None,
        "elapsed_seconds": elapsed_seconds,
        "usage": {
            "prompt_tokens": None,
            "completion_tokens": None,
            "total_tokens": None,
            "prompt_cache_hit_tokens": None,
            "prompt_cache_miss_tokens": None,
            "reasoning_tokens": None,
        },
        "diagnostic": {
            "message": "",
            "http_status": None,
            "error_type": None,
            "detail": None,
        },
    }


def _sanitize_text(
    value: Any,
    secrets: tuple[str, ...] = (),
    limit: int = _DIAGNOSTIC_DETAIL_LIMIT,
) -> str:
    """脱敏空白化并截断文本，确保诊断信息不泄漏密钥且长度受限。"""
    try:
        text = str(value)
    except Exception:
        text = "<unprintable>"
    for secret in secrets:
        if not secret:
            continue
        text = text.replace(secret, "***")
        stripped = secret.strip()
        if stripped and stripped != secret:
            text = text.replace(stripped, "***")
    for pattern, replacement in _REDACT_PATTERNS:
        text = pattern.sub(replacement, text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return text


def _validate_model_name(model: Any) -> str:
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model 必须是非空字符串（需由可信控制端显式配置）")
    if model != model.strip() or len(model) > _MAX_MODEL_LENGTH:
        raise ValueError("model 格式非法（不得含首尾空白且长度受限）")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in model):
        raise ValueError("model 不得包含空白或控制字符")
    return model


@dataclass(frozen=True)
class LLMConfig:
    """大模型调用配置。

    属性：
        model: 模型 ID，必须由可信控制端显式配置，无默认历史模型。
        timeout_seconds: 单次请求超时时间（秒），有限正数且不超过上限。
        max_tokens: 最大输出 Token 数，正整数且不超过上限。
    """

    model: str
    timeout_seconds: float = 60.0
    max_tokens: int = 2048

    def __post_init__(self) -> None:
        _validate_model_name(self.model)

        timeout = self.timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError(
                f"timeout_seconds 必须是 (0, {_MAX_TIMEOUT_SECONDS}] 内的有限数值"
            )
        try:
            timeout_value = float(timeout)
        except (OverflowError, ValueError, TypeError):
            raise ValueError(
                f"timeout_seconds 必须是 (0, {_MAX_TIMEOUT_SECONDS}] 内的有限数值"
            ) from None
        if not math.isfinite(timeout_value) or timeout_value <= 0 \
                or timeout_value > _MAX_TIMEOUT_SECONDS:
            raise ValueError(
                f"timeout_seconds 必须是 (0, {_MAX_TIMEOUT_SECONDS}] 内的有限数值"
            )
        object.__setattr__(self, "timeout_seconds", timeout_value)

        max_tokens = self.max_tokens
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) \
                or max_tokens <= 0 or max_tokens > _MAX_OUTPUT_TOKENS:
            raise ValueError(
                f"max_tokens 必须是 [1, {_MAX_OUTPUT_TOKENS}] 内的整数"
            )


def _validate_messages(messages: Any) -> list[dict[str, str]]:
    """校验消息数组结构与字段类型，返回仅含 role/content 的副本。"""
    if not isinstance(messages, list):
        raise _RequestError("messages 必须是消息数组")
    if not messages:
        raise _RequestError("messages 不得为空数组")
    if len(messages) > _MAX_MESSAGES:
        raise _RequestError(f"messages 数量不得超过 {_MAX_MESSAGES}")

    normalized: list[dict[str, str]] = []
    total_chars = 0
    for index, item in enumerate(messages):
        if not isinstance(item, dict):
            raise _RequestError(f"messages[{index}] 必须是对象")
        has_invalid_key = any(
            not (isinstance(key, str) and key in _ALLOWED_MESSAGE_KEYS)
            for key in item.keys()
        )
        if has_invalid_key:
            raise _RequestError(
                f"messages[{index}] 包含不允许的字段（仅支持 role、content）"
            )
        if "role" not in item:
            raise _RequestError(f"messages[{index}] 缺少 role")
        if "content" not in item:
            raise _RequestError(f"messages[{index}] 缺少 content")

        role = item["role"]
        if not isinstance(role, str) or role not in _ALLOWED_ROLES:
            raise _RequestError(
                f"messages[{index}].role 必须是 system、user 或 assistant"
            )

        content = item["content"]
        if not isinstance(content, str):
            raise _RequestError(f"messages[{index}].content 必须是字符串")
        if not content.strip():
            raise _RequestError(f"messages[{index}].content 不得为空或仅含空白")

        total_chars += len(content)
        if total_chars > _MAX_TOTAL_CONTENT_CHARS:
            raise _RequestError("messages 总内容长度超过上限")

        normalized.append({"role": role, "content": content})

    return normalized


def _is_valid_token_count(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _empty_usage() -> dict[str, Optional[int]]:
    return {
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "prompt_cache_hit_tokens": None,
        "prompt_cache_miss_tokens": None,
        "reasoning_tokens": None,
    }


def _parse_usage(
    payload: dict[str, Any]
) -> tuple[dict[str, Optional[int]], list[str]]:
    """独立解析 API 实际返回的用量。

    每个字段独立校验：缺失或非法均保留 None，不推算、不补零；非法字段
    记录到错误列表供上层标记失败，但不会抹掉其他合法字段。
    """
    usage = _empty_usage()
    errors: list[str] = []

    if "usage" not in payload or payload.get("usage") is None:
        return usage, errors
    usage_raw = payload.get("usage")
    if not isinstance(usage_raw, dict):
        return usage, ["usage 类型非法"]

    for field in (
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "prompt_cache_hit_tokens",
        "prompt_cache_miss_tokens",
    ):
        if field not in usage_raw or usage_raw.get(field) is None:
            continue
        value = usage_raw.get(field)
        if _is_valid_token_count(value):
            usage[field] = value
        else:
            errors.append(f"usage.{field} 类型非法")

    details = usage_raw.get("completion_tokens_details")
    reasoning_resolved = False
    if details is not None:
        if not isinstance(details, dict):
            errors.append("usage.completion_tokens_details 类型非法")
            reasoning_resolved = True
        elif "reasoning_tokens" in details \
                and details.get("reasoning_tokens") is not None:
            value = details.get("reasoning_tokens")
            if _is_valid_token_count(value):
                usage["reasoning_tokens"] = value
            else:
                errors.append(
                    "usage.completion_tokens_details.reasoning_tokens 类型非法"
                )
            reasoning_resolved = True

    if not reasoning_resolved and "reasoning_tokens" in usage_raw \
            and usage_raw.get("reasoning_tokens") is not None:
        value = usage_raw.get("reasoning_tokens")
        if _is_valid_token_count(value):
            usage["reasoning_tokens"] = value
        else:
            errors.append("usage.reasoning_tokens 类型非法")

    return usage, errors


def _validate_tool_call(tool_call: Any, index: int) -> dict[str, Any]:
    """校验单条工具调用结构并原样保留，供后续模块处理。"""
    if not isinstance(tool_call, dict):
        raise _ResponseError(f"tool_calls[{index}] 必须是对象")

    call_id = tool_call.get("id")
    if not isinstance(call_id, str) or not call_id.strip():
        raise _ResponseError(f"tool_calls[{index}].id 类型非法")

    call_type = tool_call.get("type")
    if call_type != "function":
        raise _ResponseError(f"tool_calls[{index}].type 必须为 function")

    function = tool_call.get("function")
    if not isinstance(function, dict):
        raise _ResponseError(f"tool_calls[{index}].function 必须是对象")

    name = function.get("name")
    if not isinstance(name, str) or not name.strip():
        raise _ResponseError(f"tool_calls[{index}].function.name 类型非法")

    arguments = function.get("arguments")
    if not isinstance(arguments, str):
        raise _ResponseError(f"tool_calls[{index}].function.arguments 必须是字符串")

    # 深拷贝保留 API 返回的完整结构（含可能的附加字段），本模块不执行工具。
    try:
        return copy.deepcopy(tool_call)
    except RecursionError:
        raise _ResponseError("tool_calls 嵌套过深") from None
    except Exception:
        raise _ResponseError("tool_calls 复制失败") from None


def _parse_tool_calls(message: dict[str, Any]) -> Optional[list[dict[str, Any]]]:
    if "tool_calls" not in message or message["tool_calls"] is None:
        return None
    tool_calls = message["tool_calls"]
    if not isinstance(tool_calls, list):
        raise _ResponseError("message.tool_calls 必须是数组")
    return [
        _validate_tool_call(tool_call, index)
        for index, tool_call in enumerate(tool_calls)
    ]


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _StrictJsonError("duplicate key")
        obj[key] = value
    return obj


def _strict_parse_float(token: str) -> float:
    try:
        value = float(token)
    except (ValueError, OverflowError):
        raise _StrictJsonError("invalid float") from None
    if not math.isfinite(value):
        raise _StrictJsonError("non-finite float")
    return value


def _strict_parse_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_JSON_INT_DIGITS:
        raise _StrictJsonError("integer too large")
    try:
        return int(token)
    except ValueError:
        raise _StrictJsonError("invalid integer") from None


def _strict_reject_constant(token: str) -> Any:
    raise _StrictJsonError("non-finite constant")


def _exceeds_max_depth(value: Any, max_depth: int = _MAX_JSON_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            if depth >= max_depth and node:
                return True
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            if depth >= max_depth and node:
                return True
            stack.extend((child, depth + 1) for child in node)
    return False


def _value_contains_secret(value: Any, secrets: tuple[str, ...]) -> bool:
    """检查值（含嵌套键与值）是否实际包含 API Key 原文。"""
    candidates = tuple(secret for secret in secrets if secret)
    if not candidates:
        return False
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if any(secret in node for secret in candidates):
                return True
        elif isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str) and any(
                    secret in key for secret in candidates
                ):
                    return True
                stack.append(child)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return False


def _header_value(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    try:
        items = headers.items()
    except Exception:
        return None
    target = name.lower()
    for key, value in items:
        if isinstance(key, str) and key.lower() == target:
            if isinstance(value, str) and value.strip():
                return value.strip()
            return None
    return None


def _parse_completion(
    payload: dict[str, Any], response: Any
) -> dict[str, Any]:
    """解析 200 响应正文。

    用量与消息字段解耦、逐字段校验：任何字段异常都会使结果标记为失败，
    但保留其他可可靠解析的字段（包括已明确返回的合法 Token 用量）。
    """
    errors: list[str] = []
    usage, usage_errors = _parse_usage(payload)
    errors.extend(usage_errors)

    content: Optional[str] = None
    reasoning_content: Optional[str] = None
    tool_calls: Optional[list[dict[str, Any]]] = None
    finish_reason: Optional[str] = None
    response_model: Optional[str] = None
    request_id: Optional[str] = None
    empty_choices = False

    model_value = payload.get("model")
    if model_value is not None:
        if isinstance(model_value, str):
            response_model = model_value
        else:
            errors.append("model 字段类型非法")

    id_value = payload.get("id")
    if id_value is not None:
        if isinstance(id_value, str):
            request_id = id_value
        else:
            errors.append("id 字段类型非法")
    if not request_id and (id_value is None or isinstance(id_value, str)):
        request_id = _header_value(getattr(response, "headers", None), "x-request-id")

    choices = payload.get("choices")
    if not isinstance(choices, list):
        errors.append("响应缺少合法 choices 数组")
    elif not choices:
        empty_choices = True
    else:
        choice = choices[0]
        if not isinstance(choice, dict):
            errors.append("choices[0] 必须是对象")
        else:
            finish_value = choice.get("finish_reason")
            if isinstance(finish_value, str) and finish_value.strip():
                finish_reason = finish_value
            else:
                errors.append("finish_reason 缺失或类型非法")

            message = choice.get("message")
            if not isinstance(message, dict):
                errors.append("choices[0].message 必须是对象")
            else:
                if "role" in message:
                    role = message.get("role")
                    if not isinstance(role, str) or role != "assistant":
                        errors.append("message.role 必须为 assistant")
                if "content" in message:
                    content_value = message.get("content")
                    if content_value is None or isinstance(content_value, str):
                        content = content_value
                    else:
                        errors.append("message.content 类型非法")
                if "reasoning_content" in message:
                    reasoning_value = message.get("reasoning_content")
                    if reasoning_value is None \
                            or isinstance(reasoning_value, str):
                        reasoning_content = reasoning_value
                    else:
                        errors.append("message.reasoning_content 类型非法")
                try:
                    tool_calls = _parse_tool_calls(message)
                except _ResponseError as exc:
                    errors.append(str(exc))
                    tool_calls = None

    ok = False
    status = "invalid_response"
    diagnostic_message = "响应格式错误"
    detail: Optional[str] = None

    if errors:
        detail = "; ".join(errors)
    elif empty_choices:
        status = "empty_response"
        diagnostic_message = "响应 choices 为空"
    elif finish_reason == "length":
        status = "output_truncated"
        diagnostic_message = "输出因达到长度限制被截断"
    elif finish_reason == "tool_calls":
        if not tool_calls:
            status = "invalid_response"
            diagnostic_message = "响应格式错误"
            detail = "finish_reason 为 tool_calls 但缺少合法工具调用"
        else:
            ok = True
            status = "success"
            diagnostic_message = "success"
    elif finish_reason == "stop":
        has_content = isinstance(content, str) and content.strip() != ""
        if has_content or bool(tool_calls):
            ok = True
            status = "success"
            diagnostic_message = "success"
        else:
            status = "empty_response"
            diagnostic_message = "响应内容为空"
    else:
        status = "incomplete_response"
        diagnostic_message = "模型未正常结束生成"

    return {
        "ok": ok,
        "status": status,
        "content": content,
        "reasoning_content": reasoning_content,
        "tool_calls": tool_calls,
        "finish_reason": finish_reason,
        "response_model": response_model,
        "request_id": request_id,
        "usage": usage,
        "diagnostic_message": diagnostic_message,
        "detail": detail,
    }


def _http_error_status(status_code: int) -> tuple[str, str]:
    if status_code == 401:
        return "authentication_error", "身份认证失败"
    if status_code == 402:
        return "insufficient_balance", "账户余额不足"
    if status_code in (400, 422):
        return "request_error", "请求错误"
    if status_code == 429:
        return "rate_limited", "请求限流"
    if 300 <= status_code < 400:
        return "redirect_blocked", "检测到重定向响应，已按安全策略拒绝跟随"
    if 500 <= status_code < 600:
        return "server_error", "服务端异常"
    return "http_error", "HTTP 请求失败"


class LLMClient:
    """DeepSeek Chat Completions 同步客户端。

    用法::

        config = LLMConfig(model="deepseek-chat", timeout_seconds=30, max_tokens=1024)
        client = LLMClient(config)
        result = client.chat([
            {"role": "system", "content": "..."},
            {"role": "user", "content": "..."},
        ])

    构建客户端与导入模块均不发起网络请求、不读取密钥；每次 ``chat`` 为单次
    请求，不自动重试。
    """

    def __init__(self, config: LLMConfig) -> None:
        if not isinstance(config, LLMConfig):
            raise TypeError("config 必须是 LLMConfig 实例")
        self._config = config

    @property
    def config(self) -> LLMConfig:
        """当前客户端配置（只读对象）。"""
        return self._config

    def chat(self, messages: Any) -> dict[str, Any]:
        """发送一次同步、非流式 Chat Completions 请求并返回统一结果。

        无论成功或失败均返回可严格 JSON 序列化的字典，不抛出网络异常，
        不泄漏 API Key 或服务端原始错误正文。
        """
        started = time.monotonic()
        requested_model = self._config.model
        secrets: tuple[str, ...] = ()

        def elapsed() -> float:
            return round(max(0.0, time.monotonic() - started), 6)

        def failure(
            status: str,
            message: str,
            *,
            detail: Optional[str] = None,
            http_status: Optional[int] = None,
            error_type: Optional[str] = None,
            usage: Optional[dict[str, Optional[int]]] = None,
        ) -> dict[str, Any]:
            result = _empty_result(requested_model, elapsed())
            result["status"] = status
            if usage is not None:
                result["usage"] = usage
            result["diagnostic"] = {
                "message": _sanitize_text(message, secrets),
                "http_status": http_status,
                "error_type": _sanitize_text(error_type, secrets, limit=80)
                if error_type is not None else None,
                "detail": _sanitize_text(detail, secrets) if detail else None,
            }
            # 最终返回结果敏感信息兜底检查：诊断中若仍残留实际密钥，彻底清除。
            if _value_contains_secret(result["diagnostic"], secrets):
                result["diagnostic"] = {
                    "message": "请求失败（敏感信息已清除）",
                    "http_status": http_status,
                    "error_type": None,
                    "detail": None,
                }
            return result

        # 1. 本地校验消息参数：非法参数不发起任何网络请求。
        try:
            normalized_messages = _validate_messages(messages)
        except _RequestError as exc:
            return failure("invalid_request", "请求参数无效", detail=str(exc))

        # 2. 仅在实际调用时从环境变量读取 API Key。
        raw_api_key = os.environ.get(_API_KEY_ENV)
        if not isinstance(raw_api_key, str) or not raw_api_key.strip():
            return failure("missing_api_key", "缺少 API Key，未发送请求")
        api_key = raw_api_key.strip()
        if any(ord(ch) < 33 or ord(ch) == 127 for ch in api_key):
            secrets = (raw_api_key, api_key)
            return failure(
                "missing_api_key",
                "API Key 缺失或格式无效，未发送请求",
                detail="包含非法控制或空白字符",
            )
        secrets = (raw_api_key, api_key) if raw_api_key != api_key else (api_key,)

        # 3. 固定请求目标与请求体，单次发送，不重试、不自动重定向、校验证书。
        request_payload = {
            "model": requested_model,
            "messages": normalized_messages,
            "stream": False,
            "max_tokens": self._config.max_tokens,
        }
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            response = requests.post(
                _API_URL,
                headers=headers,
                json=request_payload,
                timeout=self._config.timeout_seconds,
                verify=True,
                allow_redirects=False,
            )
        except (requests.exceptions.Timeout, TimeoutError) as exc:
            return failure(
                "timeout",
                "请求超时",
                detail=f"{type(exc).__name__}: {exc}",
                error_type=type(exc).__name__,
            )
        except (requests.exceptions.ConnectionError, ConnectionError) as exc:
            return failure(
                "connection_error",
                "网络连接失败",
                detail=f"{type(exc).__name__}: {exc}",
                error_type=type(exc).__name__,
            )
        except requests.exceptions.RequestException as exc:
            return failure(
                "network_error",
                "网络请求异常",
                detail=f"{type(exc).__name__}: {exc}",
                error_type=type(exc).__name__,
            )
        except Exception as exc:
            return failure(
                "network_error",
                "网络请求异常",
                detail=f"{type(exc).__name__}: {exc}",
                error_type=type(exc).__name__,
            )

        # 4. 校验状态码：非 200 一律不读取错误正文，避免泄漏服务端原始信息。
        status_code = getattr(response, "status_code", None)
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            return failure("invalid_response", "响应缺少合法状态码", detail="status_code 类型非法")

        if status_code != 200:
            error_status, message = _http_error_status(status_code)
            return failure(
                error_status,
                f"{message} ({status_code})",
                http_status=status_code,
            )

        # 5. 读取并严格解析响应正文。
        try:
            raw_text = response.text
        except Exception as exc:
            return failure(
                "invalid_response",
                "无法读取响应正文",
                detail=type(exc).__name__,
                http_status=200,
            )

        if isinstance(raw_text, bytes):
            raw_text = raw_text.decode("utf-8", errors="replace")
        if not isinstance(raw_text, str):
            return failure(
                "invalid_response",
                "响应正文类型非法",
                http_status=200,
            )
        if len(raw_text) > _MAX_RESPONSE_CHARS:
            return failure(
                "invalid_response",
                "响应正文超过长度上限",
                http_status=200,
            )
        if not raw_text.strip():
            return failure(
                "empty_response",
                "服务端返回空响应正文",
                http_status=200,
            )

        try:
            parsed = json.loads(
                raw_text,
                object_pairs_hook=_strict_object_pairs_hook,
                parse_float=_strict_parse_float,
                parse_int=_strict_parse_int,
                parse_constant=_strict_reject_constant,
            )
        except (_StrictJsonError, ValueError, OverflowError, RecursionError):
            return failure(
                "invalid_response",
                "响应正文不是合法 JSON",
                detail="JSON 非法、含重复键、非有限数值或嵌套过深",
                http_status=200,
            )

        if not isinstance(parsed, dict):
            return failure(
                "invalid_response",
                "响应顶层必须是 JSON 对象",
                http_status=200,
            )

        if _exceeds_max_depth(parsed):
            usage, _ = _parse_usage(parsed)
            return failure(
                "invalid_response",
                "响应格式错误",
                detail="JSON 嵌套过深",
                http_status=200,
                usage=usage,
            )

        try:
            parsed_fields = _parse_completion(parsed, response)
        except RecursionError:
            usage, _ = _parse_usage(parsed)
            return failure(
                "invalid_response",
                "响应格式错误",
                detail="响应嵌套过深",
                http_status=200,
                usage=usage,
            )
        except _ResponseError as exc:
            usage, _ = _parse_usage(parsed)
            return failure(
                exc.status,
                "响应格式错误",
                detail=str(exc),
                http_status=200,
                usage=usage,
            )

        result = _empty_result(requested_model, elapsed())
        result["ok"] = parsed_fields["ok"]
        result["status"] = parsed_fields["status"]
        result["content"] = parsed_fields["content"]
        result["reasoning_content"] = parsed_fields["reasoning_content"]
        result["tool_calls"] = parsed_fields["tool_calls"]
        result["finish_reason"] = parsed_fields["finish_reason"]
        result["response_model"] = parsed_fields["response_model"]
        result["request_id"] = parsed_fields["request_id"]
        result["usage"] = parsed_fields["usage"]
        result["diagnostic"] = {
            "message": _sanitize_text(
                parsed_fields["diagnostic_message"], secrets
            ),
            "http_status": 200,
            "error_type": None,
            "detail": _sanitize_text(parsed_fields["detail"], secrets)
            if parsed_fields["detail"] else None,
        }
        result["requested_model"] = requested_model
        result["elapsed_seconds"] = elapsed()

        # 对所有外部响应字段（含工具调用嵌套结构、响应元信息与诊断）做
        # 实际密钥泄漏检查：命中则安全拒绝并清除敏感内容，仅保留合法用量。
        leaked = _value_contains_secret(
            (
                result["content"],
                result["reasoning_content"],
                result["tool_calls"],
                result["response_model"],
                result["request_id"],
                result["finish_reason"],
                result["diagnostic"],
            ),
            secrets,
        )
        if leaked:
            safe_usage = parsed_fields["usage"]
            result = _empty_result(requested_model, elapsed())
            result["status"] = "invalid_response"
            result["usage"] = safe_usage
            result["diagnostic"] = {
                "message": "检测到响应包含 API Key 回显，已安全拒绝",
                "http_status": 200,
                "error_type": None,
                "detail": None,
            }
        return result
