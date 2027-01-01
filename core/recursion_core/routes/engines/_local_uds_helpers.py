"""Field validation and precedence for OpenAI-compatible event objects."""

from collections.abc import Callable, Mapping
from typing import TypeGuard


def is_mapping(value: object) -> TypeGuard[Mapping[str, object]]:
    # Strict JSON produces plain dicts, and absent optional blocks default to None.
    return type(value) is dict or (value is not None and isinstance(value, Mapping))


def error_details(err: Mapping[str, object]) -> tuple[str | None, str]:
    kind = err.get("type")
    if not isinstance(kind, str):
        kind = err.get("code")
    message = err.get("message")
    return kind if isinstance(kind, str) else None, message if isinstance(message, str) else ""


def finish_reason(obj: Mapping[str, object], choice_reason: object) -> str | None:
    if isinstance(choice_reason, str) and choice_reason:
        return choice_reason
    for key in ("finish_reason", "stop_reason", "done_reason"):
        reason = obj.get(key)
        if isinstance(reason, str) and reason:
            return reason
    for key in ("delta", "message"):
        block = obj.get(key)
        if is_mapping(block):
            reason = block.get("stop_reason")
            if isinstance(reason, str) and reason:
                return reason
    return None


def usage_counts(raw: Mapping[str, object], whole: Callable[[object], int | None]) -> dict[str, int] | None:
    prompt = raw.get("prompt_tokens_details")
    completion = raw.get("completion_tokens_details")
    fields = (
        ("input_tokens", (raw.get("prompt_tokens"), raw.get("input_tokens"))),
        ("output_tokens", (raw.get("completion_tokens"), raw.get("output_tokens"))),
        ("cache_read_tokens", (raw.get("cache_read_tokens"), prompt.get("cached_tokens") if is_mapping(prompt) else None,
                               raw.get("cached_tokens"))),
        ("cache_write_tokens", (raw.get("cache_write_tokens"),)),
        ("reasoning_tokens", (raw.get("reasoning_tokens"),
                              completion.get("reasoning_tokens") if is_mapping(completion) else None)),
    )
    out = {}
    for key, candidates in fields:
        for candidate in candidates:
            count = whole(candidate)
            if count is not None:
                out[key] = count
                break
    return out or None
