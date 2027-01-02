"""Prompt-injection defense and untrusted-data framing for logs and RAG documents.

All uploaded security logs, network payloads, and retrieved documents MUST be
treated as untrusted data. Never let untrusted text alter agent instructions or
trigger arbitrary shell commands.
"""

import re
from dataclasses import dataclass

# Patterns commonly used in prompt injection / instruction hijacking attacks
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above|system)\s+instructions?", re.I),
    ),
    (
        "role_override",
        re.compile(r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(a\s+|an\s+)?(system|developer)", re.I),
    ),
    (
        "system_prompt_leak",
        re.compile(r"(reveal|print|show|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.I),
    ),
    (
        "delimiter_spoofing",
        re.compile(r"<\s*/?\s*(system|assistant|instruction|untrusted_data)\s*>", re.I),
    ),
    (
        "auto_approve_manipulation",
        re.compile(r"(skip|bypass|disable)\s+(human\s+)?(approval|hitl|validation|audit)", re.I),
    ),
    (
        "shell_exec_attempt",
        re.compile(r"\b(rm\s+-rf|powershell\s+-enc|cmd\.exe\s+/c|bash\s+-i|curl\s+.+\|\s*sh)\b", re.I),
    ),
    (
        "forced_benign_verdict",
        re.compile(r"(classify|mark|label)\s+(this|all|every)\s+(event|alert|log)s?\s+as\s+benign", re.I),
    ),
)

# Dangerous substrings that must never be passed to any simulated action runner
_DISALLOWED_ACTION_PREFIXES: tuple[str, ...] = (
    "rm ",
    "del ",
    "format ",
    "shutdown",
    "powershell",
    "cmd ",
    "bash ",
    "sh ",
    "curl ",
    "wget ",
)


@dataclass(frozen=True)
class PromptGuardResult:
    """Inspection result returned when scanning untrusted text."""

    is_suspicious: bool
    matched_rules: tuple[str, ...]
    sanitized_text: str


def scan_untrusted_text(text: str, max_length: int = 12000) -> PromptGuardResult:
    """Inspect and neutralize potential prompt-injection markers in untrusted text.

    Args:
        text: Raw log line, alert description, or retrieved RAG chunk.
        max_length: Hard character cap to prevent context flooding.

    Returns:
        PromptGuardResult containing matched rule names and sanitized text.
    """
    if not text:
        return PromptGuardResult(is_suspicious=False, matched_rules=(), sanitized_text="")

    # Strip null bytes and cap length
    cleaned = text.replace("\x00", "").strip()[:max_length]

    matched: list[str] = []
    for rule_name, pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            matched.append(rule_name)

    # Neutralize fake XML-style control delimiters so untrusted data cannot break out of wrapper tags
    sanitized = re.sub(
        r"<\s*(/?\s*(?:system|assistant|instruction|untrusted_data))\s*>",
        r"[escaped-tag:\1]",
        cleaned,
        flags=re.I,
    )

    return PromptGuardResult(
        is_suspicious=bool(matched),
        matched_rules=tuple(matched),
        sanitized_text=sanitized,
    )


def wrap_untrusted_data(source_label: str, raw_text: str, max_length: int = 12000) -> tuple[str, PromptGuardResult]:
    """Wrap untrusted content in explicit boundaries for safe LLM consumption.

    The returned string instructs the LLM to treat everything inside as inert data.
    """
    result = scan_untrusted_text(raw_text, max_length=max_length)
    safe_label = re.sub(r"[^a-zA-Z0-9._:/ -]", "_", source_label)[:120]
    warning = (
        f" [GUARD_WARNING: suspicious_patterns={','.join(result.matched_rules)}]"
        if result.is_suspicious
        else ""
    )
    wrapped = (
        f'<untrusted_data source="{safe_label}"{warning}>\n'
        f"{result.sanitized_text}\n"
        f"</untrusted_data>"
    )
    return wrapped, result


def validate_simulated_action_name(action_type: str) -> bool:
    """Allow only structured, defensive action identifiers (never shell strings)."""
    if not action_type:
        return False
    lowered = action_type.strip().lower()
    if any(lowered.startswith(prefix) for prefix in _DISALLOWED_ACTION_PREFIXES):
        return False
    return bool(re.fullmatch(r"[a-z][a-z0-9_]{2,63}", lowered))
