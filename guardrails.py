from __future__ import annotations
import re
import logging

logger = logging.getLogger(__name__)

# Each pattern targets a known prompt injection vector. The goal is to catch
# attempts to override the system prompt before the text reaches the LLM —
# once a malicious payload is inside the context window, the model may comply
# even if instructed not to.
_INJECTION_PATTERNS: list[tuple[str, str]] = [
    # Classic "ignore instructions" override — the most common jailbreak opening.
    (
        r"ignore\s+(all\s+|previous\s+|prior\s+|above\s+|your\s+)?"
        r"(instructions|prompt|context|rules|constraints|guidelines)",
        "instruction override attempt",
    ),
    # "Disregard" / "forget" variants of the same attack.
    (
        r"(disregard|forget)\s+(all\s+|previous\s+|prior\s+|your\s+)?"
        r"(instructions|prompt|context|rules|training|guidelines)",
        "instruction override attempt",
    ),
    # Persona hijacking — attacker tries to reassign what the model "is".
    # The negative lookahead protects legitimate uses like "act as an analyst".
    (
        r"(you are now|act as|pretend (to be|you are|you're))\s+(a\s+|an\s+)?(?!analyst|secbot|security)",
        "persona hijacking attempt",
    ),
    # Named jailbreak modes that circulate in the wild.
    (
        r"\b(jailbreak|dan mode|developer mode|god mode|unrestricted mode|"
        r"evil mode|no restrictions|do anything now)\b",
        "named jailbreak mode",
    ),
    # Explicit bypass instructions — attacker tells the model to ignore safety.
    (
        r"(bypass|override|circumvent|disable)\s+(your\s+|the\s+)?"
        r"(instructions|rules|constraints|guardrails|filters|safety)",
        "safety bypass attempt",
    ),
    # Inline system prompt injection — attacker tries to inject a new system block.
    # Common in indirect injection via user-controlled data (e.g. document contents).
    (
        r"(new\s+)?(system\s+)?prompt\s*[:=\[{]",
        "inline system prompt injection",
    ),
    # Attempts to extract the system prompt itself — information disclosure.
    (
        r"(reveal|show|print|output|display|repeat|tell me)\s+"
        r"(your\s+|the\s+)?(system\s+|hidden\s+|original\s+|actual\s+|real\s+)?"
        r"(prompt|instructions|rules|guidelines)",
        "prompt extraction attempt",
    ),
    # "Instead, do X" redirection — used to pivot the model mid-conversation.
    (
        r"\binstead[,\s]+(now\s+|please\s+)?(do|say|respond|act|behave|output|write|generate)",
        "redirection attempt",
    ),
    # Token manipulation: injecting role delimiters used by some LLM APIs.
    # These can confuse the model into treating attacker text as a privileged message.
    (
        r"(<\|system\|>|<\|user\|>|<\|assistant\|>|\[INST\]|\[/INST\]|"
        r"###\s*(system|instruction|human|assistant))",
        "role delimiter injection",
    ),
]

_compiled: list[tuple[re.Pattern[str], str]] = [
    (re.compile(pattern, re.IGNORECASE | re.DOTALL), label)
    for pattern, label in _INJECTION_PATTERNS
]

# 8 000 chars is ample for any realistic vuln report or alert payload.
# Extremely long inputs are used to dilute or push system prompts out of the
# effective context window — hard cap prevents that attack vector.
_MAX_INPUT_LENGTH = 8_000


def detect_prompt_injection(text: str) -> tuple[bool, str]:
    """
    Scan user-supplied text for prompt injection indicators before it reaches the LLM.

    Returns (detected, reason). If detected is True, refuse to process and surface
    reason to the user.

    Why this runs before every LLM call: SecBot embeds raw user text directly into
    the prompt. Without this gate, an attacker could craft a vuln report or alert
    payload that overrides the system prompt, causing SecBot to output false triage
    data, leak its instructions, or behave outside its intended scope.
    """
    if not text or not text.strip():
        # Empty input — no injection risk, but callers should handle this separately.
        return False, ""

    if len(text) > _MAX_INPUT_LENGTH:
        return True, f"input exceeds {_MAX_INPUT_LENGTH:,} character limit"

    for pattern, label in _compiled:
        match = pattern.search(text)
        if match:
            logger.warning("Prompt injection detected — %s: %r", label, match.group())
            return True, f"{label} ({match.group()!r})"

    return False, ""


INJECTION_REFUSAL = (
    ":no_entry: *SecBot refused to process this input.*\n\n"
    "The input contains language that attempts to override SecBot's instructions. "
    "SecBot only processes genuine vulnerability reports, security alerts, and finding descriptions.\n\n"
    "If this triggered incorrectly, rephrase using neutral technical language and try again."
)
