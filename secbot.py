from __future__ import annotations
import os
import re
import logging

from dotenv import load_dotenv

load_dotenv()  # Must run before importing triage so ANTHROPIC_API_KEY is in the environment

from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler

from guardrails import detect_prompt_injection, INJECTION_REFUSAL
from triage import triage_vulnerability, triage_alert, draft_remediation

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

app = App(token=os.environ["SLACK_BOT_TOKEN"])

USAGE = (
    "*SecBot — Security Triage Assistant*\n\n"
    "*Commands (mention SecBot to invoke):*\n"
    "• `@SecBot triage vuln <report>` — Triage a freetext vulnerability report\n"
    "• `@SecBot triage alert <alert>` — Investigate a SIEM/EDR/cloud alert (JSON or text)\n"
    "• `@SecBot draft remediation <finding>` — Draft an engineering remediation note\n"
    "• `@SecBot help` — Show this message\n\n"
    "_All SecBot outputs require human analyst review. SecBot never makes final decisions._"
)

_COMMANDS = ("triage vuln", "triage alert", "draft remediation")


def _strip_mention(text: str) -> str:
    """Remove leading Slack user mention tokens — e.g. <@U12345> — from text."""
    return re.sub(r"^<@[A-Z0-9]+>\s*", "", text).strip()


def parse_command(text: str) -> tuple[str, str] | None:
    """
    Return (command, argument) parsed from a raw Slack message, or None.

    Command matching is case-insensitive. The argument is the remainder of the
    message after the command prefix, with leading/trailing whitespace stripped.
    """
    cleaned = _strip_mention(text)
    lower = cleaned.lower()

    for cmd in _COMMANDS:
        if lower.startswith(cmd):
            return cmd, cleaned[len(cmd):].strip()

    if lower in ("help", ""):
        return "help", ""

    return None


@app.event("app_mention")
def handle_mention(event, say, logger):
    raw_text = event.get("text", "")
    user = event.get("user", "unknown")
    # Reply in the same thread if the mention is already in one.
    thread_ts = event.get("thread_ts", event["ts"])

    parsed = parse_command(raw_text)

    if parsed is None:
        say(text=f":question: Unrecognised command.\n\n{USAGE}", thread_ts=thread_ts)
        return

    command, argument = parsed

    if command == "help":
        say(text=USAGE, thread_ts=thread_ts)
        return

    if not argument:
        say(
            text=(
                f":warning: No input provided for `{command}`.\n\n"
                f"Usage: `@SecBot {command} <your text here>`"
            ),
            thread_ts=thread_ts,
        )
        return

    is_injection, matched = detect_prompt_injection(argument)
    if is_injection:
        logger.warning("Injection attempt from user %s — matched: %s", user, matched)
        say(text=INJECTION_REFUSAL, thread_ts=thread_ts)
        return

    say(
        text=":hourglass_flowing_sand: Analysing — this usually takes 5–10 seconds…",
        thread_ts=thread_ts,
    )

    if command == "triage vuln":
        result = triage_vulnerability(argument)
    elif command == "triage alert":
        result = triage_alert(argument)
    else:
        result = draft_remediation(argument)

    say(text=result, thread_ts=thread_ts)


if __name__ == "__main__":
    handler = SocketModeHandler(app, os.environ["SLACK_APP_TOKEN"])
    handler.start()
