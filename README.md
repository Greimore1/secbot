# SecBot — Slack Security Triage Assistant

SecBot is a Slack bot that helps security analysts move faster through repetitive triage work. Mention it in any channel with a vulnerability report, alert payload, or finding description and it returns structured, analyst-ready output within seconds — formatted for Slack, grounded in the evidence provided, and ready for human review.

SecBot is not an autonomous agent. It produces a starting point. The analyst decides.

---

## Supported Workflows

### Vulnerability Triage

```
@SecBot triage vuln <freetext report>
```

Takes a vulnerability report — bug bounty submission, internal finding, pen test note — and returns:

- **Summary** — one or two sentences on what the vulnerability is and where it lives
- **Weakness Type** — CWE identifier and name
- **Severity** — Critical / High / Medium / Low with a rationale drawn from the report
- **Exploitability** — conditions required to exploit (auth, network access, interaction)
- **Evidence to Collect** — what the analyst should gather before full triage is possible
- **Recommended Owner** — which team should lead remediation
- **Next Steps** — ordered action list

Missing information is flagged explicitly with ⚠️ *Missing:* rather than guessed.

---

### Alert Investigation

```
@SecBot triage alert <JSON or text alert>
```

Takes a raw alert from a SIEM, EDR, or cloud security tool and returns:

- **Alert Summary** — what the alert fired on and the primary suspicious behaviour
- **Suspicious Indicators** — specific artefacts from the alert data (IPs, commands, users, hashes)
- **MITRE ATT&CK Mapping** — tactic, technique, and sub-technique where confident
- **Triage Steps** — ordered investigation checklist
- **Containment Recommendation** — specific, actionable first response
- **Confidence** — High / Medium / Low with an explanation

SecBot only maps to MITRE techniques it can support from the alert data. It does not force a mapping.

---

### Remediation Drafting

```
@SecBot draft remediation <finding description>
```

Takes a finding and returns an engineering-ready remediation note:

- **Remediation Note** — plain-language description of what needs fixing and why, written for an engineer without security context
- **Verification Steps** — how to confirm the fix is in place and working
- **SLA Recommendation** — severity tier, target timeline, and rationale
- **Notes for Analyst** — caveats and open questions to raise before sending to engineering

---

### AI Guardrails

SecBot validates every input before it reaches the model. The `detect_prompt_injection()` function checks for patterns commonly used to override system prompts or hijack the bot's behaviour — instruction overrides, persona reassignment, named jailbreak modes, role delimiter injection, and inline system prompt attempts.

Inputs that match are rejected with a clear message. Inputs over 8,000 characters are also blocked. Inline comments in `guardrails.py` explain the reasoning behind each check.

---

## Example Inputs and Outputs

| Input | Command | Output |
|---|---|---|
| [`idor_report.txt`](examples/vuln_reports/idor_report.txt) | `triage vuln` | [`idor_triage.txt`](examples/outputs/idor_triage.txt) |
| [`xss_report.txt`](examples/vuln_reports/xss_report.txt) | `triage vuln` | [`xss_triage.txt`](examples/outputs/xss_triage.txt) |
| [`aws_access_key_creation.json`](examples/alerts/aws_access_key_creation.json) | `triage alert` | [`aws_access_key_creation_triage.txt`](examples/outputs/aws_access_key_creation_triage.txt) |
| [`edr_powershell_alert.json`](examples/alerts/edr_powershell_alert.json) | `triage alert` | [`edr_powershell_alert_triage.txt`](examples/outputs/edr_powershell_alert_triage.txt) |

---

## Local Setup

**Prerequisites:** Python 3.9+, a Slack app with Socket Mode enabled, an Anthropic API key.

**Slack app configuration required:**
- Enable Socket Mode
- Add the `app_mentions:read` and `chat:write` OAuth scopes
- Subscribe to the `app_mention` bot event
- Install the app to your workspace and copy both tokens

```bash
git clone https://github.com/your-org/secbot
cd secbot
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your tokens
python secbot.py
```

Then in Slack: `@SecBot help`

---

## Docker Setup

```bash
docker compose up --build
```

Or without Compose:

```bash
docker build -t secbot .
docker run -e SLACK_BOT_TOKEN=xoxb-... \
           -e SLACK_APP_TOKEN=xapp-... \
           -e ANTHROPIC_API_KEY=sk-ant-... \
           secbot
```

Secrets are always passed at runtime. They are never baked into the image.

---

## Stack

- **Python 3.9+**
- **[slack-bolt](https://github.com/slackapi/bolt-python)** — Slack app framework with Socket Mode
- **[anthropic](https://github.com/anthropics/anthropic-sdk-python)** — Claude API (prompt caching enabled on system prompts)
- **Docker** — containerised deployment
- **Terraform + GitHub Actions** — AWS ECS Fargate deployment
