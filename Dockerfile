FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY secbot.py triage.py guardrails.py ./

# Secrets are injected at runtime via environment variables — never baked into
# the image. Pass them with -e flags (local) or ECS task secrets (production).
ENV SLACK_BOT_TOKEN=""
ENV SLACK_APP_TOKEN=""
ENV ANTHROPIC_API_KEY=""

CMD ["python", "secbot.py"]
