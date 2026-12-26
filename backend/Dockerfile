FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_SETTINGS_FILE=/tmp/semgrep/settings.yml \
    SEMGREP_LOG_FILE=/tmp/semgrep/semgrep.log \
    SEMGREP_USER_LOG_FILE=/tmp/semgrep/semgrep.log \
    SEMGREP_VERSION_CACHE_PATH=/tmp/semgrep/version_cache

RUN apt-get update && apt-get install -y --no-install-recommends gcc libpq-dev git && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 safescope \
    && useradd --system --uid 10001 --gid safescope --home-dir /app --shell /usr/sbin/nologin safescope

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Semgrep Community Edition in an isolated venv to avoid dependency conflicts
RUN python -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir "semgrep>=1.100,<2.0" \
    && ln -s /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep

COPY --chown=safescope:safescope . .

RUN mkdir -p /app/data /app/reports_output /app/workspaces /tmp/semgrep \
    && chown -R safescope:safescope /app/data /app/reports_output /app/workspaces /tmp/semgrep

USER safescope:safescope

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
