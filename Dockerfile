# Altare Docker App image: the service plus a system Chromium with all
# its shared libraries (the Altare Python runtime lacks them, which is
# why the agent browser is "unavailable" there). No secrets in the
# image: ADMIN_PASSWORD / ENCRYPTION_KEY come from Altare variables.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENT_DATA=/data \
    PORT=8000 \
    HOME=/home/app \
    CHROMIUM_PATH=/usr/bin/chromium

# Chromium pulls in its own library dependencies (NSS/NSPR/X11/dbus…).
# Noto fonts give the browser Arabic + emoji rendering.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        chromium \
        fonts-noto-core \
        fonts-noto-color-emoji \
        fonts-liberation \
        ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 app \
 && useradd --uid 10001 --gid app --home-dir /home/app --create-home app \
 && mkdir -p /app /data \
 && chown app:app /app /data

WORKDIR /app
COPY app.py requirements.txt docker-entrypoint.sh ./
RUN chmod 755 docker-entrypoint.sh && chown -R app:app /app

# Persistent data (SQLite, workspaces, browser profiles). On Altare set
# the Docker App "Data folder" to /data so it survives image updates.
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/health', timeout=4)"

# Entrypoint drops root -> app user (after fixing /data ownership when
# the mounted folder arrives root-owned) and execs: python3 app.py
# app.py listens on $PORT (default 8000).
ENTRYPOINT ["/app/docker-entrypoint.sh"]
