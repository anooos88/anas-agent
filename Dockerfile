FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# App runs as root ONLY to drop each user's shell to a distinct
# unprivileged UID (see app.py isolation model). Lock the app dir so
# those shell children cannot read the source.
RUN chown -R root:root /app && chmod 700 /app && chmod 600 /app/app.py
ENV AGENT_DATA=/data PORT=8000 AGENT_LOCK_APP_DIR=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["python3", "app.py"]
