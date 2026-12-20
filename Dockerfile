FROM python:3.12-slim
# Chromium for the agent browser (Docker path; Altare Python runtime
# downloads chrome-headless-shell into the data dir instead).
RUN apt-get update && apt-get install -y --no-install-recommends \
        chromium fonts-noto-core && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py requirements.txt .
ENV AGENT_DATA=/data PORT=8000 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["python3", "app.py"]
