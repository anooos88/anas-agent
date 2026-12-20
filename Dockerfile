FROM python:3.12-slim
WORKDIR /app
COPY app.py requirements.txt .
ENV AGENT_DATA=/data PORT=8000 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["python3", "app.py"]
