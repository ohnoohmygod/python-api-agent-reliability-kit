FROM python:3.11-slim

WORKDIR /app
COPY pyproject.toml ./
COPY reliability_kit ./reliability_kit

RUN pip install --no-cache-dir . && mkdir -p /app/data

ENV RELIABILITY_DB_PATH=/app/data/reliability_events.db

EXPOSE 8000
CMD ["uvicorn", "reliability_kit.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
