FROM node:20-alpine AS dashboard-build

WORKDIR /app/dashboard

COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci

COPY dashboard/ ./
RUN npm run build

FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY . .
COPY --from=dashboard-build /app/backend/dashboard/ /app/backend/dashboard/

RUN mkdir -p /app/data /app/logs /app/reports/generated \
    && useradd --create-home --shell /bin/bash app \
    && chown -R app:app /app

USER app

# EXPOSE documents container ports; docker-compose binds published ports to
# 127.0.0.1. Do not publish the honeypot ports on an untrusted interface.
EXPOSE 8000 2222 2121 2323 9090 8081

# The container listens inside its private namespace. Keep every host-side
# Compose port mapping bound to 127.0.0.1; do not publish this service publicly.
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
