
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements*.txt ./backend/

RUN pip install --upgrade pip && \
    pip install -r backend/requirements.txt

COPY backend ./backend
COPY scripts ./scripts
COPY data/knowledge_base ./data/knowledge_base
COPY data/eval ./data/eval
COPY artifacts ./artifacts

WORKDIR /app/backend

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

