FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system build dependencies cleanly
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY backend/requirements*.txt ./backend/
RUN pip install --upgrade pip && pip install -r backend/requirements.txt

# Copy backend application & shared runtime folders
COPY backend ./backend
COPY scripts ./scripts
COPY data/knowledge_base ./data/knowledge_base
COPY data/eval ./data/eval
COPY artifacts ./artifacts

# Create non-root user for security
RUN useradd -m -u 10001 socuser && chown -R socuser:socuser /app
USER socuser

WORKDIR /app/backend
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
