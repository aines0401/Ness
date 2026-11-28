FROM python:3.11-slim

ARG PIP_INDEX_URL=""

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN if [ -n "$PIP_INDEX_URL" ]; then \
        pip install --no-cache-dir --index-url "$PIP_INDEX_URL" -r requirements.txt; \
    else \
        pip install --no-cache-dir -r requirements.txt; \
    fi

COPY app.py gitops_manager.py ./
COPY routes ./routes
COPY templates ./templates
COPY static ./static

RUN chgrp -R 0 /app \
    && chmod -R g=u /app \
    && chmod 1777 /tmp

USER 1001

EXPOSE 8080

CMD ["gunicorn", "-w", "2", "--threads", "4", "-k", "gthread", "--timeout", "60", "--bind", "0.0.0.0:8080", "--error-logfile", "-", "app:app"]
