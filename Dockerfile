FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --create-home appuser \
    && mkdir -p /app/backups /app/certs_public /app/certs_private \
    && chown -R 10001:10001 /app/backups /app/certs_public /app/certs_private \
    && chmod 0755 /app/backups /app/certs_public \
    && chmod 0700 /app/certs_private
COPY app ./app
COPY scripts ./scripts
COPY web ./web
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log", "--no-proxy-headers"]
