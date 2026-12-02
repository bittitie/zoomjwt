FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY zoom_jwt_server.py accounts_db.py manage_accounts.py ./

# Run as non-root; /data holds the SQLite database (mount a volume here)
RUN useradd --create-home appuser \
    && mkdir /data \
    && chown appuser:appuser /data
USER appuser

VOLUME /data
EXPOSE 8002

CMD ["uvicorn", "zoom_jwt_server:app", "--host", "0.0.0.0", "--port", "8002"]
