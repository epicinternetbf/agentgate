FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY policies/ policies/
COPY src/ src/
COPY demo/dashboard.html demo/dashboard.html

RUN mkdir -p /app/data && useradd --create-home agentgate \
    && chown -R agentgate:agentgate /app
USER agentgate
VOLUME ["/app/data"]
EXPOSE 8000

# Set AGENTGATE_API_TOKEN and AGENTGATE_REVIEWER_TOKEN before exposing
# beyond localhost. Host headers are restricted by default; extend with
# AGENTGATE_ALLOWED_HOSTS if you put a proxy/hostname in front.
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
