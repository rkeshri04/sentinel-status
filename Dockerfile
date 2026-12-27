FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY api api
COPY engine engine
COPY web web

RUN useradd --system --uid 10001 sentinel && mkdir data && chown sentinel data
USER sentinel
VOLUME /app/data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"]

# One worker only: each one would run its own probes and write to the same database.
CMD ["uvicorn", "api.v1.main:app", "--host", "0.0.0.0", "--port", "8000"]
