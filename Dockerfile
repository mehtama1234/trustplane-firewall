FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRUSTPLANE_HOST=0.0.0.0 \
    TRUSTPLANE_PORT=8080 \
    UPSTREAM_BASE_URL=mock

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
COPY benchmarks ./benchmarks

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["trustplane-firewall", "serve", "--host", "0.0.0.0", "--port", "8080"]
