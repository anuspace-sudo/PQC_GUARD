FROM docker:29-cli AS dockercli

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY backend/requirements.lock.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.lock.txt \
    && useradd --create-home --uid 10001 appuser

COPY backend/app ./app
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

USER 10001:10001
CMD ["python", "-m", "app.workers.digital_twin_benchmark_supervisor"]
