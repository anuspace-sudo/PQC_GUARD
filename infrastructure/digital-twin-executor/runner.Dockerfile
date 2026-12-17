FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/benchmark

COPY infrastructure/digital-twin-executor/requirements.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.txt \
    && useradd --no-create-home --uid 10001 benchmark

COPY backend/app/services/digital_twin/benchmark_profiles.py .
COPY backend/app/services/digital_twin/benchmark_runner.py .

USER 10001:10001
ENTRYPOINT ["python", "benchmark_runner.py"]
