FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY url_detector ./url_detector
COPY data ./data
COPY web ./web
RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 10001 detector && \
    mkdir -p /app/models && chown -R detector:detector /app
USER detector

EXPOSE 8000
CMD ["uvicorn", "url_detector.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
