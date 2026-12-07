FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src/ids_monitor /app/src/ids_monitor
COPY src/__init__.py /app/src/__init__.py

EXPOSE 9101

CMD ["python", "-m", "uvicorn", "src.ids_monitor.service:app", "--host", "0.0.0.0", "--port", "9101"]
