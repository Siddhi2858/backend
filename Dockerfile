FROM python:3.11-slim

WORKDIR /app

# Install git (for cloning repos) and gcc (for native Python extensions)
RUN apt-get update && apt-get install -y git gcc && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

ENV PYTHONPATH=/app

RUN mkdir -p /tmp/scans

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]