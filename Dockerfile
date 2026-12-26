# The integration tools and the network sensor share one image.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends suricata && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir httpx==0.28.1 jsonschema==4.25.1
WORKDIR /purple
