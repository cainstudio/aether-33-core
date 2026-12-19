FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir -e ".[api]"
ENV AETHER33_DB_PATH=/data/aether33.db
ENV AETHER33_SIGNING_KEY_PATH=/data/aether33.signing_key
EXPOSE 8333
VOLUME ["/data"]
CMD ["aether33", "serve", "--host", "0.0.0.0", "--port", "8333", "--db", "/data/aether33.db", "--signing-key-path", "/data/aether33.signing_key"]
