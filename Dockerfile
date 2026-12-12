FROM node:22-bookworm-slim AS codex
RUN npm install -g @openai/codex@0.177.3

FROM python:3.12-slim-bookworm
COPY --from=codex /usr/local/bin/node /usr/local/bin/node
COPY --from=codex /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/@openai/codex/bin/codex.js /usr/local/bin/codex && codex --version
ENV CODEX_HOME=/data/codex
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GATEWAY_DATA_DIR=/data
WORKDIR /opt/gateway
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd -g 10001 gateway && useradd -u 10001 -g gateway -M gateway && mkdir -p /data && chown gateway:gateway /data
COPY app ./app
USER gateway
EXPOSE 8090
CMD ["sh", "-ec", "umask 077; mkdir -p \"$CODEX_HOME\"; chmod 700 \"$CODEX_HOME\"; exec uvicorn app.main:app --host 0.0.0.0 --port 8090 --proxy-headers --forwarded-allow-ips 127.0.0.1"]
