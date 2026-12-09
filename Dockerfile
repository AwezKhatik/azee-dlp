FROM node:24-alpine AS dashboard
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    AZEE_STATE_DIR=/app/.local \
    AZEE_FRONTEND_DIR=/app/frontend/dist
WORKDIR /app
COPY backend/requirements.lock.txt /tmp/requirements.lock.txt
RUN python -m pip install --no-cache-dir --requirement /tmp/requirements.lock.txt \
    && groupadd --gid 10001 azee \
    && useradd --uid 10001 --gid azee --no-create-home --shell /usr/sbin/nologin azee \
    && mkdir -p /app/.local \
    && chown azee:azee /app/.local
COPY --chown=azee:azee backend/ /app/backend/
COPY ocr/client/ /tmp/ocr-client/
RUN python -m pip install --no-cache-dir --no-deps /tmp/ocr-client
COPY --from=dashboard --chown=azee:azee /build/dist/ /app/frontend/dist/
COPY LICENSE NOTICE /app/
USER 10001:10001
EXPOSE 8765
CMD ["python", "-m", "uvicorn", "azee.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8765", "--no-proxy-headers"]
