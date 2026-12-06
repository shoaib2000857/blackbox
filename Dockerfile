# 1) build the React console
FROM node:22-slim AS web
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web/ .
RUN npm run build

# 2) Python runtime
FROM python:3.12-slim
WORKDIR /app
COPY . .
COPY --from=web /web/dist ./web/dist
RUN pip install --no-cache-dir -e ".[ui,proxy,sign]"
ENV BLACKBOX_STORE=/data
VOLUME /data
EXPOSE 8001 8787
# console by default; run the gateway with:  docker run -p 8787:8787 blackbox blackbox --store /data proxy --port 8787
CMD ["sh", "-c", "blackbox --store /data demo && uvicorn server:app --host 0.0.0.0 --port 8001"]
