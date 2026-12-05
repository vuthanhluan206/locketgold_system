FROM node:22-alpine

RUN apk add --no-cache openssl \
  && adduser -D -u 10001 -s /sbin/nologin appuser

WORKDIR /app

COPY package.json ./
COPY src ./src
COPY scripts ./scripts

RUN chown -R 10001:10001 /app && chmod +x /app/scripts/generate-lab-ca.sh

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["node", "scripts/health-check.mjs", "http://127.0.0.1:8080/health"]

CMD ["node", "src/server.js"]
