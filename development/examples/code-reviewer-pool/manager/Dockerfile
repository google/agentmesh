FROM node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389

WORKDIR /srv
COPY package.json package-lock.json server.mjs lease-token.mjs ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

EXPOSE 7780
CMD ["node", "server.mjs"]
