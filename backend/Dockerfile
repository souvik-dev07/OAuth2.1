# Multi-stage production build for SWYRA Auth Hono Backend
FROM node:24-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build:node && npm run build:mail-worker

# Production image
FROM node:24-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV UV_THREADPOOL_SIZE=16

# Copy production artifacts
COPY package*.json ./
RUN npm ci --omit=dev

COPY --from=builder /app/dist/index.cjs ./dist/index.cjs
COPY --from=builder /app/dist/mail-worker.cjs ./dist/mail-worker.cjs

EXPOSE 3000

CMD ["node", "dist/index.cjs"]
