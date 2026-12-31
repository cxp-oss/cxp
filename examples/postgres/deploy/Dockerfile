FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/postgres /app/examples/postgres
ENV PORT=8788 NODE_ENV=production
EXPOSE 8788
USER node
CMD ["node", "examples/postgres/deploy/server.ts"]
