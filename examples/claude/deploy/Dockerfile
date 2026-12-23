FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/claude /app/examples/claude
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/claude/deploy/server.ts"]
