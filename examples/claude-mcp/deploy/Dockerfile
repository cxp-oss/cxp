FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/claude-mcp /app/examples/claude-mcp
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/claude-mcp/deploy/server.ts"]
