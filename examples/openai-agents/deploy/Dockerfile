FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/openai-agents /app/examples/openai-agents
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/openai-agents/deploy/server.ts"]
