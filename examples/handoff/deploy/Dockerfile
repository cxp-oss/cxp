FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/handoff /app/examples/handoff
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/handoff/deploy/server.ts"]
