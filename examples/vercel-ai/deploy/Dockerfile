FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/vercel-ai /app/examples/vercel-ai
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/vercel-ai/deploy/server.ts"]
