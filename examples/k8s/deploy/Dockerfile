FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/k8s /app/examples/k8s
ENV PORT=8787 NODE_ENV=production
EXPOSE 8787
USER node
CMD ["node", "examples/k8s/deploy/server.ts"]
