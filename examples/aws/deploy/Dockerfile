FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/aws /app/examples/aws
ENV PORT=8791 NODE_ENV=production
EXPOSE 8791
USER node
CMD ["node", "examples/aws/deploy/server.ts"]
