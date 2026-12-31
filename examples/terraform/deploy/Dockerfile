FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/terraform /app/examples/terraform
ENV PORT=8790 NODE_ENV=production
EXPOSE 8790
USER node
CMD ["node", "examples/terraform/deploy/server.ts"]
