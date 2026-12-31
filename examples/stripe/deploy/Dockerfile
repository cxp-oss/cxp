FROM node:22-bookworm-slim
WORKDIR /app
COPY packages /app/packages
COPY examples/stripe /app/examples/stripe
ENV PORT=8789 NODE_ENV=production
EXPOSE 8789
USER node
CMD ["node", "examples/stripe/deploy/server.ts"]
