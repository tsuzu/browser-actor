FROM node:22-bookworm-slim
WORKDIR /app
COPY proxy.js ./
ENV PORT=8080
EXPOSE 8080
CMD ["node", "proxy.js"]
