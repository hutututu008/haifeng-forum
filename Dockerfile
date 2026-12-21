FROM node:22-alpine

WORKDIR /app
COPY server.js ./
COPY lib ./lib

# Hostless injects PORT at runtime; default to 3000.
ENV PORT=3000
ENV DATA_DIR=/app/data
RUN mkdir -p /app/data

EXPOSE 3000
CMD ["node", "server.js"]
