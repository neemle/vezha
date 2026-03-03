FROM mcr.microsoft.com/playwright:v1.58.2-noble

WORKDIR /e2e

ENV NODE_TLS_REJECT_UNAUTHORIZED=0
COPY package.json ./
RUN npm install

COPY . .

# Default: run all tests against chromium
CMD ["npx", "playwright", "test", "--project=chromium"]
