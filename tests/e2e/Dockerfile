FROM mcr.microsoft.com/playwright:v1.50.0-noble

WORKDIR /e2e

COPY package.json ./
RUN npm install

COPY . .

# Default: run all tests against chromium
CMD ["npx", "playwright", "test", "--project=chromium"]
