FROM node:24-alpine AS build

WORKDIR /app

ENV NODE_TLS_REJECT_UNAUTHORIZED=0
COPY .npmrc package.json package-lock.json* ./
RUN npm ci

COPY . .
RUN npm run build

FROM nginx:alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist/vezha/browser /usr/share/nginx/html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
