# 프론트엔드 운영 이미지 (next.config.ts 의 output: "standalone")
# 로컬 개발은 이 파일 대신 `npm run dev` 를 씁니다.
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# /api 프록시가 보낼 백엔드 주소. Next 가 빌드할 때 고정하므로 환경마다 빌드 인자로 넘깁니다
ARG API_PROXY_TARGET=http://localhost:8000
# 공유 미리보기(og:image)와 sitemap/robots 에 쓰는 사이트 주소. 클라이언트 번들에 빌드 시점에 박히므로 빌드 인자로 넘깁니다
ARG NEXT_PUBLIC_SITE_URL=http://localhost:3000
ENV API_PROXY_TARGET=$API_PROXY_TARGET \
    NEXT_PUBLIC_SITE_URL=$NEXT_PUBLIC_SITE_URL \
    NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
COPY --from=build --chown=node:node /app/public ./public
# root 가 아닌 사용자로 실행합니다
USER node
EXPOSE 3000
CMD ["node", "server.js"]
