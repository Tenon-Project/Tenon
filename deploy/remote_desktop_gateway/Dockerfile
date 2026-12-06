# node:lts-slim 是浮动 tag，同一 commit 在不同时间会构建出不同运行时；
# 锁定到当前 LTS 线（24.x）并固定 Debian 基底，保证可复现且仍在安全支持期内。
FROM node:24-bookworm-slim

WORKDIR /app

# 用 lockfile 复现依赖树，避免 npm install 每次解析出不同（可能含漏洞）的版本。
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --registry https://mirrors.cloud.tencent.com/npm/

COPY server.js ./

EXPOSE 8080

CMD ["npm", "start"]
