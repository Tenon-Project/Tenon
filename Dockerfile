FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine AS apk-fetch-tools
WORKDIR /build
COPY gateway/cmd/tenon-apk-fetch/main.go /build/gateway/cmd/tenon-apk-fetch/main.go
COPY scripts/os_repo/build-apk-fetch.sh /build/scripts/os_repo/build-apk-fetch.sh
RUN GO111MODULE=off sh /build/scripts/os_repo/build-apk-fetch.sh /out amd64 arm64 armv7 mips mipsle riscv64 loong64

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS apk-tooling
RUN apk add --no-cache apk-tools-static gcc musl-dev linux-headers libseccomp-dev libseccomp-static
COPY scripts/os_repo/apk_sandbox.c /tmp/apk_sandbox.c
RUN mkdir -p /build && cc -O2 -static -Wall -Wextra /tmp/apk_sandbox.c -lseccomp -o /build/tenon-apk-sandbox && cp /sbin/apk.static /build/tenon-apk.static

FROM node:24-bookworm-slim AS compiler
WORKDIR /compiler
COPY scripts/plugin-compiler/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

FROM python:3.13.18-slim-trixie
LABEL authors="fsj"

EXPOSE 8000

USER root

RUN apt-get update

RUN DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libpq-dev libmagic1 tzdata git openssh-client curl xz-utils gpgv

RUN apt-get clean && rm -rf /var/lib/apt/lists/*

# 内置数据集 SFTP 上传所需的 SFTPGo（Panel 自动拉起，无需单独服务）。
# 固定版本与 SHA-256，构建阶段校验后只安装二进制。
ARG SFTPGO_VERSION=2.7.6
ARG TARGETARCH
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
        amd64) asset=linux_x86_64; sha256=71f5c9ae3284fc20bb606b2cf396db49645f9bdf4dba770cd76d6fd4720d5cb4 ;; \
        arm64) asset=linux_arm64; sha256=0d5c54a266515ae86a6a534e76c94807453353a1913ba3a26e81b9c20e548937 ;; \
        *) echo "SFTPGo: 当前架构 ${TARGETARCH} 无内置二进制，请使用 SFTPGO_MODE=external" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/sftpgo.tar.xz "https://github.com/drakkan/sftpgo/releases/download/v${SFTPGO_VERSION}/sftpgo_v${SFTPGO_VERSION}_${asset}.tar.xz"; \
    echo "${sha256}  /tmp/sftpgo.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/sftpgo.tar.xz -C /usr/local/bin sftpgo; \
    chmod 0755 /usr/local/bin/sftpgo; \
    install -D -m 0444 /tmp/sftpgo.tar.xz /usr/local/share/tenon/sftpgo/release.tar.xz; \
    rm -f /tmp/sftpgo.tar.xz; \
    sftpgo --version

WORKDIR /app

COPY requirements.txt ./requirements.txt

RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2.2"

RUN pip install --no-cache-dir -r ./requirements.txt --index-url https://pypi.tuna.tsinghua.edu.cn/simple --extra-index-url https://pypi.org/simple

COPY . /app
COPY --from=apk-tooling /build/ /usr/local/libexec/
COPY --from=apk-fetch-tools /out/ /usr/local/libexec/tenon-apk-fetch/
COPY --from=compiler /usr/local/bin/node /usr/local/bin/node
COPY --from=compiler /compiler/node_modules /app/scripts/plugin-compiler/node_modules
RUN python scripts/build_builtin_plugins.py && python scripts/build_builtin_plugins.py --verify-only

CMD ["sh", "/app/scripts/docker-entrypoint.sh", "daphne", "-b", "0.0.0.0", "-p", "8000", "--ping-interval", "20", "--ping-timeout", "30", "Tenon.asgi:application"]
