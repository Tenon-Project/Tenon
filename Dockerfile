FROM python:3.13.18-slim-trixie
LABEL authors="fsj"

EXPOSE 8000

USER root

RUN apt-get update

RUN DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libpq-dev libmagic1 tzdata git openssh-client curl xz-utils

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

CMD ["sh", "/app/scripts/docker-entrypoint.sh", "daphne", "-b", "0.0.0.0", "-p", "8000", "--ping-interval", "20", "--ping-timeout", "30", "Tenon.asgi:application"]
