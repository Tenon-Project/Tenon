#!/usr/bin/env bash

# 检测系统发行版
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        VER=$VERSION_ID
    else
        echo "Unsupported OS"
        exit 1
    fi
}

# 安装 Docker 和 Docker Compose
install_docker() {
    case "$OS" in
        ubuntu|debian)
            sudo apt-get update
            sudo apt-get install -y \
                apt-transport-https \
                ca-certificates \
                curl \
                gnupg \
                lsb-release
            curl -fsSL https://download.docker.com/linux/$OS/gpg | sudo gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg
            echo \
                "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/$OS \
                $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
            sudo apt-get update
            sudo apt-get install -y docker-ce docker-ce-cli containerd.io
            ;;
        centos|fedora|rhel)
            sudo yum install -y yum-utils
            sudo yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
            sudo yum install -y docker-ce docker-ce-cli containerd.io
            ;;
        *)
            echo "Unsupported OS"
            exit 1
            ;;
    esac

    sudo systemctl start docker
    sudo systemctl enable docker

    # 安装 Docker Compose
    sudo curl -L "https://github.com/docker/compose/releases/download/v2.28.1/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
    sudo chmod +x /usr/local/bin/docker-compose
    sudo ln -s /usr/local/bin/docker-compose /usr/bin/docker-compose
}

# 运行 Docker Compose
run_docker_compose() {
    if [ -f docker-compose.yml ]; then
        docker-compose -f docker-compose.yml up -d
    else
        echo "docker-compose.yml not found"
        exit 1
    fi
}

run_lite_compose() {
    if [ ! -f .env.lite ]; then
        echo "缺少 .env.lite：请先复制 .env.lite.example 并填写密钥"
        exit 1
    fi
    docker compose --env-file .env.lite -f docker-compose.lite.yml up -d
}

ARCH=$(uname -m)

if [ "$ARCH" = "x86_64" ]; then
    detect_os
    install_docker
    run_docker_compose
elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    # aarch64 单板使用最小部署编排：只跑 Panel、Postgres、Redis、worker、scheduler。
    # Docker 需预装（Orange Pi / 树莓派官方镜像通常自带）；这里只校验不自建，
    # 避免覆盖发行版维护的 dockerd 与 cgroup 配置。
    if ! command -v docker >/dev/null 2>&1; then
        echo "未检测到 docker，请先按发行版文档安装 Docker Engine 与 compose 插件"
        exit 1
    fi
    if ! docker compose version >/dev/null 2>&1; then
        echo "未检测到 docker compose 插件（docker compose version 失败）"
        exit 1
    fi
    run_lite_compose
elif [ "$ARCH" = "loongarch64" ]; then
    yum install -y wget
    # # 安装 docker ce
    # tar -xf ./installer/loongarch64/docker-27.0.3.tgz
    # mv docker/* /usr/local/bin/
    # rm -rf docker
    # cp ./installer/loongarch64/docker.service /etc/systemd/system/docker.service
    # systemctl daemon-reload
    # systemctl start docker
    # systemctl enable docker
    # # 安装 docker compose
    # cp ./installer/loongarch64/docker-compose-linux-loongarch64 /usr/local/bin/docker-compose
    # chmod +x /usr/local/bin/docker-compose
    if [ ! -f '/etc/systemd/system/docker.service' ]; then
    # 安装 docker ce
      wget https://lib.storage.pigeon-server.cn/docker-27.0.3.tgz
      # tar -xf docker-27.0.3.tgz
      # cp docker/* /usr/local/bin/
      # rm -rf docker
      # 创建临时文件并获取文件列表
      tempfile=$(mktemp)
      tar -xvf docker-27.0.3.tgz | tee "$tempfile"
      # 将文件复制到 /usr/local/bin/
      sudo cp docker/* /usr/local/bin/
      # 从文件列表中创建软链接
      while read -r file; do
          filename=$(basename "$file")
          sudo ln -s /usr/local/bin/"$filename" /usr/bin/"$filename"
      done < "$tempfile"
      # 删除临时文件
      rm "$tempfile"
      rm docker-27.0.3.tgz
      # 删除解压的文件夹
      rm -rf docker
      wget https://lib.storage.pigeon-server.cn/docker.service -O /etc/systemd/system/docker.service
      systemctl start docker
      systemctl enable docker
    fi
    if [ ! -f '/usr/local/bin/docker-compose' ]; then
      # 安装 docker compose
      wget -O /usr/local/bin/docker-compose https://lib.storage.pigeon-server.cn/docker-compose-linux-loongarch64
      chmod +x /usr/local/bin/docker-compose
      ln -s /usr/local/bin/docker-compose /usr/bin/docker-compose
    fi
    # 运行 docker
    docker-compose -f docker-compose.loongarch.yml up -d
else
    echo "不支持的系统架构: ${ARCH}" && exit 1;
fi