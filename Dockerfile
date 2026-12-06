FROM python:3.11.14-slim-bookworm
LABEL authors="fsj"

EXPOSE 8000

USER root

RUN apt-get update

RUN DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libpq-dev libmagic1 tzdata git openssh-client

RUN apt-get clean && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./requirements.txt

RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2.2"

RUN pip install --no-cache-dir -r ./requirements.txt --index-url https://pypi.tuna.tsinghua.edu.cn/simple --extra-index-url https://pypi.org/simple

COPY . /app

CMD ["sh", "/app/scripts/docker-entrypoint.sh", "daphne", "-b", "0.0.0.0", "-p", "8000", "--ping-interval", "20", "--ping-timeout", "30", "Tenon.asgi:application"]
