#!/bin/sh
set -eu

umask 077

maintenance_lease_path=/run/tenon-maintenance/lease.json
if [ -e "$maintenance_lease_path" ]; then
    printf 'gitea startup: maintenance lease remains active; use the maintenance release command after verification\n' >&2
    exit 75
fi

invalid_config() {
    printf 'gitea startup: invalid %s\n' "$1" >&2
    exit 64
}

validate_hostname() (
    value=$1
    label=$2

    case "$value" in
        '' | .* | *. | *..* | *[!A-Za-z0-9.-]*)
            invalid_config "$label"
            ;;
    esac
    if [ "${#value}" -gt 253 ]; then
        invalid_config "$label"
    fi

    saved_ifs=$IFS
    IFS=.
    set -- $value
    IFS=$saved_ifs
    for hostname_label do
        case "$hostname_label" in
            '' | -* | *-)
                invalid_config "$label"
                ;;
        esac
        if [ "${#hostname_label}" -gt 63 ]; then
            invalid_config "$label"
        fi
    done
)

validate_port() (
    value=$1
    label=$2

    case "$value" in
        '' | 0* | *[!0-9]*)
            invalid_config "$label"
            ;;
    esac
    if [ "${#value}" -gt 5 ]; then
        invalid_config "$label"
    fi
    if [ "$value" -gt 65535 ]; then
        invalid_config "$label"
    fi
)

validate_root_url() (
    value=$1
    label=$2

    case "$value" in
        https://*)
            authority_and_path=${value#https://}
            ;;
        http://*)
            authority_and_path=${value#http://}
            ;;
        *)
            invalid_config "$label"
            ;;
    esac
    case "$authority_and_path" in
        */*) ;;
        *) invalid_config "$label" ;;
    esac

    authority=${authority_and_path%%/*}
    path=/${authority_and_path#*/}
    case "$authority" in
        '' | *:*:*)
            invalid_config "$label"
            ;;
        *:*)
            host=${authority%:*}
            port=${authority##*:}
            validate_port "$port" "$label"
            ;;
        *)
            host=$authority
            ;;
    esac
    validate_hostname "$host" "$label"

    case "$path" in
        / | /*/) ;;
        *) invalid_config "$label" ;;
    esac
    case "$path" in
        *[!A-Za-z0-9._~/-]* | *//* | */./* | */../*)
            invalid_config "$label"
            ;;
    esac
)

validate_endpoint() (
    value=$1
    label=$2

    case "$value" in
        '' | *:*:*)
            invalid_config "$label"
            ;;
        *:*)
            host=${value%:*}
            port=${value##*:}
            validate_port "$port" "$label"
            ;;
        *)
            host=$value
            ;;
    esac
    validate_hostname "$host" "$label"
)

validate_boolean() (
    case "$1" in
        true | false) ;;
        *) invalid_config "$2" ;;
    esac
)

validate_public_base_path() (
    value=$1
    label=$2
    case "$value" in
        /[A-Za-z0-9._~-]* ) ;;
        *) invalid_config "$label" ;;
    esac
    case "$value" in
        *//* ) invalid_config "$label" ;;
    esac
    old_ifs=$IFS
    IFS=/
    set -- $value
    IFS=$old_ifs
    for path_segment do
        case "$path_segment" in
            '')
                ;;
            . | .. | api | assets | ws | v2 | workspaces | remote-desktop | minio)
                invalid_config "$label"
                ;;
            *[!A-Za-z0-9._~-]*)
                invalid_config "$label"
                ;;
        esac
    done
)

panel_domain=${PANEL_DOMAIN:-localhost}
gitea_domain=${GITEA_DOMAIN:-git.panel.example.com}
gitea_public_url_style=${GITEA_PUBLIC_URL_STYLE:-base_path}
gitea_public_base_path=${GITEA_PUBLIC_BASE_PATH:-/plugins/gitea}
gitea_root_url=${GITEA_ROOT_URL-}
gitea_ssh_domain=${GITEA_SSH_DOMAIN:-$gitea_domain}
gitea_ssh_port=${GITEA_SSH_PORT:-443}
gitea_s3_endpoint=${GITEA_MINIO_ENDPOINT:-s3:9000}
gitea_s3_use_ssl=${GITEA_MINIO_USE_SSL:-false}
gitea_s3_serve_direct=${GITEA_MINIO_SERVE_DIRECT:-false}

validate_hostname "$panel_domain" PANEL_DOMAIN
validate_hostname "$gitea_domain" GITEA_DOMAIN
case "$gitea_public_url_style" in
    subdomain | base_path) ;;
    *) invalid_config GITEA_PUBLIC_URL_STYLE ;;
esac
validate_public_base_path "$gitea_public_base_path" GITEA_PUBLIC_BASE_PATH
if [ -z "$gitea_root_url" ]; then
    case "$gitea_public_url_style" in
        base_path)
            case "$panel_domain" in
                localhost|*.localhost|127.0.0.1)
                    gitea_root_url="http://${panel_domain}${gitea_public_base_path}/"
                    ;;
                *)
                    gitea_root_url="https://${panel_domain}${gitea_public_base_path}/"
                    ;;
            esac
            ;;
        subdomain)
            gitea_root_url="https://${gitea_domain}/"
            ;;
    esac
fi
validate_root_url "$gitea_root_url" GITEA_ROOT_URL
validate_hostname "$gitea_ssh_domain" GITEA_SSH_DOMAIN
validate_port "$gitea_ssh_port" GITEA_SSH_PORT
if [ "$gitea_ssh_port" != "443" ]; then
    printf '%s\n' 'gitea entrypoint: invalid GITEA_SSH_PORT; must be 443' >&2
    exit 64
fi
validate_endpoint "$gitea_s3_endpoint" GITEA_MINIO_ENDPOINT
validate_boolean "$gitea_s3_use_ssl" GITEA_MINIO_USE_SSL
validate_boolean "$gitea_s3_serve_direct" GITEA_MINIO_SERVE_DIRECT

if [ "${1:-}" = validate-config ]; then
    if [ "$#" -ne 1 ]; then
        invalid_config 'validate-config arguments'
    fi
    printf '%s\n' 'gitea startup: configuration is valid'
    exit 0
fi

read_secret() {
    path="$1"
    label="$2"
    if [ ! -r "$path" ]; then
        printf 'gitea startup: required secret is not readable: %s\n' "$label" >&2
        exit 64
    fi
    value=$(cat "$path")
    if [ -z "$value" ]; then
        printf 'gitea startup: required secret is empty: %s\n' "$label" >&2
        exit 64
    fi
    case "$value" in
        *"
"*)
            printf 'gitea startup: secret must contain exactly one line: %s\n' "$label" >&2
            exit 64
            ;;
    esac
    printf '%s' "$value"
}

db_password=$(read_secret /run/secrets/gitea_db_password gitea_db_password)
s3_access_key=$(read_secret /run/secrets/gitea_minio_access_key gitea_minio_access_key)
s3_secret_key=$(read_secret /run/secrets/gitea_minio_secret_key gitea_minio_secret_key)
# Gitea 1.26.4 的 secret provider 只覆盖 SECURITY 层（SECRET_KEY/INTERNAL_TOKEN）；
# oauth2 与 LFS 的 JWT 走普通 ini 读取，`*_URI` 不被视为“已设置”，运行时会生成
# 明文秘钥并回写 app.ini，与 URI 键冲突触发 loadSecret fatal（建仓 500）。
# 因此这两个密钥从 Secret 文件读取后以明文写入 app.ini（文件权限 0600，
# 与数据库密码同等待遇）。
lfs_jwt_secret=$(read_secret /run/secrets/gitea_lfs_jwt_secret gitea_lfs_jwt_secret)
oauth2_jwt_secret=$(read_secret /run/secrets/gitea_oauth2_jwt_secret gitea_oauth2_jwt_secret)
export MINIO_ACCESS_KEY="$s3_access_key"
export MINIO_SECRET_KEY="$s3_secret_key"
for secret_path in \
    /run/secrets/gitea_secret_key \
    /run/secrets/gitea_internal_token; do
    if [ ! -s "$secret_path" ]; then
        printf 'gitea startup: required secret file is missing or empty: %s\n' "$secret_path" >&2
        exit 64
    fi
done

config_dir=/data/gitea/conf
repository_root=/data/git/repositories
config_tmp=$config_dir/app.ini.tmp
config_path=$config_dir/app.ini
mkdir -p "$config_dir" "$repository_root"
chown 1000:1000 "$repository_root"
chmod 0750 "$repository_root"

{
    printf '%s\n' 'APP_NAME = Tenon Git'
    printf '%s\n' 'RUN_MODE = prod'
    printf '%s\n' 'WORK_PATH = /data/gitea'
    printf '\n[repository]\n'
    printf '%s\n' 'ROOT = /data/git/repositories'
    printf '%s\n' 'ENABLE_PUSH_CREATE_USER = false'
    printf '%s\n' 'ENABLE_PUSH_CREATE_ORG = false'
    printf '\n[server]\n'
    printf 'DOMAIN = %s\n' "$gitea_domain"
    printf 'ROOT_URL = %s\n' "$gitea_root_url"
    printf '%s\n' 'HTTP_PORT = 3000'
    printf 'SSH_DOMAIN = %s\n' "$gitea_ssh_domain"
    printf 'SSH_PORT = %s\n' "$gitea_ssh_port"
    printf '%s\n' 'SSH_LISTEN_PORT = 22'
    printf '%s\n' 'START_SSH_SERVER = false'
    printf '%s\n' 'LFS_START_SERVER = true'
    printf 'LFS_JWT_SECRET = %s\n' "$lfs_jwt_secret"
    printf '%s\n' 'OFFLINE_MODE = true'
    printf '\n[database]\n'
    printf '%s\n' 'DB_TYPE = postgres'
    printf '%s\n' 'HOST = postgres:5432'
    printf '%s\n' 'NAME = gitea'
    printf '%s\n' 'USER = gitea'
    printf 'PASSWD = %s\n' "$db_password"
    printf '%s\n' 'SSL_MODE = disable'
    printf '%s\n' 'LOG_SQL = false'
    printf '\n[security]\n'
    printf '%s\n' 'INSTALL_LOCK = true'
    printf '%s\n' 'SECRET_KEY_URI = file:/run/secrets/gitea_secret_key'
    printf '%s\n' 'INTERNAL_TOKEN_URI = file:/run/secrets/gitea_internal_token'
    printf '\n[service]\n'
    printf '%s\n' 'DISABLE_REGISTRATION = true'
    printf '%s\n' 'REQUIRE_SIGNIN_VIEW = true'
    printf '%s\n' 'ENABLE_REVERSE_PROXY_AUTHENTICATION = true'
    printf '%s\n' 'ENABLE_REVERSE_PROXY_AUTO_REGISTRATION = true'
    printf '%s\n' 'ENABLE_REVERSE_PROXY_AUTHENTICATION_API = false'
    printf '\n[oauth2]\n'
    printf '%s\n' 'ENABLED = true'
    printf '%s\n' 'ACCESS_TOKEN_EXPIRATION_TIME = 600'
    printf '%s\n' 'REFRESH_TOKEN_EXPIRATION_TIME = 24'
    printf '%s\n' 'INVALIDATE_REFRESH_TOKENS = true'
    printf 'JWT_SECRET = %s\n' "$oauth2_jwt_secret"
    printf '\n[storage]\n'
    printf '%s\n' 'STORAGE_TYPE = minio'
    printf 'MINIO_ENDPOINT = %s\n' "$gitea_s3_endpoint"
    printf '%s\n' 'MINIO_BUCKET = gitea'
    printf '%s\n' 'MINIO_LOCATION = us-east-1'
    printf 'MINIO_USE_SSL = %s\n' "$gitea_s3_use_ssl"
    printf '%s\n' 'MINIO_BUCKET_LOOKUP_TYPE = path'
    printf '\n[attachment]\n'
    printf '%s\n' 'MINIO_BASE_PATH = attachments/'
    printf '\n[lfs]\n'
    printf '%s\n' 'MINIO_BASE_PATH = lfs/'
    printf 'SERVE_DIRECT = %s\n' "$gitea_s3_serve_direct"
    printf '\n[storage.repo-archive]\n'
    printf '%s\n' 'MINIO_BASE_PATH = repo-archive/'
    printf '\n[storage.packages]\n'
    printf '%s\n' 'MINIO_BASE_PATH = packages/'
    printf '\n[actions]\n'
    printf '%s\n' 'ENABLED = false'
    printf '\n[log]\n'
    printf '%s\n' 'MODE = console'
    printf '%s\n' 'LEVEL = info'
} > "$config_tmp"

chmod 600 "$config_tmp"
chown git:git "$config_tmp"
mv -f "$config_tmp" "$config_path"

unset db_password s3_access_key s3_secret_key lfs_jwt_secret oauth2_jwt_secret

exec /usr/bin/entrypoint "$@"
