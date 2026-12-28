#!/bin/sh
set -eu

template=/opt/tenon/nginx/default.conf.template
target=/etc/nginx/conf.d/default.conf
panel_domain=${PANEL_DOMAIN:-localhost}
domain=${GITEA_DOMAIN:-git.panel.example.com}
storage_domain=${S3_PUBLIC_DOMAIN:-storage.panel.example.com}
workspace_domain=${WORKSPACE_RUNTIME_WORKSPACE_DOMAIN:-workspaces.panel.example.com}
runtime_control_domain=${WORKSPACE_RUNTIME_CONTROL_DOMAIN:-runtime-gateway.internal}
workspace_base_path=${WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH:-/panel/plugins/training}
workspace_origin=${WORKSPACE_GATEWAY_WORKSPACE_ORIGIN:-}
workspace_url_style=${WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE:-base_path}
gitea_url_style=${GITEA_PUBLIC_URL_STYLE:-base_path}
gitea_base_path=${GITEA_PUBLIC_BASE_PATH:-/plugins/training}
s3_bucket=${S3_BUCKET:-file-distribution}
trusted_ingress_secret_file=${TRUSTED_INGRESS_SECRET_FILE:-/run/secrets/workspace_ingress_proxy_secret}
tls_directory=${PANEL_TLS_DIRECTORY:-/run/tenon-tls}

validate_domain() {
    value="$1"
    label="$2"
    case "$value" in
        ''|.*|*..*|*[!A-Za-z0-9.-]*|*-|-*|*.-*|*-.*)
            printf 'nginx startup: invalid %s\n' "$label" >&2
            exit 64
            ;;
    esac
}

validate_domain "$panel_domain" PANEL_DOMAIN
validate_domain "$domain" GITEA_DOMAIN
validate_domain "$storage_domain" S3_PUBLIC_DOMAIN
validate_domain "$workspace_domain" WORKSPACE_RUNTIME_WORKSPACE_DOMAIN
validate_domain "$runtime_control_domain" WORKSPACE_RUNTIME_CONTROL_DOMAIN

if [ "$runtime_control_domain" != "localhost" ] \
    && { [ "$runtime_control_domain" = "$panel_domain" ] \
        || [ "$runtime_control_domain" = "$domain" ] \
        || [ "$runtime_control_domain" = "$storage_domain" ] \
        || [ "$runtime_control_domain" = "$workspace_domain" ]; }; then
    printf 'nginx startup: Runtime Control SNI must use a dedicated domain\n' >&2
    exit 64
fi

validate_path() {
    value="$1"
    label="$2"
    if ! printf '%s\n' "$value" | grep -Eq '^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$'; then
        printf 'nginx startup: invalid %s\n' "$label" >&2
        exit 64
    fi
}

# 预签名 URL 的 bucket 段会渲染成 nginx location 前缀，必须与 S3 存储侧
# 使用同一个名字，且不能包含能让 location 匹配越界或错位的字符。
validate_bucket() {
    value="$1"
    label="$2"
    case "$value" in
        *[!A-Za-z0-9._-]*|*..*|-*|*-|'')
            printf 'nginx startup: invalid %s\n' "$label" >&2
            exit 64
            ;;
    esac
    if [ "${#value}" -lt 3 ] || [ "${#value}" -gt 63 ]; then
        printf 'nginx startup: invalid %s\n' "$label" >&2
        exit 64
    fi
}

validate_path "$workspace_base_path" WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH
validate_path "$gitea_base_path" GITEA_PUBLIC_BASE_PATH
validate_bucket "$s3_bucket" S3_BUCKET

if [ ! -r "$trusted_ingress_secret_file" ]; then
    printf 'nginx startup: trusted ingress secret is unavailable\n' >&2
    exit 64
fi
trusted_ingress_secret=$(tr -d '\r\n' < "$trusted_ingress_secret_file")
if ! printf '%s\n' "$trusted_ingress_secret" | grep -Eq '^[A-Za-z0-9_-]{32,}$'; then
    printf 'nginx startup: trusted ingress secret is invalid\n' >&2
    exit 64
fi

case "$workspace_url_style" in
    base_path|subdomain) ;;
    *)
        printf 'nginx startup: invalid WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE\n' >&2
        exit 64
        ;;
esac

case "$gitea_url_style" in
    base_path|subdomain) ;;
    *)
        printf 'nginx startup: invalid GITEA_PUBLIC_URL_STYLE\n' >&2
        exit 64
        ;;
esac

case "$workspace_origin" in
    https://*|http://localhost|http://127.0.0.1|http://[[]::1[]]) ;;
    *)
        printf 'nginx startup: invalid WORKSPACE_GATEWAY_WORKSPACE_ORIGIN\n' >&2
        exit 64
        ;;
esac

if ! printf '%s\n' "$workspace_origin" | tr -d '[]' | grep -Eq '^[A-Za-z0-9.:/_-]+$'; then
    printf 'nginx startup: invalid WORKSPACE_GATEWAY_WORKSPACE_ORIGIN\n' >&2
    exit 64
fi

paths_overlap() {
    left=$1
    right=$2
    case "$left/" in
        "$right/"*) return 0 ;;
    esac
    case "$right/" in
        "$left/"*) return 0 ;;
    esac
    return 1
}

if paths_overlap "$workspace_base_path" "$gitea_base_path"; then
    printf 'nginx startup: Workspace and Gitea public base paths must not overlap\n' >&2
    exit 64
fi

if [ "$panel_domain" = "$storage_domain" ]; then
    printf 'nginx startup: Panel and storage domains must differ\n' >&2
    exit 64
fi

if [ "$gitea_url_style" = subdomain ] \
    && { [ "$panel_domain" = "$domain" ] || [ "$storage_domain" = "$domain" ]; }; then
    printf 'nginx startup: Gitea subdomain must differ from Panel and storage domains\n' >&2
    exit 64
fi

if [ "$workspace_url_style" = subdomain ] \
    && { [ "$panel_domain" = "$workspace_domain" ] || [ "$storage_domain" = "$workspace_domain" ]; }; then
    printf 'nginx startup: Workspace subdomain must differ from Panel and storage domains\n' >&2
    exit 64
fi

if [ "$gitea_url_style" = subdomain ] \
    && [ "$workspace_url_style" = subdomain ] \
    && [ "$domain" = "$workspace_domain" ]; then
    printf 'nginx startup: Gitea and Workspace subdomains must differ\n' >&2
    exit 64
fi

if [ "${1:-}" = "validate-config" ]; then
    printf 'nginx startup: configuration is valid\n'
    exit 0
fi

if [ ! -r "$template" ]; then
    printf 'nginx startup: template is not readable\n' >&2
    exit 64
fi

mkdir -p "$(dirname "$target")"
tenon_config_directory=/etc/nginx/tenon
mkdir -p "$tenon_config_directory"

runtime_control_pattern=$(printf '%s' "$runtime_control_domain" | sed 's/[.]/\\./g')
public_443_map="${tenon_config_directory}/public-443-map.conf"
public_443_map_tmp="${public_443_map}.tmp"
{
    printf '%s\n' 'map "$ssl_preread_protocol:$ssl_preread_server_name" $tenon_public_443_upstream {'
    printf '%s\n' '    ~^: gitea:22;'
    printf '    ~^TLS[^:]*:%s$ workspace_runtime_control;\n' "$runtime_control_pattern"
    printf '%s\n' '    default panel_https;'
    printf '%s\n' '}'
} > "$public_443_map_tmp"
chmod 644 "$public_443_map_tmp"
mv -f "$public_443_map_tmp" "$public_443_map"

tls_listen="${tenon_config_directory}/tls-listen.conf"
tls_listen_tmp="${tls_listen}.tmp"
tls_certificate="${tls_directory}/fullchain.pem"
tls_private_key="${tls_directory}/privkey.pem"
if [ -r "$tls_certificate" ] && [ -r "$tls_private_key" ]; then
    {
        printf '%s\n' 'listen 127.0.0.1:9443 ssl;'
        # HTTP/2 lets concurrent SSE streams share a connection rather than occupy
        # every browser HTTP/1.1 connection slot; TLS and upstream HTTP/1.1 remain.
        printf '%s\n' 'http2 on;'
        printf 'ssl_certificate %s;\n' "$tls_certificate"
        printf 'ssl_certificate_key %s;\n' "$tls_private_key"
        printf '%s\n' 'ssl_protocols TLSv1.3;'
        printf '%s\n' 'ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1;'
    } > "$tls_listen_tmp"
elif [ -e "$tls_certificate" ] || [ -e "$tls_private_key" ]; then
    printf 'nginx startup: both Panel TLS certificate and private key are required\n' >&2
    exit 64
else
    printf '%s\n' '# Panel TLS is disabled; loopback HTTP development remains available.' > "$tls_listen_tmp"
fi
chmod 644 "$tls_listen_tmp"
mv -f "$tls_listen_tmp" "$tls_listen"

trust_dir=/run/tenon-panel-trust
if [ -d "$trust_dir" ]; then
    if [ -r "$tls_certificate" ]; then
        trust_source="$tls_certificate"
        if [ -f "$tls_directory/panel-ca.pem" ]; then
            trust_source="$tls_directory/panel-ca.pem"
        fi
        awk '/^-----BEGIN CERTIFICATE-----\r?$/ {cert=1}
             cert && /^(-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|[A-Za-z0-9+\/=]+)\r?$/ {print}
             /^-----END CERTIFICATE-----\r?$/ {cert=0; count++}
             END {if (!count || cert) exit 1}' "$trust_source" > "$trust_dir/panel.tmp"
        chmod 644 "$trust_dir/panel.tmp"
        mv -f "$trust_dir/panel.tmp" "$trust_dir/panel.pem"
    else
        rm -f "$trust_dir/panel.pem"
    fi
fi

tmp="${target}.tmp"
sed \
    -e "s|__PANEL_DOMAIN__|$panel_domain|g" \
    -e "s|__GITEA_DOMAIN__|$domain|g" \
    -e "s|__S3_PUBLIC_DOMAIN__|$storage_domain|g" \
    -e "s|__S3_BUCKET__|$s3_bucket|g" \
    -e "s|__WORKSPACE_RUNTIME_WORKSPACE_DOMAIN__|$workspace_domain|g" \
    -e "s|__WORKSPACE_RUNTIME_WORKSPACE_ORIGIN__|$workspace_origin|g" \
    -e "s|__WORKSPACE_RUNTIME_WORKSPACE_URL_STYLE__|$workspace_url_style|g" \
    -e "s|__WORKSPACE_RUNTIME_WORKSPACE_BASE_PATH__|$workspace_base_path|g" \
    -e "s|__TRUSTED_INGRESS_TOKEN__|$trusted_ingress_secret|g" \
    -e "s|__GITEA_PUBLIC_BASE_PATH__|$gitea_base_path|g" \
    "$template" > "$tmp"
chmod 644 "$tmp"
mv -f "$tmp" "$target"

exec "$@"
