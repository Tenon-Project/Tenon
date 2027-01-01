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
service_proxy_enabled=${GATEWAY_SERVICE_PROXY_ENABLED:-0}
service_proxy_template=${SERVICE_PROXY_TEMPLATE:-/opt/tenon/nginx/service-proxy.conf.template}
service_proxy_apps_zone=${SERVICE_PROXY_APPS_ZONE:-}
service_proxy_custom_domain=${SERVICE_PROXY_CUSTOM_DOMAIN:-}
service_proxy_path_prefix=${SERVICE_PROXY_PATH_PREFIX:-/plugins-gw}
service_proxy_upstreams=${SERVICE_PROXY_UPSTREAMS:-node_gateway:8095}
service_proxy_tls_dir=${SERVICE_PROXY_TLS_DIRECTORY:-/run/tenon-service-tls}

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

verify_tls_pair_and_san() {
    cert_file="$1"
    key_file="$2"
    expected_san="$3"
    label="$4"
    if [ ! -r "$cert_file" ] || [ ! -r "$key_file" ]; then
        printf 'nginx startup: missing TLS certificate or key for %s\n' "$label" >&2
        exit 64
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        printf 'nginx startup: OpenSSL is required to validate Service Proxy certificates\n' >&2
        exit 64
    fi
    if ! openssl x509 -in "$cert_file" -noout -checkend 0 >/dev/null 2>&1; then
        printf 'nginx startup: expired or malformed TLS certificate for %s\n' "$label" >&2
        exit 64
    fi
    start_text=$(openssl x509 -in "$cert_file" -noout -startdate 2>/dev/null || true)
    case "$start_text" in
        notBefore=*) start_text=${start_text#notBefore=} ;;
        *) printf 'nginx startup: malformed TLS certificate start date for %s\n' "$label" >&2; exit 64 ;;
    esac
    # GNU date in the container, BSD date on the Mac configuration test host.
    start_epoch=$(LC_ALL=C date -u -d "$start_text" +%s 2>/dev/null || LC_ALL=C date -j -u -f '%b %e %T %Y %Z' "$start_text" +%s 2>/dev/null || true)
    now_epoch=$(date -u +%s)
    case "$start_epoch" in
        ''|*[!0-9]*) printf 'nginx startup: malformed TLS certificate start date for %s\n' "$label" >&2; exit 64 ;;
    esac
    if [ "$start_epoch" -gt "$now_epoch" ]; then
        printf 'nginx startup: TLS certificate not yet valid for %s\n' "$label" >&2
        exit 64
    fi
    cert_pub=$(openssl x509 -in "$cert_file" -noout -pubkey 2>/dev/null || true)
    key_pub=$(openssl pkey -in "$key_file" -pubout 2>/dev/null || true)
    if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
        printf 'nginx startup: TLS certificate and private key mismatch for %s\n' "$label" >&2
        exit 64
    fi
    # Match only the actual SAN extension, never arbitrary certificate text.
    san_text=$(openssl x509 -in "$cert_file" -noout -text 2>/dev/null | awk '/^[[:space:]]*X509v3 Subject Alternative Name:/ { if (getline) print; exit }')
    if ! printf '%s\n' "$san_text" | tr ',' '\n' | awk -v want="DNS:${expected_san}" '
        { gsub(/^[ \t\r]+|[ \t\r]+$/, "", $0); if (tolower($0) == tolower(want)) found=1 }
        END { exit(found ? 0 : 1) }
    '; then
        printf 'nginx startup: TLS certificate SAN does not cover %s for %s\n' "$expected_san" "$label" >&2
        exit 64
    fi
}

case "$service_proxy_enabled" in
    0|false|False|'')
        service_proxy_enabled=0
        ;;
    1|true|True)
        service_proxy_enabled=1
        validate_domain "$service_proxy_apps_zone" SERVICE_PROXY_APPS_ZONE
        validate_domain "$service_proxy_custom_domain" SERVICE_PROXY_CUSTOM_DOMAIN
        validate_path "$service_proxy_path_prefix" SERVICE_PROXY_PATH_PREFIX

        # DNS names compare case-insensitively. A wildcard must not absorb any
        # established ingress, even when its zone differs from the reserved host.
        service_proxy_apps_zone=$(printf '%s' "$service_proxy_apps_zone" | tr '[:upper:]' '[:lower:]')
        service_proxy_custom_domain=$(printf '%s' "$service_proxy_custom_domain" | tr '[:upper:]' '[:lower:]')
        for reserved_host in "$panel_domain" "$domain" "$storage_domain" "$workspace_domain" "$runtime_control_domain"; do
            reserved_host=$(printf '%s' "$reserved_host" | tr '[:upper:]' '[:lower:]')
            case "$reserved_host" in
                "$service_proxy_apps_zone"|"$service_proxy_custom_domain"|*."$service_proxy_apps_zone")
                    printf 'nginx startup: Service Proxy domains must not collide with reserved host domains\n' >&2
                    exit 64
                    ;;
            esac
        done
        if [ "$service_proxy_apps_zone" = "$service_proxy_custom_domain" ]; then
            printf 'nginx startup: SERVICE_PROXY_APPS_ZONE and SERVICE_PROXY_CUSTOM_DOMAIN must differ\n' >&2
            exit 64
        fi
        case "$service_proxy_custom_domain" in
            *."$service_proxy_apps_zone")
                printf 'nginx startup: SERVICE_PROXY_CUSTOM_DOMAIN must not overlap wildcard SERVICE_PROXY_APPS_ZONE\n' >&2
                exit 64
                ;;
        esac

        for reserved_prefix in /api /ws /git /pip /s3 /assets /internal /healthz "$workspace_base_path" "$gitea_base_path"; do
            if paths_overlap "$service_proxy_path_prefix" "$reserved_prefix"; then
                printf 'nginx startup: SERVICE_PROXY_PATH_PREFIX overlaps reserved path %s\n' "$reserved_prefix" >&2
                exit 64
            fi
        done

        verify_tls_pair_and_san \
            "${service_proxy_tls_dir}/wildcard.fullchain.pem" \
            "${service_proxy_tls_dir}/wildcard.privkey.pem" \
            "*.${service_proxy_apps_zone}" \
            "SERVICE_PROXY_APPS_ZONE"
        verify_tls_pair_and_san \
            "${service_proxy_tls_dir}/custom.fullchain.pem" \
            "${service_proxy_tls_dir}/custom.privkey.pem" \
            "${service_proxy_custom_domain}" \
            "SERVICE_PROXY_CUSTOM_DOMAIN"
        ;;
    *)
        printf 'nginx startup: invalid GATEWAY_SERVICE_PROXY_ENABLED\n' >&2
        exit 64
        ;;
esac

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

sp_locations="${tenon_config_directory}/service-proxy-locations.conf"
sp_servers="${tenon_config_directory}/service-proxy-servers.conf"
sp_locations_bak="${sp_locations}.prev"
sp_servers_bak="${sp_servers}.prev"
[ -f "$sp_locations" ] && cp -f "$sp_locations" "$sp_locations_bak" || true
[ -f "$sp_servers" ] && cp -f "$sp_servers" "$sp_servers_bak" || true

if [ "$service_proxy_enabled" = "1" ]; then
    if [ ! -r "$service_proxy_template" ]; then
        printf 'nginx startup: service-proxy template is not readable\n' >&2
        exit 64
    fi
    upstream_lines=""
    old_ifs="$IFS"
    IFS=','
    for ep in $service_proxy_upstreams; do
        clean_ep=$(printf '%s' "$ep" | tr -d ' \t\r\n')
        if [ -z "$clean_ep" ]; then
            continue
        fi
        if ! printf '%s\n' "$clean_ep" | grep -Eq '^[A-Za-z0-9._-]+:[0-9]{1,5}$'; then
            printf 'nginx startup: invalid SERVICE_PROXY_UPSTREAMS entry %s\n' "$clean_ep" >&2
            exit 64
        fi
        upstream_lines="${upstream_lines}        server ${clean_ep} resolve max_fails=1 fail_timeout=3s;\n"
    done
    IFS="$old_ifs"
    if [ -z "$upstream_lines" ]; then
        printf 'nginx startup: SERVICE_PROXY_UPSTREAMS cannot be empty\n' >&2
        exit 64
    fi

    {
        printf 'location ^~ %s/ {\n' "$service_proxy_path_prefix"
        printf '        proxy_pass http://plugin_service_gateway;\n'
        printf '        proxy_http_version 1.1;\n'
        printf '        proxy_next_upstream off;\n'
        printf '        proxy_request_buffering off;\n'
        printf '        proxy_buffering off;\n'
        printf '        client_max_body_size 0;\n'
        printf '        proxy_connect_timeout 5s;\n'
        printf '        proxy_read_timeout 3600s;\n'
        printf '        proxy_send_timeout 3600s;\n'
        printf '        proxy_set_header Upgrade $http_upgrade;\n'
        printf '        proxy_set_header Connection $tenon_connection_upgrade;\n'
        printf '        proxy_set_header Host $host;\n'
        printf '        proxy_set_header X-Forwarded-Host $host;\n'
        printf '        proxy_set_header X-Forwarded-Proto $scheme;\n'
        printf '        proxy_set_header X-Real-IP $remote_addr;\n'
        printf '        proxy_set_header X-Forwarded-For $remote_addr;\n'
        printf '        proxy_set_header Forwarded "";\n'
        printf '        proxy_set_header X-SM-Trusted-Ingress-Token "";\n'
        printf '        proxy_set_header X-SM-Trusted-Ingress-Verified "";\n'
        printf '        proxy_set_header X-Tenon-Gateway-Secret "";\n'
        printf '        proxy_set_header X-Tenon-Verified-Gateway-Id "";\n'
        printf '        proxy_set_header X-Tenon-Gateway-Id "";\n'
        printf '}\n'
    } > "${sp_locations}.tmp"

    awk -v upstreams="$upstream_lines" '
        $0 == "__SERVICE_PROXY_UPSTREAM_SERVERS__" { printf "%s", upstreams; next }
        { print }
    ' "$service_proxy_template" | sed \
        -e "s|__SERVICE_PROXY_APPS_ZONE__|$service_proxy_apps_zone|g" \
        -e "s|__SERVICE_PROXY_CUSTOM_DOMAIN__|$service_proxy_custom_domain|g" \
        -e "s|__SERVICE_PROXY_WILDCARD_CERT__|${service_proxy_tls_dir}/wildcard.fullchain.pem|g" \
        -e "s|__SERVICE_PROXY_WILDCARD_KEY__|${service_proxy_tls_dir}/wildcard.privkey.pem|g" \
        -e "s|__SERVICE_PROXY_CUSTOM_CERT__|${service_proxy_tls_dir}/custom.fullchain.pem|g" \
        -e "s|__SERVICE_PROXY_CUSTOM_KEY__|${service_proxy_tls_dir}/custom.privkey.pem|g" \
        > "${sp_servers}.tmp"

    chmod 644 "${sp_locations}.tmp" "${sp_servers}.tmp"
    mv -f "${sp_locations}.tmp" "$sp_locations"
    mv -f "${sp_servers}.tmp" "$sp_servers"

    if ! command -v nginx >/dev/null 2>&1 || ! nginx -t >/dev/null 2>&1; then
        [ -f "$sp_locations_bak" ] && mv -f "$sp_locations_bak" "$sp_locations" || rm -f "$sp_locations"
        [ -f "$sp_servers_bak" ] && mv -f "$sp_servers_bak" "$sp_servers" || rm -f "$sp_servers"
        printf 'nginx startup: candidate service-proxy config failed nginx -t; rolled back\n' >&2
        exit 64
    fi
else
    printf '%s\n' '# Plugin service proxy disabled by default (GATEWAY_SERVICE_PROXY_ENABLED=0).' > "${sp_locations}.tmp"
    printf '%s\n' '# Plugin service proxy servers disabled by default (GATEWAY_SERVICE_PROXY_ENABLED=0).' > "${sp_servers}.tmp"
    chmod 644 "${sp_locations}.tmp" "${sp_servers}.tmp"
    mv -f "${sp_locations}.tmp" "$sp_locations"
    mv -f "${sp_servers}.tmp" "$sp_servers"
fi
rm -f "$sp_locations_bak" "$sp_servers_bak"

exec "$@"
