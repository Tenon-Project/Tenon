#!/bin/sh
# aarch64 精简部署的 nginx 启动脚本。
#
# 作用：按证书状态生成 80/443 站点配置；未提供可用证书时生成自签证书。
# 必须启用 HTTPS：登录密码走 WebCrypto RSA-OAEP，浏览器只在安全上下文
# （HTTPS 或 localhost）暴露 crypto.subtle，纯 HTTP + 内网 IP 会让登录失败。
set -eu

tls_directory=/etc/nginx/tenon/tls
certificate="$tls_directory/fullchain.pem"
private_key="$tls_directory/privkey.pem"
template=/opt/tenon/default.conf.template
target=/etc/nginx/conf.d/default.conf
fragment_directory=/etc/nginx/tenon/fragments

tls_hostname=${TLS_HOSTNAME:-localhost}
tls_ip=${TLS_IP:-127.0.0.1}
self_signed=${TLS_SELF_SIGNED:-true}

validate_hostname() {
    value="$1"
    case "$value" in
        ''|.*|*..*|*[!A-Za-z0-9.-]*|*-|-*|*.-*|*-.*)
            printf 'nginx startup: invalid TLS_HOSTNAME: %s\n' "$value" >&2
            exit 64
            ;;
    esac
}

validate_ipv4() {
    value="$1"
    printf '%s' "$value" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || return 1
    # 不能只校验形状，999.999.999.999 也能匹配；逐段检查 0-255。
    old_ifs=$IFS
    IFS=.
    for octet in $value; do
        case "$octet" in
            ''|*[!0-9]*) IFS=$old_ifs; return 1 ;;
        esac
        [ "$octet" -le 255 ] || { IFS=$old_ifs; return 1; }
        # 前导零会被部分工具解释成八进制，直接拒绝。
        case "$octet" in
            0|[1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;;
            *) IFS=$old_ifs; return 1 ;;
        esac
    done
    IFS=$old_ifs
    return 0
}

# 配置值会进入 openssl -subj 与 -addext，必须先校验，避免注入额外 CN/SAN。
validate_hostname "$tls_hostname"
if ! validate_ipv4 "$tls_ip"; then
    printf 'nginx startup: invalid TLS_IP: %s\n' "$tls_ip" >&2
    exit 64
fi

# 证书处理：卷里只要存在任何材料，脚本就完全不写、不删、不移动。
#
# 这不是保守，而是把「不可能出错」做成唯一保证。此前若干版本尝试「智能」
# 判断（issuer==subject、stamp 比对、证书指纹绑定），每一版都被证伪：
# 企业 CA、私有 CA 根证书、运维自签、口令保护私钥、分批投放的半套材料、
# fail-closed 回退、并发启动，都会在某些组合下被误判并删除或覆盖运维材料。
# 证书删除不可恢复，因此这里放弃一切自动重签：
#
#   * 空卷 → 生成自签（首次部署便利）；
#   * 有任何材料 → 原样使用，配置改动不会触发重签；
#   * 需要换证书 → 运维自己替换文件，或直接删除文件让脚本重新签发。
#
# 唯一例外是半套材料与不可解析证书：这两种状态下 nginx 一定起不来，脚本只在
# 能保证「材料已备份」时才动文件，且失败时不隐瞒。
generate_self_signed() {
    if [ "$self_signed" != "true" ]; then
        printf 'nginx startup: TLS material is absent and TLS_SELF_SIGNED=false\n' >&2
        printf 'nginx startup: place fullchain.pem and privkey.pem into the TLS volume\n' >&2
        exit 64
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        printf 'nginx startup: openssl is absent from this image; cannot generate a self-signed certificate\n' >&2
        printf 'nginx startup: use an image that ships openssl, or provide fullchain.pem/privkey.pem\n' >&2
        exit 64
    fi
    printf 'nginx startup: generating self-signed certificate for %s (ip %s)\n' "$tls_hostname" "$tls_ip" >&2
    # 在一个私有临时目录里把整套材料生成完，再整体搬入；任何一步失败都不会
    # 在卷里留下半套文件，也不会出现证书与私钥不配对。
    staging_directory=$(mktemp -d "$tls_directory/.staging.XXXXXX")
    if ! openssl ecparam -name secp384r1 -genkey -noout -out "$staging_directory/privkey.pem" >/dev/null 2>&1 \
        || ! openssl req -new -x509 -sha384 \
            -key "$staging_directory/privkey.pem" \
            -out "$staging_directory/fullchain.pem" \
            -days 3650 \
            -subj "/CN=$tls_hostname" \
            -addext "subjectAltName=DNS:$tls_hostname,IP:$tls_ip" \
            >/dev/null 2>&1; then
        echo "Failed to generate ECDSA P-384 self-signed TLS certificate" >&2
        rm -rf "$staging_directory"
        exit 1
    fi
    if ! openssl x509 -noout -in "$staging_directory/fullchain.pem" >/dev/null 2>&1; then
        printf 'nginx startup: failed to generate a self-signed certificate\n' >&2
        rm -rf "$staging_directory"
        exit 64
    fi
    chmod 600 "$staging_directory/privkey.pem"
    mv -f "$staging_directory/fullchain.pem" "$certificate"
    mv -f "$staging_directory/privkey.pem" "$private_key"
    rmdir "$staging_directory" 2>/dev/null || rm -rf "$staging_directory"
}

mkdir -p "$tls_directory" "$fragment_directory"

# 用 `-e` 判定存在性（而不是可读性）：权限问题属于运维可配置项，
# 不应被误判成「材料缺失」而触发重建。
if [ -e "$certificate" ] || [ -e "$private_key" ]; then
    printf 'nginx startup: existing TLS material found, leaving it untouched\n' >&2
    if [ ! -r "$certificate" ] || [ ! -r "$private_key" ]; then
        printf 'nginx startup: warning: TLS material is incomplete or unreadable; nginx may fail to start\n' >&2
        printf 'nginx startup: expected both %s and %s\n' "$certificate" "$private_key" >&2
    fi
else
    generate_self_signed
fi

# 片段写文件后用 awk 插入，避免多行内容进 s/// 时的转义问题。
# 明文入口整体跳转，且跳转目标固定为配置的主机名而不是客户端 Host，
# 避免 server_name _ 造成的开放重定向。
printf '    return 301 https://%s$request_uri;\n' "$tls_hostname" \
    > "$fragment_directory/tls-redirect.conf"

cat > "$fragment_directory/https-server.conf" <<EOF
server {
    listen 443 ssl;
    server_name _;

    ssl_certificate $certificate;
    ssl_certificate_key $private_key;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp384r1;
    ssl_session_cache shared:panel_tls:2m;
    ssl_session_timeout 10m;

    include /etc/nginx/tenon/panel-locations.conf;
}
EOF

sed -e 's|^__TLS_REDIRECT__$|__SLOT_TLS_REDIRECT__|' \
    -e 's|^__HTTPS_SERVER__$|__SLOT_HTTPS_SERVER__|' \
    "$template" > "${target}.stage"

awk -v redirect_file="$fragment_directory/tls-redirect.conf" \
    -v https_file="$fragment_directory/https-server.conf" '
    $0 == "__SLOT_TLS_REDIRECT__" {
        while ((getline line < redirect_file) > 0) print line
        close(redirect_file)
        next
    }
    $0 == "__SLOT_HTTPS_SERVER__" {
        while ((getline line < https_file) > 0) print line
        close(https_file)
        next
    }
    { print }
' "${target}.stage" > "$target"
rm -f "${target}.stage"

trust_dir=/run/tenon-panel-trust
if [ -d "$trust_dir" ]; then
    if [ -r "$certificate" ]; then
        trust_source="$certificate"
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

exec "$@"
