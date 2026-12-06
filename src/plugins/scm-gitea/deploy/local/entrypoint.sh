#!/bin/sh
set -eu
umask 077

local_nginx_arguments=$(nginx -V 2>&1)
local_nginx_config=/run/scm-local-nginx.conf
case " $local_nginx_arguments " in
    *' --with-stream=dynamic '*)
        if [ ! -f /usr/lib/nginx/modules/ngx_stream_module.so ]; then
            printf '%s\n' 'local ingress: stream module is unavailable' >&2
            exit 64
        fi
        printf '%s\n' 'load_module /usr/lib/nginx/modules/ngx_stream_module.so;' > "$local_nginx_config"
        ;;
    *' --with-stream '*)
        : > "$local_nginx_config"
        ;;
    *)
        printf '%s\n' 'local ingress: stream support is required' >&2
        exit 64
        ;;
esac
printf '%s\n' 'include /etc/nginx/nginx.conf;' >> "$local_nginx_config"
if [ "${1:-}" = nginx ]; then
    shift
fi
if [ "$#" -eq 0 ]; then
    set -- -g 'daemon off;'
fi
exec nginx -c "$local_nginx_config" "$@"
