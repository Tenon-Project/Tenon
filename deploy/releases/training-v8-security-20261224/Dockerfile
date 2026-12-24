ARG BASE=tenon-nas/panel:training-v8-unified-20261224
FROM ${BASE}
RUN --mount=type=bind,source=debs,target=/tenon-security-debs,ro set -eux; \
    cd /tenon-security-debs; sha256sum -c SHA256SUMS; \
    apt-get -s -V --no-install-recommends install /tenon-security-debs/*.deb; \
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install /tenon-security-debs/*.deb; \
    dpkg --audit; \
    test "$(dpkg-query -W -f='${Version}' openssh-client)" = '1:10.6p2-1~bpo13+1'; \
    test "$(dpkg-query -W -f='${Version}' openssh-common)" = '1:10.6p2-1~bpo13+1'; \
    test "$(dpkg-query -W -f='${Version}' libc6)" = '2.41-12+deb13u6'; \
    test "$(dpkg-query -W -f='${Version}' libc-bin)" = '2.41-12+deb13u6'; \
    test "$(dpkg-query -W -f='${Version}' libzstd1)" = '1.5.7+dfsg-1+deb13u1'; \
    test "$(dpkg-query -W -f='${Version}' login.defs)" = '1:4.17.5-0+deb13u1'; \
    test "$(dpkg-query -W -f='${Version}' passwd)" = '1:4.17.5-0+deb13u1'; \
    test "$(dpkg-query -W -f='${Version}' systemd-standalone-sysusers)" = '257.13-1~deb13u1'; \
    ! dpkg-query -W -f='${db:Status-Abbrev}' systemd 2>/dev/null | grep -q '^ii'; \
    /usr/bin/ssh -V; /usr/bin/git --version; /usr/bin/git-lfs version; \
    apt-get clean; rm -rf /var/lib/apt/lists/*
COPY python/setuptools-84.1.0-py3-none-any.whl /tmp/setuptools-84.1.0-py3-none-any.whl
RUN printf '%s\n' '5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9  /tmp/setuptools-84.1.0-py3-none-any.whl' | sha256sum -c - \
 && python -m pip install --no-cache-dir --no-index --no-deps /tmp/setuptools-84.1.0-py3-none-any.whl \
 && rm /tmp/setuptools-84.1.0-py3-none-any.whl \
 && python -m pip check \
 && python -c 'import pathlib,site,importlib.metadata; p=pathlib.Path(site.getsitepackages()[0]); assert importlib.metadata.version("setuptools")=="84.1.0"; assert (p/"setuptools/_vendor/jaraco_context-6.1.0.dist-info/METADATA").is_file(); assert (p/"setuptools/_vendor/wheel-0.46.3.dist-info/METADATA").is_file(); assert not (p/"setuptools/_vendor/jaraco.context-5.3.0.dist-info").exists(); assert not (p/"setuptools/_vendor/wheel-0.45.1.dist-info").exists()'
COPY --chown=0:0 --chmod=755 sftpgo/sftpgo /usr/local/bin/sftpgo
RUN printf '%s\n' '747910e48bb5ac2ada693c32857486cc3d31c2286a1200e207784a69d8d2d77e  /usr/local/bin/sftpgo' | sha256sum -c - \
 && /usr/local/bin/sftpgo --version | grep -F 'SFTPGo 2.7.6-62ae9ba3' \
 && ldd /usr/local/bin/sftpgo | tee /tmp/tenon-sftpgo-ldd.txt \
 && ! grep -q 'not found' /tmp/tenon-sftpgo-ldd.txt \
 && rm /tmp/tenon-sftpgo-ldd.txt
