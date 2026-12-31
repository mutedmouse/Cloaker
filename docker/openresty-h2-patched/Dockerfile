# Cloaker: drop-in replacement for openresty/openresty:alpine with one
# source-level patch applied -- HTTP/2 SETTINGS-frame parameter order and
# MAX_FRAME_SIZE value, plus the initial connection-level WINDOW_UPDATE
# amount, randomized per-connection instead of being hardcoded constants.
# See ngx_http_v2-fingerprint-randomize.patch for why: neither nginx nor
# OpenResty expose any config directive that reaches this (confirmed via
# OpenResty's own installed http2_* module docs -- every directive that
# exists is about timeouts/limits, none touch frame-level shape), the
# same category of gap as JA4T's TCP-stack fingerprint, but with no
# NFQUEUE-style workaround available since HTTP/2 framing happens inside
# the TLS-encrypted layer.
#
# This Dockerfile is derived directly from the official
# https://github.com/openresty/docker-openresty alpine/Dockerfile (same
# RESTY_VERSION/RESTY_OPENSSL_VERSION/RESTY_PCRE_VERSION/RESTY_CONFIG_OPTIONS
# as that repo's master branch, matched against this project's actual
# running openresty/openresty:alpine image via `openresty -V`) -- the
# only functional change from stock is applying the patch below to the
# bundled nginx core before `./configure`/`make`. Everything else
# (dependency versions, build flags, runtime deps) is kept identical on
# purpose, so this isn't a parallel nginx build to maintain, just the
# same one with one isolated patch.

ARG RESTY_IMAGE_BASE="alpine"
ARG RESTY_IMAGE_TAG="3.25.0"

FROM ${RESTY_IMAGE_BASE}:${RESTY_IMAGE_TAG}

ARG RESTY_VERSION="1.31.9.1"
ARG RESTY_OPENSSL_VERSION="3.5.10"
ARG RESTY_OPENSSL_PATCH_VERSION="3.5.5"
ARG RESTY_OPENSSL_URL_BASE="https://github.com/openssl/openssl/releases/download/openssl-${RESTY_OPENSSL_VERSION}"
ARG RESTY_OPENSSL_BUILD_OPTIONS="enable-camellia enable-seed enable-rfc3779 enable-cms enable-md2 enable-rc5 \
        enable-weak-ssl-ciphers enable-ssl3 enable-ssl3-method enable-md2 enable-ktls enable-fips \
        "
ARG RESTY_PCRE_VERSION="10.49"
ARG RESTY_PCRE_SHA256="929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae"
ARG RESTY_PCRE_BUILD_OPTIONS="--enable-jit --enable-pcre2grep-jit --disable-bsr-anycrlf --disable-coverage --disable-ebcdic --disable-fuzz-support \
    --disable-jit-sealloc --disable-never-backslash-C --enable-newline-is-lf --enable-pcre2-8 --enable-pcre2-16 --enable-pcre2-32 \
    --enable-pcre2grep-callout --enable-pcre2grep-callout-fork --disable-pcre2grep-libbz2 --disable-pcre2grep-libz --disable-pcre2test-libedit \
    --enable-percent-zt --disable-rebuild-chartables --enable-shared --disable-static --disable-silent-rules --enable-unicode --disable-valgrind \
    "
ARG RESTY_J="2"
ARG RESTY_CONFIG_OPTIONS="\
    --with-compat \
    --without-http_rds_json_module \
    --without-http_rds_csv_module \
    --without-lua_rds_parser \
    --without-mail_pop3_module \
    --without-mail_imap_module \
    --without-mail_smtp_module \
    --with-http_addition_module \
    --with-http_auth_request_module \
    --with-http_dav_module \
    --with-http_flv_module \
    --with-http_geoip_module=dynamic \
    --with-http_gunzip_module \
    --with-http_gzip_static_module \
    --with-http_image_filter_module=dynamic \
    --with-http_mp4_module \
    --with-http_random_index_module \
    --with-http_realip_module \
    --with-http_secure_link_module \
    --with-http_slice_module \
    --with-http_ssl_module \
    --with-http_stub_status_module \
    --with-http_sub_module \
    --with-http_v2_module \
    --with-http_v3_module \
    --with-http_xslt_module=dynamic \
    --with-ipv6 \
    --with-mail \
    --with-mail_ssl_module \
    --with-md5-asm \
    --with-sha1-asm \
    --with-stream \
    --with-stream_ssl_module \
    --with-stream_ssl_preread_module \
    --with-threads \
    "
ARG RESTY_LUAJIT_OPTIONS="--with-luajit-xcflags='-DLUAJIT_NUMMODE=2 -DLUAJIT_ENABLE_LUA52COMPAT'"
ARG RESTY_PCRE_OPTIONS="--with-pcre-jit"
ARG _RESTY_CONFIG_DEPS="--with-pcre \
    --with-cc-opt='-DNGX_LUA_ABORT_AT_PANIC -I/usr/local/openresty/pcre2/include -I/usr/local/openresty/openssl3/include' \
    --with-ld-opt='-L/usr/local/openresty/pcre2/lib -L/usr/local/openresty/openssl3/lib -Wl,-rpath,/usr/local/openresty/pcre2/lib:/usr/local/openresty/openssl3/lib' \
    "

COPY ngx_http_v2-fingerprint-randomize.patch /tmp/ngx_http_v2-fingerprint-randomize.patch

# BUILD_HTTP_PROXY is empty by default (plain direct connections, as in
# any normal CI/production build with real internet access). Only this
# dev sandbox needs it set -- its outbound network goes through a local
# per-session proxy that binds the host's own loopback, unreachable from
# a container's normal bridge network, hence also `network: host` on
# this service's build in docker-compose.yml. ARG (not ENV) so this
# never leaks into the final running container's own environment.
ARG BUILD_HTTP_PROXY=""

# Always present (committed as an empty placeholder, gitignored after
# that so a real local run can fill it in without it ever being
# committed back) -- the proxy above re-terminates TLS, so anything
# fetched through it needs this CA trusted too. A normal build with
# BUILD_HTTP_PROXY unset never touches it.
COPY sandbox-ca-bundle.crt /tmp/sandbox-ca-bundle.crt

RUN if [ -n "$BUILD_HTTP_PROXY" ]; then \
        export https_proxy="$BUILD_HTTP_PROXY" http_proxy="$BUILD_HTTP_PROXY"; \
        cat /tmp/sandbox-ca-bundle.crt >> /etc/ssl/certs/ca-certificates.crt; \
        export CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt; \
    fi \
    && apk add --no-cache --virtual .build-deps \
        build-base binutils coreutils curl gd-dev geoip-dev libxslt-dev \
        linux-headers make perl-dev readline-dev zlib-dev patch \
    && apk add --no-cache gd geoip libgcc libxslt tzdata zlib \
    && apk add --no-cache --upgrade ca-certificates-bundle \
    && cd /tmp \
    && curl -fSL "${RESTY_OPENSSL_URL_BASE}/openssl-${RESTY_OPENSSL_VERSION}.tar.gz" -o openssl-${RESTY_OPENSSL_VERSION}.tar.gz \
    && tar xzf openssl-${RESTY_OPENSSL_VERSION}.tar.gz \
    && cd openssl-${RESTY_OPENSSL_VERSION} \
    && echo 'patching OpenSSL 3.x for OpenResty' \
    && curl -s https://raw.githubusercontent.com/openresty/openresty/master/patches/openssl-${RESTY_OPENSSL_PATCH_VERSION}-sess_set_get_cb_yield.patch | patch -p1 \
    && ./config shared zlib -g \
        --prefix=/usr/local/openresty/openssl3 --libdir=lib \
        -Wl,-rpath,/usr/local/openresty/openssl3/lib \
        ${RESTY_OPENSSL_BUILD_OPTIONS} \
    && make -j${RESTY_J} \
    && make -j${RESTY_J} install_sw \
    && cd /tmp \
    && curl -fSL "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${RESTY_PCRE_VERSION}/pcre2-${RESTY_PCRE_VERSION}.tar.gz" -o pcre2-${RESTY_PCRE_VERSION}.tar.gz \
    && echo "${RESTY_PCRE_SHA256}  pcre2-${RESTY_PCRE_VERSION}.tar.gz" | sha256sum -c \
    && tar xzf pcre2-${RESTY_PCRE_VERSION}.tar.gz \
    && cd /tmp/pcre2-${RESTY_PCRE_VERSION} \
    && CFLAGS="-g -O3" ./configure \
        --prefix=/usr/local/openresty/pcre2 --libdir=/usr/local/openresty/pcre2/lib \
        ${RESTY_PCRE_BUILD_OPTIONS} \
    && CFLAGS="-g -O3" make -j${RESTY_J} \
    && CFLAGS="-g -O3" make -j${RESTY_J} install \
    && cd /tmp \
    && curl -fSL https://openresty.org/download/openresty-${RESTY_VERSION}.tar.gz -o openresty-${RESTY_VERSION}.tar.gz \
    && tar xzf openresty-${RESTY_VERSION}.tar.gz \
    && cd /tmp/openresty-${RESTY_VERSION} \
    && patch -p1 < /tmp/ngx_http_v2-fingerprint-randomize.patch \
    && eval ./configure -j${RESTY_J} ${_RESTY_CONFIG_DEPS} ${RESTY_CONFIG_OPTIONS} ${RESTY_LUAJIT_OPTIONS} ${RESTY_PCRE_OPTIONS} \
    && make -j${RESTY_J} \
    && make -j${RESTY_J} install \
    && cd /tmp \
    && rm -rf \
        openssl-${RESTY_OPENSSL_VERSION}.tar.gz openssl-${RESTY_OPENSSL_VERSION} \
        pcre2-${RESTY_PCRE_VERSION}.tar.gz pcre2-${RESTY_PCRE_VERSION} \
        openresty-${RESTY_VERSION}.tar.gz openresty-${RESTY_VERSION} \
    && apk del .build-deps \
    && mkdir -p /var/run/openresty \
    && ln -sf /dev/stdout /usr/local/openresty/nginx/logs/access.log \
    && ln -sf /dev/stderr /usr/local/openresty/nginx/logs/error.log

ENV PATH=$PATH:/usr/local/openresty/luajit/bin:/usr/local/openresty/nginx/sbin:/usr/local/openresty/bin

CMD ["/usr/local/openresty/bin/openresty", "-g", "daemon off;"]

STOPSIGNAL SIGQUIT
