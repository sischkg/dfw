# Build Unbound 1.26.3 from source on the latest Alpine, then run it on a clean
# Alpine runtime image. The ./configure flags mirror Alpine's own unbound
# package (sysconfdir=/etc, run as the "unbound" user, no chroot/pidfile) so the
# existing unbound.conf keeps working unchanged.
FROM alpine:3.25 AS build
ARG UNBOUND_VERSION=1.26.3
ARG UNBOUND_SHA256=9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04
RUN apk add --no-cache \
        build-base openssl-dev expat-dev libevent-dev linux-headers \
        ca-certificates wget
WORKDIR /src
RUN wget -O unbound.tar.gz \
        "https://nlnetlabs.nl/downloads/unbound/unbound-${UNBOUND_VERSION}.tar.gz" \
    && echo "${UNBOUND_SHA256}  unbound.tar.gz" | sha256sum -c - \
    && tar xzf unbound.tar.gz \
    && cd "unbound-${UNBOUND_VERSION}" \
    && ./configure \
        --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
        --with-username=unbound --with-run-dir= --with-pidfile= \
        --with-rootkey-file=/usr/share/dnssec-root/trusted-key.key \
        --with-libevent --with-pthreads \
        --disable-static --disable-rpath \
    && make -j"$(nproc)" \
    && make install DESTDIR=/stage

FROM alpine:3.25
RUN apk add --no-cache libevent expat libcrypto3 libssl3 \
    && addgroup -S unbound \
    && adduser -S -G unbound -H -s /sbin/nologin unbound
COPY --from=build /stage/ /
COPY unbound.conf /etc/unbound/unbound.conf
EXPOSE 53/udp 53/tcp
# -d: stay in foreground; -p: do not fork; -v for a little logging.
CMD ["unbound", "-d", "-p", "-c", "/etc/unbound/unbound.conf"]
