FROM debian:bookworm-slim
# Install PowerDNS Recursor from the official PowerDNS repository
# (https://repo.powerdns.com/) rather than the older distro package, pinned to
# the current stable 5.4 release train for Debian bookworm.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && install -d /etc/apt/keyrings \
    && curl -fsSL https://repo.powerdns.com/FD380FBB-pub.asc \
        -o /etc/apt/keyrings/rec-54-pub.asc \
    && echo "deb [signed-by=/etc/apt/keyrings/rec-54-pub.asc] https://repo.powerdns.com/debian bookworm-rec-54 main" \
        > /etc/apt/sources.list.d/pdns.list \
    && printf 'Package: pdns-*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n' \
        > /etc/apt/preferences.d/rec-54 \
    && apt-get update \
    && apt-get install -y --no-install-recommends pdns-recursor \
    && rm -rf /var/lib/apt/lists/* \
    # The recursor needs its control-socket directory to exist at startup; the
    # package would normally have systemd-tmpfiles create it, but there is no
    # systemd in the container, so create it in the image.
    && mkdir -p /var/run/pdns-recursor
COPY recursor.yml /etc/powerdns/recursor.yml
EXPOSE 53/udp 53/tcp
CMD ["/usr/sbin/pdns_recursor", "--config-dir=/etc/powerdns", "--daemon=no"]
