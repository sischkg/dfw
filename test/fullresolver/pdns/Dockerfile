FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends pdns-recursor \
    && rm -rf /var/lib/apt/lists/* \
    # The recursor needs its control-socket directory to exist at startup; the
    # Debian package would normally have systemd-tmpfiles create it, but there
    # is no systemd in the container, so create it in the image.
    && mkdir -p /var/run/pdns-recursor
COPY recursor.conf /etc/powerdns/recursor.conf
EXPOSE 53/udp 53/tcp
CMD ["/usr/sbin/pdns_recursor", "--config-dir=/etc/powerdns", "--daemon=no"]
