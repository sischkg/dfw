FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends pdns-recursor \
    && rm -rf /var/lib/apt/lists/*
COPY recursor.conf /etc/powerdns/recursor.conf
EXPOSE 53/udp 53/tcp
CMD ["/usr/sbin/pdns_recursor", "--config-dir=/etc/powerdns", "--daemon=no"]
