FROM alpine:3.20
RUN apk add --no-cache unbound && mkdir -p /etc/unbound
COPY unbound.conf /etc/unbound/unbound.conf
EXPOSE 53/udp 53/tcp
# -d: stay in foreground; -p: do not fork; -v for a little logging.
CMD ["unbound", "-d", "-p", "-c", "/etc/unbound/unbound.conf"]
