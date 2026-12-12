FROM alpine:3.20
RUN apk add --no-cache bind-tools
# No ENTRYPOINT: docker compose runs `dig ...` (or `sleep infinity`) against it.
