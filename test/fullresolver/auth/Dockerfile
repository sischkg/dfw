# Build the DFW authoritative server (the unsigned loadzone example) from the
# repository and run it on 0.0.0.0:53. The build context is the repo root
# (see docker-compose.yaml), so the whole module is available.
FROM golang:1.27 AS build
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0
RUN go build -o /dfw-auth ./examples/loadzone

FROM gcr.io/distroless/static-debian12
COPY --from=build /dfw-auth /dfw-auth
EXPOSE 53/udp 53/tcp
# -listen on all interfaces inside the container. The bundled example.com zone
# (examples/loadzone/example.com.zone) is embedded in the binary.
ENTRYPOINT ["/dfw-auth", "-listen", "0.0.0.0:53"]
