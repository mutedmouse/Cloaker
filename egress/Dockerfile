FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY . .
# Vendored (vendor/ is committed): the build needs no network access and
# can't drift from what was actually reviewed/committed.
RUN CGO_ENABLED=0 go build -mod=vendor -o /out/egress-gateway .

FROM alpine:3.20

# Copied from the builder stage rather than `apk add ca-certificates`:
# the Go base image already ships a current CA bundle, and this avoids a
# second package-index fetch (some restricted or offline build environments
# don't allow reaching Alpine's own package mirror) just for one file.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/egress-gateway /usr/local/bin/egress-gateway

ENTRYPOINT ["/usr/local/bin/egress-gateway"]
