FROM golang:1.23-alpine AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY go.mod ./
COPY . .
RUN go mod tidy && CGO_ENABLED=1 GOOS=linux go build -ldflags="-s -w" -o /apns-relay ./cmd/relay

# --- Runtime ---
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /apns-relay /usr/local/bin/apns-relay

USER nobody
EXPOSE 8443

ENTRYPOINT ["apns-relay"]
