FROM golang:1.23-bookworm AS builder
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/v2-dojo ./main.go

FROM debian:bookworm-slim
RUN groupadd -g 10001 dojo && \
    useradd -u 10001 -g 10001 -s /usr/sbin/nologin -M dojo
COPY --from=builder /out/v2-dojo /app/v2-dojo
USER 10001:10001
EXPOSE 3003
ENTRYPOINT ["/app/v2-dojo"]
