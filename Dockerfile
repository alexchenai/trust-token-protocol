FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY go.mod .
RUN go mod download || true
COPY main.go .
RUN go mod tidy && go build -o trust-token-landing main.go

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/
COPY --from=builder /app/trust-token-landing .
EXPOSE 8080
ENV PORT=8080
CMD ["./trust-token-landing"]
