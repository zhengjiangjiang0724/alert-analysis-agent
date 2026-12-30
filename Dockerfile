# Stage 1: Build the Go binary
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /app

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the binary with ldflags for the target platform
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -buildvcs=false \
    -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE} -s -w" \
    -o /app/bin/alert-agent \
    ./cmd/...

# Stage 2: Minimal runtime image
FROM alpine:3.23

# Install ca-certificates for HTTPS requests and tzdata for timezone handling
RUN apk --no-cache add ca-certificates tzdata

# Create non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/bin/alert-agent /app/alert-agent

# Copy example config, runbooks, and V2 RAG default datasets
COPY --from=builder /app/config.example.yaml /app/config.example.yaml
COPY --from=builder /app/runbooks/ /app/runbooks/
COPY --from=builder /app/historical-alerts/ /app/historical-alerts/
COPY --from=builder /app/incident-cases/ /app/incident-cases/

# Set ownership
RUN chown -R appuser:appgroup /app

# Switch to non-root user
USER appuser

# Expose the service port
EXPOSE 8080

# Healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Entry point
ENTRYPOINT ["/app/alert-agent"]
CMD ["serve"]
