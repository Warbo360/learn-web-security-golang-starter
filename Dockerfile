# Stage 1 - Build Stage
FROM golang:1.27.0-alpine AS build
WORKDIR /src

# Cache dependencies before copy rest of source code

COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Compile binaries

RUN CGO_ENABLED=0 go build -trimpath -o /out/bearly-secure ./cmd/server
RUN CGO_ENABLED=0 go build -trimpath -o /out/bearly-attacker-lab ./cmd/attackerlab

# Stage 2 - Runtime Stage

FROM alpine:3.22

# Install CA certs

RUN apk add --no-cache ca-certificates

# Create unprivileged user and group

RUN addgroup -S bearly && adduser -S -G bearly bearly
WORKDIR /app

# Copy binaries from build stage into app/

COPY --from=build /out/bearly-secure ./bearly-secure
COPY --from=build /out/bearly-attacker-lab ./bearly-attacker-lab

# Copy runtime assets

COPY --from=build /src/attacker-lab/ ./attacker-lab/
COPY --from=build /src/web/ ./web/
COPY --from=build /src/data/uploads/mystery-shack-tax-exemption.pdf ./data/uploads/mystery-shack-tax-exemption.pdf

# Ensure bearly owns app/data

RUN chown -R bearly:bearly /app/data

USER bearly

CMD ["./bearly-secure"]
