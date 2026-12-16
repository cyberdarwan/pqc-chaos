FROM golang:1.24.3-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY lab/middlebox/ ./lab/middlebox/
RUN CGO_ENABLED=0 go build -o /out/middlebox ./lab/middlebox

FROM alpine:3.21
COPY --from=build /out/middlebox /usr/local/bin/middlebox
ENTRYPOINT ["/usr/local/bin/middlebox"]
