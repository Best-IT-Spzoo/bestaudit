# BestAudit – usługa odbioru wyników. Obraz: sam statyczny plik wykonywalny + certyfikaty CA, bez powłoki.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /odbior .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /odbior /odbior
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/odbior"]
