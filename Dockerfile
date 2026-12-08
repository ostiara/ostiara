# Build. Base images are pinned by digest; Dependabot proposes updates.
FROM golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -tags buckets -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /ostiara ./cmd/ostiara

# Run: static binary on distroless, as numeric nonroot user (needed for runAsNonRoot)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /ostiara /ostiara
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/ostiara", "broker"]
