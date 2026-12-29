# cozyplane-dns image. The build context is the repository root: the plugin uses the main module.
#   docker build -f dns/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.26@sha256:f96cc555eb8db430159a3aa6797cd5bae561945b7b0fe7d0e284c63a3b291609 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY dns/go.mod dns/go.sum ./dns/
RUN cd dns && go mod download
COPY . .
ARG TARGETARCH
RUN cd dns && CGO_ENABLED=0 GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -o /out/cozyplane-dns .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/cozyplane-dns /usr/bin/cozyplane-dns
COPY dns/Corefile /etc/cozyplane-dns/Corefile
ENTRYPOINT ["/usr/bin/cozyplane-dns", "-conf", "/etc/cozyplane-dns/Corefile"]
