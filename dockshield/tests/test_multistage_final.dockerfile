FROM alpine:3.14 AS builder
USER nonroot

FROM alpine:3.14 AS final
ENV AWS_SECRET=AKIA123
USER nonroot
