FROM alpine:3.14 AS builder
ENV AWS_SECRET=AKIA123
USER nonroot

FROM alpine:3.14 AS final
USER nonroot
