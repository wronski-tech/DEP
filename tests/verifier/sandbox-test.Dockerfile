# Small stand-in for the sandbox image in tests: git and busybox tools only.
FROM alpine:3.22
RUN apk add --no-cache git && adduser -D -u 10001 -g 10001 sandbox
