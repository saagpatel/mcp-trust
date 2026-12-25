# One examined npm server, from its lock file, without install scripts.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
WORKDIR /exam
COPY package.json ./
COPY npm-lock.json package-lock.json
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund \
    && npm cache clean --force
ARG PACKAGE
ARG START
RUN test -n "$PACKAGE" && test -n "$START" \
    && printf '#!/bin/sh\nexec /exam/node_modules/.bin/%s\n' "$START" > start && chmod 755 start
LABEL correctness.package=$PACKAGE
ENTRYPOINT ["/exam/start"]
