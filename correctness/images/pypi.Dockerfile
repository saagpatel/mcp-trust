# One examined PyPI server, from hashed wheels only, so nothing is built or run.
FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
WORKDIR /exam
COPY requirements.txt ./
RUN pip install --no-cache-dir --no-deps --only-binary :all: --require-hashes -r requirements.txt
ARG PACKAGE
ARG START
RUN test -n "$PACKAGE" && test -n "$START" \
    && printf '#!/bin/sh\nexec %s\n' "$START" > start && chmod 755 start
LABEL correctness.package=$PACKAGE
ENTRYPOINT ["/exam/start"]
