# syntax=docker/dockerfile:1
# OpenCanary (BSD-3-Clause, https://github.com/thinkst/opencanary) as a separate container.
# flensburg generates its configuration (flensburg opencanary-config) and reads its log file; this
# container has no network output of its own.
ARG PYTHON=3.13

FROM python:${PYTHON} AS build
ARG OPENCANARY_VERSION=0.9.10
RUN pip wheel --no-cache-dir --wheel-dir /wheels "opencanary==${OPENCANARY_VERSION}"

FROM python:${PYTHON}-slim
LABEL org.opencontainers.image.title="flensburg-opencanary" \
      org.opencontainers.image.description="OpenCanary decoys for the flensburg sensor" \
      org.opencontainers.image.source="https://github.com/mmesenasco/flensburg" \
      org.opencontainers.image.licenses="BSD-3-Clause"
COPY --from=build /wheels /wheels
COPY patch.py /tmp/patch.py
RUN pip install --no-cache-dir --no-index --find-links /wheels opencanary && rm -rf /wheels \
    && python /tmp/patch.py && rm /tmp/patch.py \
    && mkdir -p /var/log/opencanary /etc/opencanaryd && chmod 700 /var/log/opencanary
# Twisted writes nothing to the working directory with --pidfile=, but keep it on a tmpfs.
WORKDIR /tmp
ENTRYPOINT ["twistd", "-noy", "/usr/local/bin/opencanary.tac", "--pidfile="]
