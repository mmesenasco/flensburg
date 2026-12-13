# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.13-slim
LABEL org.opencontainers.image.title="flensburg" \
      org.opencontainers.image.description="Sensor for Internet background noise" \
      org.opencontainers.image.source="https://github.com/mmesenasco/flensburg" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl \
    && mkdir -p /var/lib/flensburg && chmod 700 /var/lib/flensburg
# flensburg runs as root inside the container, but with every capability dropped except NET_RAW and
# NET_BIND_SERVICE (see compose.example.yaml). Docker does not give added capabilities to a
# non-root user, and file capabilities do not work together with no-new-privileges. Without
# CAP_DAC_OVERRIDE, CAP_CHOWN or CAP_FOWNER this root cannot read or change files it does not own.
ENTRYPOINT ["flensburg"]
CMD ["run", "/etc/flensburg/flensburg.yaml"]
