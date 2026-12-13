# syntax=docker/dockerfile:1
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.13-slim
LABEL org.opencontainers.image.title="metox" \
      org.opencontainers.image.description="Sensor for Internet background noise" \
      org.opencontainers.image.source="https://github.com/mmesenasco/metox" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin metox \
    && mkdir -p /var/lib/metox && chown metox:metox /var/lib/metox
USER 10001:10001
ENTRYPOINT ["metox"]
CMD ["check-config", "/etc/metox/metox.yaml"]
