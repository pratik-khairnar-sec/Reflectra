# syntax=docker/dockerfile:1.7
FROM python:3.12-slim

ARG VERSION=8.0.0

LABEL org.opencontainers.image.title="Reflectra" \
      org.opencontainers.image.description="Context-Aware XSS Scanner with ScopeGuard, Audit Logs & Enterprise Exporters" \
      org.opencontainers.image.url="https://github.com/pratik-khairnar-sec/Reflectra" \
      org.opencontainers.image.source="https://github.com/pratik-khairnar-sec/Reflectra" \
      org.opencontainers.image.documentation="https://pratik-khairnar-sec.github.io/Reflectra/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Pratik Sanjay Khairnar (@pratikkhairnarsec)" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml setup.py MANIFEST.in requirements.txt LICENSE LEGAL_NOTICE.md README.md ./
COPY reflectra.py ./
COPY reflectra/ ./reflectra/
COPY payloads/ ./payloads/

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin reflectra \
    && mkdir -p /work \
    && chown -R reflectra:reflectra /work

USER reflectra
WORKDIR /work

ENTRYPOINT ["reflectra"]
CMD ["--help"]
