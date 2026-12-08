# Pinned by digest (python 3.14.10 on Alpine) so Dependabot opens a PR
# whenever the base image is rebuilt with security fixes. Alpine: about half the
# download of the Debian slim image and far fewer OS packages to patch. All
# dependencies ship musllinux wheels, so nothing is compiled.
FROM python:3.14.10-alpine@sha256:9585527f17c3a40b81ccc6ddaedf7c50752e761dab54968009f7a4b634d4cc67

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="misp-attachment-purge" \
      org.opencontainers.image.description="Scheduled job that hard-deletes attachment and malware-sample attributes from MISP via PyMISP" \
      org.opencontainers.image.source="https://github.com/OWNER/misp-attachment-purge" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    HOME=/tmp

WORKDIR /app

COPY requirements.txt .
# pip is not needed at run time: removing it keeps it out of image scans.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pip \
    && addgroup -S -g 10001 purge \
    && adduser -S -D -H -u 10001 -G purge -s /sbin/nologin purge

COPY purge/ purge/
RUN python -m compileall -q purge

USER 10001:10001

ENTRYPOINT ["python", "-m", "purge"]
