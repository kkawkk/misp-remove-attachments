# Pinned by digest (python 3.12.16, Debian trixie slim) so Dependabot opens a PR
# whenever the base image is rebuilt with security fixes.
FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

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
    && groupadd --gid 10001 purge \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin purge

COPY purge/ purge/
RUN python -m compileall -q purge

USER 10001:10001

ENTRYPOINT ["python", "-m", "purge"]
