# Offline scanner for folders mounted read-only. It does NOT monitor the host (ports, processes, logins):
# for that install Vorwatch on the host. Build from the release folder:
#   docker build -f integrations/docker/Dockerfile -t vorwatch-scan .
# Pin the base image by digest for reproducible builds.
FROM python:3.12-slim
COPY bin/ /opt/vorwatch/bin/
COPY LICENSE /opt/vorwatch/LICENSE
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 65534:65534
ENTRYPOINT ["python3", "-I", "/opt/vorwatch/bin/vorwatch-ci"]
CMD ["/scan", "--out", "/reports", "--fail-on", "HIGH"]
