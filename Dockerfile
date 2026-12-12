FROM python:3.12-slim

WORKDIR /app

# Install openssh-client so container can connect to NAS via SSH
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client curl \
    && rm -rf /var/lib/apt/lists/*

COPY nas-sentinel /app/nas-sentinel

EXPOSE 8088

# Inside the container the server must listen on all container interfaces:
# Docker port publishing forwards to the container's eth0, so a 127.0.0.1 bind
# here is unreachable from the host. Host-side exposure is controlled by the
# publish rule instead (docker-compose.yml uses 127.0.0.1:8088:8088).
ENV MONITOR_HOST=0.0.0.0
ENV MONITOR_PORT=8088
ENV NAS_SENTINEL_CONTAINER=1
# Flush prints immediately so `docker logs` shows the startup banner.
ENV PYTHONUNBUFFERED=1

VOLUME ["/app/nas-sentinel/data"]

WORKDIR /app/nas-sentinel
CMD ["python", "server.py"]
