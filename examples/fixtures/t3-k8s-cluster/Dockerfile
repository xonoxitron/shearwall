# Unhardened Tier 3 Dockerfile (mutable tag, bloated base, runs as root)
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y curl python3
WORKDIR /app
COPY . /app
USER root
EXPOSE 8080
CMD ["python3", "server.py"]
