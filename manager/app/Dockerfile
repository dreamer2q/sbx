FROM docker:cli AS cli
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN pip install --no-cache-dir "fastapi==0.*" "uvicorn[standard]==0.*" "httpx==0.*" "docker==7.*" "cryptography>=42"
WORKDIR /app
COPY main.py sbxcore.py index.html /app/
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
