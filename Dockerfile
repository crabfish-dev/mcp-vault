FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY vault ./vault
RUN pip install --no-cache-dir . && groupadd --gid 10001 vault && useradd --uid 10001 --gid 10001 --no-create-home vault && mkdir -m 0700 /state && chown vault:vault /state
USER 10001:10001
ENTRYPOINT ["mcp-vault"]
CMD ["--directory","/state","--key-provider","dev-file","serve"]
