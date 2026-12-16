FROM python:3.12-slim
WORKDIR /app
RUN useradd -m -u 10001 app \
 && apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app . .
USER app
ENV MCP_HOST=0.0.0.0 MCP_PORT=8765
EXPOSE 8765
# MCP_AUTH_TOKEN comes from the environment at run time, never the image. No model key is needed.
CMD ["python", "mcp_server.py", "--http"]
