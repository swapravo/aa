FROM python:3.12-slim
WORKDIR /app
RUN useradd -m -u 10001 app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app . .
USER app
ENV MCP_HOST=0.0.0.0 MCP_PORT=8765
EXPOSE 8765
# Secrets (OPENROUTER_API_KEY, MCP_AUTH_TOKEN) come from the environment at run time, never the image.
CMD ["python", "mcp_server.py", "--http"]
