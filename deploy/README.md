# Deploying the MCP connector to your own server

1. On the server create `deploy/mcp.env` (mode 600; gitignored):
   ```
   MCP_AUTH_TOKEN=<output of: openssl rand -hex 32>
   ```
2. `docker compose -f deploy/docker-compose.yml up -d --build`
3. Put TLS in front (`deploy/Caddyfile`, or any proxy). The app itself speaks plain HTTP on 127.0.0.1:8765.
4. Add it to a client as a remote MCP server: URL `https://<host>/mcp`, header `Authorization: Bearer <MCP_AUTH_TOKEN>`.

The server refuses to start without a 32+ character `MCP_AUTH_TOKEN`.

The server holds no model API key. The reviewing runs on the connecting client's own model:
through MCP sampling (`scan_python_source`), or, for clients without sampling, in the client's
own turn via `get_review_plan` + `submit_findings`.

To serve it publicly without a token, put `MCP_PUBLIC=1` in `deploy/mcp.env` instead (keep nginx rate limits on).
