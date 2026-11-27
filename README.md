# openbot-bridge-mcp

An MCP (Model Context Protocol) server that exposes **OpenBot's real tools**
(`openbot` and `openbot_browser` namespaces) to MCP clients that cannot receive
OpenBot's built-in tool injection — e.g. agents running through the **Cline**
provider runtime.

OpenBot already serves its tools over an internal streamable-HTTP MCP bridge
(`LocalMcpBridge`) on `127.0.0.1`, but it authenticates each provider session
with a per-session bearer token and only injects the tools into providers it
supports natively (e.g. `opencode`). Cline receives them via ACP `session/new`
parameters that Cline ignores, so agents on Cline never see `openbot_browser`.

This bridge closes that gap: it runs as a normal **stdio** MCP server, finds a
live OpenBot bridge endpoint + token, and proxies `tools/list` / `tools/call`
to it. Cline agents then get tools like `openbot__tool_call`, through which
`openbot_browser.open`, `openbot_browser.list_tabs`, etc. work against the
real shared OpenBot browser — same tabs, vault and sign-ins as native agents.

## How it works

1. On startup (and on credential failure) the server scans the memory of
   `provider-runtimes` processes for the bridge URL (`127.0.0.1:<port>/mcp`)
   and `Bearer` tokens, then probes each candidate with an MCP `initialize`
   to learn which namespace it serves (`openbot`, `openbot_browser`).
2. **Phase 1** scans only the MCP server's own ancestor processes — i.e. the
   `cline.exe --acp` session that spawned it — so the token (and therefore
   tab ownership) is attributed to the correct agent session.
3. **Phase 2** falls back to scanning all provider-runtime processes when the
   own session has no live token yet.
4. Discovered credentials are cached per session in
   `bridge_cache_<pid>.json` (keyed by the provider-runtime ancestor PID), so
   concurrent agents each keep their own token. Cache entries older than
   15 minutes are ignored; every failed call triggers a fresh scan and one
   automatic retry.

> **Security note:** this reads other processes' memory on Windows and handles
> live session bearer tokens. Cache files contain tokens — they are gitignored.
> Run it only on your own machine for your own OpenBot install.

## Requirements

- Windows (uses `kernel32` process/memory APIs via `ctypes`; no dependencies)
- Python 3.8+
- A running OpenBot app with at least one live agent session
  (any provider — the token just has to exist in a provider-runtime process)

## Cline setup

Add to `cline_mcp_settings.json`
(`%USERPROFILE%\.cline\data\settings\cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "openbot": {
      "command": "python",
      "args": ["C:/absolute/path/to/openbot_bridge_mcp.py"],
      "disabled": false
    }
  }
}
```

Only `stdio` (and `sse`) transports work in Cline's ACP mode; `type: "http"`
entries are ignored or break the file. After editing, restart the agent
session so Cline spawns a fresh MCP process. The first `tools/list` may take
up to ~30 s while the memory scan runs; later calls use the per-session cache.

Cline asks for permission per tool call — choose **Allow always** for
`openbot__*` tools if you want unattended runs.

## Files

| File | Purpose |
|---|---|
| `openbot_bridge_mcp.py` | The MCP server (single file, stdlib only) |
| `bridge_cache_<pid>.json` | Per-session credential cache (gitignored, auto-created) |
| `mcp_debug.log` | Optional debug log (gitignored, auto-created) |

## Limitations

- Requires a live OpenBot session; with no provider-runtime process holding a
  token, tool calls fail with `no live OpenBot session found`.
- First discovery after boot/session start costs one memory scan (~15–60 s);
  the first `tools/list` waits for it (bounded at 90 s).
- If Cline's MCP hub spawns servers through a shared daemon rather than as a
  direct child of the session's `cline.exe`, phase-1 attribution may fall back
  to a global scan until the next refresh.
- Windows-only. On other platforms the process-memory scan does not apply.

## License

MIT (add your name/year if you publish under it).
