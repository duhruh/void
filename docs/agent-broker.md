<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../src/assets/products/void-broker-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../src/assets/products/void-broker-lockup-light.svg">
    <img src="../src/assets/products/void-broker-lockup-light.svg" alt="Void Broker" height="64">
  </picture>
</p>

<p align="center">
  <strong>Zero-exposure AI agent credential broker (<code>void run</code> &amp; <code>void-mcp</code>) over OS-native authenticated IPC.</strong>
</p>

---

Void's **Agent Broker** lets AI coding agents and local automation use vault credentials across **Void Native PQ**, **Age+Git**, and optional **`gopass`** compatibility vaults **without ever seeing plaintext secrets** and **without storing raw API keys** in `.env` files, shell histories, or `mcp_config.json`.

---

## Architecture

- **OS-native authenticated IPC only:** `void-run` and `void-mcp` talk to the running Void desktop app over a Windows Named Pipe (`\\.\pipe\void-gatekeeper-<hash>`) or a `0700`/`0600` Unix Domain Socket (`gatekeeper.sock`) with bounded 64 KB NDJSON framing. There are **zero loopback TCP sockets** and **zero bearer token files**.
- **Kernel peer verification & Gatekeeper consent:** Every `broker_list`, `broker_http`, and `broker_exec` request is peer-verified and attributed to its caller process before Void checks lease policies or prompts via the Gatekeeper UI (including optional hardware touch).
- **Opaque handles only:** Agents work strictly with handles of the form `void://<vault>/<entry>`. Raw values stay inside Void's main process memory.
- **No `.env` files & no `process.env` mutation:** `void run` injects secrets solely into the isolated child process environment (`shell: false`, `windowsHide: true`) and clears buffers/references in a `finally` block.
- **Chunk-boundary-safe streaming scrubbing:** Both `stdout` and `stderr` pass through a sliding-window secret scrubber that redacts raw, `encodeURIComponent`, `base64`, unpadded `base64`, and `base64url` representations — even when split across tiny chunks.
- **Tamper-evident audit trail:** Every execution and policy denial records a metadata-only `broker_request` or `policy_deny` event (zero plaintext secrets).

---

## Prerequisites

1. Build Void's Electron/CLI bundles:
   ```bash
   npm run build
   ```
   This emits:
   - `dist-electron/cli/voidRun.js` (`void-run`)
   - `dist-electron/cli/voidMcp.js` (`void-mcp`)
2. Ensure Void desktop is running so its Gatekeeper IPC endpoint is active.
3. Mark target vault entries with a broker policy:
   - For `void-mcp` HTTP requests: `brokerable: true`, `inject_mode: "http_header"`, and explicit `allowed_hosts`.
   - For `void run` / `broker_exec`: `brokerable: true`, `inject_mode: "env"`.

---

## Using `void run`

`void run` injects one or more brokerable secrets into a single child command's environment, scrubs both `stdout` and `stderr`, and exits with the child process's exit code.

```bash
node dist-electron/cli/voidRun.js run \
  --secret OPENAI_API_KEY=void://work/openai \
  --secret GITHUB_TOKEN=void://work/github \
  --timeout 60000 \
  -- npm test
```

If installed via `npm link` / package `bin`, you can invoke `void-run` directly:

```bash
void-run --secret OPENAI_API_KEY=void://work/openai -- python script.py
```

### Flags

| Flag | Description |
| :--- | :--- |
| `--secret VAR=void://<vault>/<entry>` | Inject a brokerable `inject_mode: "env"` secret into the child environment (repeatable). |
| `--timeout <ms>` | Optional subprocess timeout in milliseconds (capped at 5 minutes). |
| `--cwd <dir>` | Optional working directory for the subprocess. |
| `-h`, `--help` | Display usage help. |

### Blocked Environment Variables

Secret injection rejects dangerous loader/shell/runtime variables (checked case-insensitively):

`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `NODE_OPTIONS`, `PYTHONPATH`, `RUBYOPT`, `PERL5OPT`, `BASH_ENV`, `ENV`, `PATH`, `IFS`, `COMSPEC`, `PATHEXT`.

---

## Using `void-mcp`

`void-mcp` is a zero-dependency JSON-RPC 2.0 MCP server over `stdio` exposing three tools:

| Tool | Purpose |
| :--- | :--- |
| `vault_list_brokerable` | Lists opaque `void://` handles, `injectMode`, `allowedHosts`, `requireTouch`, and `maxLeaseSeconds` for entries marked `brokerable: true`. Never returns secret values. |
| `broker_http_request` | Sends `{ handle, method, url, headers?, body? }` through Void's scoped HTTP credential proxy. Credentials are injected inside Void and responses are scrubbed before returning. |
| `broker_exec` | Runs `{ secrets, command, args?, cwd? }` through Void's isolated subprocess runner with streaming stdout/stderr scrubbing. |

Gatekeeper denials, policy violations, and IPC errors are returned as MCP tool results with `isError: true` and never echo secret values.

---

## Client Configuration Examples

Replace `<PATH_TO_VOID>` with your local Void checkout path (use forward slashes or escaped backslashes on Windows). Notice that **no raw API keys or tokens appear anywhere in these configs**.

### Claude Code

Add to your project `.mcp.json` or run `claude mcp add`:

```bash
claude mcp add void-mcp -- node "<PATH_TO_VOID>/dist-electron/cli/voidMcp.js"
```

```json
{
  "mcpServers": {
    "void": {
      "command": "node",
      "args": ["<PATH_TO_VOID>/dist-electron/cli/voidMcp.js"]
    }
  }
}
```

### Cursor

Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in your workspace):

```json
{
  "mcpServers": {
    "void": {
      "command": "node",
      "args": ["<PATH_TO_VOID>/dist-electron/cli/voidMcp.js"]
    }
  }
}
```

### Antigravity

Add to your MCP server config (`mcp_config.json`):

```json
{
  "mcpServers": {
    "void": {
      "command": "node",
      "args": ["<PATH_TO_VOID>/dist-electron/cli/voidMcp.js"]
    }
  }
}
```

### Generic MCP Clients

Any MCP client supporting `stdio` transport (protocol version `2024-11-05`) can launch:

```json
{
  "command": "node",
  "args": ["<PATH_TO_VOID>/dist-electron/cli/voidMcp.js"]
}
```

---

## Security Checklist

- Never place raw API keys in `.env`, `mcp_config.json`, or agent prompts — reference only `void://<vault>/<entry>` handles.
- Keep `allow_raw_read: false` on agent-accessible entries unless break-glass access is explicitly needed.
- Restrict `allowed_hosts` to the minimum required API hostnames for `http_header` entries.
- Enable `require_touch: true` on high-impact production credentials to require hardware confirmation before leasing.
- Review `broker_request` and `policy_deny` events periodically in Void's Gatekeeper activity view.
