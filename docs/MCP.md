# MCP server (read only)

`vorwatch-mcp` lets an AI client read your Vorwatch results. It speaks the Model Context Protocol over standard input and output. It opens no network port, runs no command, changes nothing and writes no file. It needs `python3` and the `vorwatch-review` helper installed beside it.

## Tools

| Tool | What it returns |
| --- | --- |
| `list_findings` | Open findings, most severe first. Filters: severity, check, source, text, set aside; paging |
| `get_finding` | One finding: why, how to fix, reachability, first seen, your decision |
| `coverage` | What was checked and when, and what was not checked |
| `history` | Past alerts, verified fixes, scan counts, library trend |
| `evidence_report` | The evidence report as Markdown or text |

## Before you connect it

- Your AI client sends what these tools return to its model. With a hosted model, findings, paths and host names leave your server. Vorwatch cannot control this.
- Finding and log text can be written by an attacker. It is labelled as untrusted, control characters are removed and common secret formats are redacted. Redaction is by pattern, so it can miss a secret. A model can still be misled: do not give the same session tools that change your server.
- Keep approval prompts on in your client.

## Which data it reads

`--data FOLDER`, else `VORWATCH_DIR`, else the `VORWATCH_DIR` line in `/etc/vorwatch/vorwatch.conf` (read as text, never run), else `~/.vorwatch`. Only known result files directly in that folder are read. Links, extra hard links, special files and files over 8 MiB are refused and reported (for `alerts.log`, the last 1 MiB is read). A decisions file kept outside the folder is not used.

Run it as a user who can read the data folder. Use an ordinary account with read access rather than root. Vorwatch creates its files for the owner and group only.

## Claude Desktop

Add to `claude_desktop_config.json` (Settings, Developer, Edit Config), then restart. `server` is a host in your SSH config that logs in with a key, without a prompt.

```json
{
  "mcpServers": {
    "vorwatch": { "command": "ssh", "args": ["-T", "server", "vorwatch-mcp"] }
  }
}
```

On the Linux machine that runs Vorwatch, use `"command": "vorwatch-mcp", "args": []`.

## Claude Code

```bash
claude mcp add vorwatch -- ssh -T server vorwatch-mcp
claude mcp add vorwatch -- vorwatch-mcp --data /home/me/vorwatch   # on the same machine
```

## VEKTOR

Add to `~/.vektor/mcp-servers.json`:

```json
[
  { "id": "vorwatch", "command": "ssh", "args": ["-T", "server", "vorwatch-mcp"], "enabled": true }
]
```

## SSH key limited to this server

To give a key nothing but these results, put this before it in `~/.ssh/authorized_keys` on the server:

```text
restrict,command="/usr/local/bin/vorwatch-mcp" ssh-ed25519 AAAA... mcp
```

## Protocol

MCP revision 2026-07-28 (`server/discover`, per-request `_meta`), with the `initialize` handshake of 2025-11-25, 2025-06-18 and 2024-11-05 for older clients. Tools only. At most 120 tool calls a minute and 60,000 characters a reply.
