# FuseWall

[![CI](https://github.com/fusewall/fusewall/actions/workflows/ci.yml/badge.svg)](https://github.com/fusewall/fusewall/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/fusewall.svg)](https://pypi.org/project/fusewall/)
[![Python](https://img.shields.io/pypi/pyversions/fusewall.svg)](https://pypi.org/project/fusewall/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![fusewall/fusewall MCP server](https://glama.ai/mcp/servers/fusewall/fusewall/badges/score.svg)](https://glama.ai/mcp/servers/fusewall/fusewall)

**The local runtime firewall, secret redactor, and circuit breaker for MCP & AI Agents.**

> Stop AI agents from leaking `.env` credentials to cloud LLMs, executing `DROP TABLE` / `rm -rf` mutations unapproved, or burning thousands of tokens in runaway tool loops — with **one drop-in command** and zero code changes to your MCP servers.

**[Live Landing Page](https://fusewall.github.io/fusewall/)** · **[Install via PyPI (`uvx fusewall`)](https://pypi.org/project/fusewall/)** · **[Get FuseWall Pro ($19/mo)](https://buy.polar.sh/polar_cl_jJQ6NE4Fsl4vMxUpaPyyBxmuG5H3G58cBnExM3eGLpj)** · **[Get FuseWall Team ($99/mo)](https://buy.polar.sh/polar_cl_LUvQAE5IUDGnV6euwX2Dn03sUrfM3b9W4iV9J1LPVUe)**

---

## FuseWall Open-Core vs. Pro & Team (Early Access)

FuseWall Core is **100% open-source (MIT)** and free forever for local developer protection. For teams shipping AI agents into production or preparing for **SOC 2 / ISO 27001 / EU AI Act** audits, early-access plans are open now:

| Capability | Community (MIT) — **$0** | FuseWall Pro — **$19/mo** | FuseWall Team — **$99/mo** *(up to 10 seats)* |
| :--- | :---: | :---: | :---: |
| Transparent `stdio` proxy + Live X-Ray (`localhost:4040`) | ✅ | ✅ | ✅ |
| In-Transit DLP secret redaction (`.env`, AWS, OpenAI, DB URLs) | ✅ | ✅ | ✅ |
| Loop Circuit Breaker + `fusewall.yaml` policy engine | ✅ | ✅ | ✅ |
| Human-in-the-Loop Dashboard Approvals (`Approve` / `Deny`) | ✅ | ✅ | ✅ |
| Signed `SHA-256` / `HMAC-SHA256` Audit JSON + Printable PDF Report | ✅ | ✅ | ✅ |
| Managed Enterprise Policy Packs (SQL/K8s/Terraform/PCI/HIPAA) | — | ✅ | ✅ |
| Streamable HTTP / Cloud Run Sidecar & IAM Bridge | — | ✅ | ✅ |
| Centralized Team Dashboard, Shadow MCP Inventory & SIEM/S3 Export | — | — | ✅ |

👉 **[Buy FuseWall Pro — $19/mo (Instant Polar License Key) →](https://buy.polar.sh/polar_cl_jJQ6NE4Fsl4vMxUpaPyyBxmuG5H3G58cBnExM3eGLpj)** &nbsp;|&nbsp; **[Buy FuseWall Team — $99/mo (15 Workstations) →](https://buy.polar.sh/polar_cl_LUvQAE5IUDGnV6euwX2Dn03sUrfM3b9W4iV9J1LPVUe)** &nbsp;|&nbsp; *[Need Custom Enterprise Deployment?](https://github.com/fusewall/fusewall/issues/new?template=pro_early_access.yml)*

---

![FuseWall Live X-Ray Console, Circuit Breaker & DLP Shield](https://raw.githubusercontent.com/fusewall/fusewall/main/docs/dashboard.png)

*Live inspector showing a tripped loop circuit breaker (`BLOCKED`) and 4 in-transit credentials automatically redacted (`DLP (4)`).*

![FuseWall In-Transit DLP Secret Redaction Detail](https://raw.githubusercontent.com/fusewall/fusewall/main/docs/dlp-redaction.png)

---

## Why FuseWall? (The Blind Spot in Local AI Agents)

Every day, developers connect **Claude Desktop**, **Cursor**, **Windsurf**, and custom AI agents to local databases, filesystems, Git repositories, and internal APIs via **Model Context Protocol (MCP) over `stdio`**.

Traditional cloud API gateways (Cloudflare, Kong, AWS) **cannot see local `stdio` traffic** running on a developer's laptop. Without a local guardrail, two expensive failures happen silently:

1. **Silent Credential Exfiltration**: An AI agent reads a local `.env` file, config, or database record containing AWS keys, Stripe tokens, or Postgres passwords — and uploads those plaintext secrets straight into a cloud LLM's context window.
2. **Runaway Agent Tool Loops**: When a tool returns an unexpected error or empty result, agents frequently get stuck calling the exact same tool 50–500 times per minute — hammering production databases and blowing through API token budgets.

**FuseWall** sits transparently between your AI client and any local MCP server as a **sub-millisecond security fuse and live X-Ray console**.

---

## Without FuseWall vs. With FuseWall

| Risk / Workflow | Without FuseWall | With FuseWall (`uvx fusewall -- ...`) |
| :--- | :--- | :--- |
| **`.env` & API Keys in tool output** | Uploaded in plaintext to cloud LLM providers | **Auto-redacted in transit** (`[REDACTED:AWS_ACCESS_KEY]`, `[REDACTED:DB_URL_SECRET]`) before leaving your machine |
| **Infinite agent retry loops** | Burns tokens and hammers APIs/DBs until manually killed | **Circuit Breaker trips automatically** on the 4th identical consecutive call within 60s (`<1 ms` interception) |
| **`stdio` JSON-RPC visibility** | Completely blind black box | **Live WebSocket console** at `http://localhost:4040` with latency, token estimates, and full JSON inspection |
| **Security & Compliance Audits** | Zero record of what local AI tools accessed | **1-click sanitized Audit JSON export** (`/api/export`) ready for SOC 2, ISO 27001, GDPR & EU AI Act reviews |

---

## 30-Second Quickstart

Wrap any existing MCP server command with `fusewall --`:

```bash
# Run directly with uvx (zero install)
uvx fusewall -- <your-mcp-server-command> [args...]

# Enforce declarative YAML policies + Human-in-the-Loop Dashboard Approvals
uvx fusewall --policy examples/fusewall.yaml --port 4040 -- python3 my_mcp_server.py

# Verify cryptographic SHA-256 / HMAC-SHA256 integrity of an exported audit log
uvx fusewall --verify-audit fusewall-audit-<session>.json

# Activate a Polar.sh Pro/Team license key & load a built-in Enterprise Policy Pack
uvx fusewall --activate-license FW_PRO_YOUR_KEY
uvx fusewall --policy-pack sql-prod -- python3 my_db_mcp_server.py
```

Then open **`http://localhost:4040`** in your browser to watch live JSON-RPC traffic, approve or deny sensitive tool calls, inspect DLP redactions, and export signed compliance reports (`/api/export` and `/api/export/report`).

### Drop-in Setup for Google Antigravity (`agy`), Claude Desktop & Cursor

Keep your existing MCP server intact — just prepend `uvx fusewall --` in:
- **Google Antigravity (`agy`)**: `~/.gemini/config/mcp_config.json` (then run `/mcp` in CLI)
- **Claude Desktop**: `claude_desktop_config.json`
- **Cursor**: `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "local-database": {
      "command": "uvx",
      "args": [
        "fusewall",
        "--port",
        "4040",
        "--policy",
        "/path/to/fusewall.yaml",
        "--",
        "python3",
        "/path/to/your_mcp_server.py"
      ]
    }
  }
}
```

---

## Core Capabilities

- **Declarative YAML Policy Engine (`--policy fusewall.yaml`)**: Block destructive calls (`DROP TABLE`, `TRUNCATE`, `rm -rf`, `/etc/shadow`, `.ssh/id_*`) before they ever touch your MCP server, and define custom enterprise DLP regexes with zero external dependencies.
- **Human-in-the-Loop Dashboard Approvals**: Mark sensitive mutations (`DELETE FROM`, `UPDATE`, `ALTER TABLE`) as `action: approve` in `fusewall.yaml`. FuseWall pauses the `tools/call` in transit, raises a live **Approve / Deny** banner at `http://localhost:4040`, and fails closed if denied, timed out, or headless.
- **Cryptographically Signed Audit Reports (`SHA-256` / `HMAC-SHA256`)**: Every `/api/export` JSON log includes a canonical `SHA-256` digest (plus optional `HMAC-SHA256` when `FUSEWALL_SIGNING_KEY` is set) verifiable via `fusewall --verify-audit <file.json>`, alongside a print-to-PDF Compliance Certificate at `/api/export/report`.
- **In-Transit DLP Wall (Enabled by Default)**: Recursively scans MCP responses before they reach the LLM and masks leaked secrets without breaking JSON-RPC framing:
  - `AWS_ACCESS_KEY` (`AKIA...` / `ASIA...`)
  - `OPENAI_API_KEY` (`sk-...`, `sk-proj-...`) & `ANTHROPIC_API_KEY` (`sk-ant-...`)
  - `GITHUB_TOKEN` (`ghp_...`, `github_pat_...`)
  - `SLACK_TOKEN` (`xoxb-...`), `STRIPE_SECRET_KEY` (`sk_live_...`)
  - `DB_URL_SECRET` (passwords inside `postgres://`, `mysql://`, `mongodb://`, `redis://` URIs)
  - `JWT_TOKEN` & PEM `PRIVATE_KEY` blocks
- **Deterministic Loop Circuit Breaker**: Fingerprints `tools/call` requests using canonicalized JSON arguments (`{"a":1,"b":2}` == `{"b":2,"a":1}`). If an agent repeats the same call more than 3 consecutive times within 60 seconds, FuseWall blocks it locally and returns a clear error before the call ever hits your MCP server.
- **Byte-for-Byte Transparent `stdio` Proxy**: Built on native Python `asyncio` with 16 MB frame buffering, write locks, and 100% `stderr` log isolation so `stdout` remains strictly pure MCP JSON-RPC 2.0.
- **Live Local Inspector & Audit Export**: Single-file, zero-build dashboard served at `http://localhost:4040` with live WebSocket updates, status filters (`All`, `OK`, `Error`, `Blocked`, `Redacted`), expandable Request/Response JSON panels, and 1-click JSON audit downloads.

---

## Architecture

```text
┌───────────────────┐   stdin (JSON-RPC)   ┌─────────────────────────────────────────────┐   stdin (intact bytes)   ┌──────────────────┐
│    MCP Client     │ ───────────────────▶ │                 FuseWall CLI                │ ───────────────────────▶ │    MCP Server    │
│ (Claude / Cursor) │ ◀─────────────────── │  [StdioProxy] + [Loop Fuse] + [DLP Shield]  │ ◀─────────────────────── │ (Python/Node/Go) │
└───────────────────┘   stdout (sanitized) └──────────────────────┬──────────────────────┘   stdout (raw response)  └──────────────────┘
                                                                  │ Real-time events (asyncio.Queue)
                                                                  ▼
                                           ┌─────────────────────────────────────────────┐
                                           │   FastAPI + Uvicorn (http://localhost:4040) │
                                           │   • Live WebSocket Inspector (/ws)          │
                                           │   • Compliance Audit Export (/api/export)   │
                                           └─────────────────────────────────────────────┘
```

---

## CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Dashboard bind address |
| `--port` | `4040` | Dashboard HTTP/WebSocket port |
| `--no-dashboard` | `false` | Headless mode (proxy + DLP + circuit breaker without web UI) |
| `--no-dlp` | `false` | Disable automatic in-transit secret redaction |
| `--policy` | `None` | Path to `fusewall.yaml` policy file (also reads `FUSEWALL_POLICY` env var) |
| `--policy-pack` | `None` | Load a built-in Pro/Team pack (`sql-prod`, `pci-hipaa`, `k8s-terraform`, `workstation-strict`) |
| `--list-packs` | `false` | List available built-in Enterprise Policy Packs and exit |
| `--activate-license` | `None` | Validate & cache a Polar.sh Pro/Team license key (`FW_PRO_...` / `FW_TEAM_...`) |
| `--license-status` | `false` | Check active FuseWall license status and exit |
| `--verify-audit` | `None` | Verify `SHA-256` / `HMAC-SHA256` seal of an exported audit JSON file and exit |
| `--max-repeats` | `3` | Max consecutive identical `tools/call` allowed within window |
| `--window-seconds` | `60` | Sliding time window in seconds for loop detection |
| `--error-mode` | `jsonrpc` | Blocked response format: `jsonrpc` (error `-32000`) or `tool` (`isError: true`) |

---

## Try the Interactive Demo & Run Tests

```bash
git clone https://github.com/fusewall/fusewall.git
cd fusewall
uv sync --python 3.12

# Run the automated unit + E2E test suite
uv run pytest -v

# Launch the interactive demo (simulates normal calls, a secret leak, an error, and a blocked loop)
uv run python tests/demo_client.py
# -> Open http://localhost:4040 in your browser
```

---

## Roadmap (FuseWall Open-Core & Team)

- [x] **v0.1** — Transparent `stdio` JSON-RPC proxy, live WebSocket inspector, loop circuit breaker, JSON audit export
- [x] **v0.2** — In-transit DLP secret redaction (`.env`, AWS, OpenAI/Anthropic, GitHub, DB URLs, JWT, private keys)
- [x] **v0.3** — Custom YAML policy engine (`fusewall.yaml`), Human-in-the-Loop Dashboard Approvals (`Approve`/`Deny`), and cryptographically signed `SHA-256` / `HMAC-SHA256` audit reports + PDF compliance certificate
- [x] **v0.4** — Polar.sh Pro/Team license validation (`--activate-license`) & built-in Enterprise Policy Packs (`sql-prod`, `pci-hipaa`, `k8s-terraform`, `workstation-strict`)
- [ ] **v0.5 / Pro** — Streamable HTTP reverse-proxy & Google Cloud Run sidecar / IAM bridge (`uvx fusewall --cloud-run https://...`)
- [ ] **FuseWall Team (Cloud)** — Centralized *Shadow MCP* visibility across engineering workstations, signed audit log streaming to SIEM/S3, and SOC 2 / ISO 27001 / EU AI Act compliance reporting

## License

MIT — see [LICENSE](LICENSE).
