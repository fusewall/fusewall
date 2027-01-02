# FuseWall

[![CI](https://github.com/fusewall/fusewall/actions/workflows/ci.yml/badge.svg)](https://github.com/fusewall/fusewall/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/fusewall.svg)](https://pypi.org/project/fusewall/)
[![Python](https://img.shields.io/pypi/pyversions/fusewall.svg)](https://pypi.org/project/fusewall/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![fusewall/fusewall MCP server](https://glama.ai/mcp/servers/fusewall/fusewall/badges/score.svg)](https://glama.ai/mcp/servers/fusewall/fusewall)

**The 100% open-source local runtime firewall, secret redactor, and circuit breaker for MCP & AI Agents.**

> Stop AI agents from leaking `.env` credentials to cloud LLMs, executing `DROP TABLE` / `rm -rf` mutations unapproved, or burning thousands of tokens in runaway tool loops — with **one drop-in command** and zero code changes to your MCP servers.

**[30-Second Quickstart](#30-second-quickstart)** · **[Built-in Security Policy Packs](#built-in-security-policy-packs)** · **[Architecture](#architecture)** · **[Live Landing Page](https://fusewall.github.io/fusewall/)** · **[Install via PyPI (`uvx fusewall`)](https://pypi.org/project/fusewall/)**

---

![FuseWall Live X-Ray Console, Circuit Breaker & DLP Shield](https://raw.githubusercontent.com/fusewall/fusewall/main/docs/dashboard.png)

*Live inspector showing a tripped loop circuit breaker (`BLOCKED`) and 4 in-transit credentials automatically redacted (`DLP (4)`).*

![FuseWall In-Transit DLP Secret Redaction Detail](https://raw.githubusercontent.com/fusewall/fusewall/main/docs/dlp-redaction.png)

---

## 30-Second Quickstart

Wrap any existing MCP server command with `uvx fusewall --`:

```bash
# Run directly with uvx (zero install, zero MCP server code changes)
uvx fusewall -- <your-mcp-server-command> [args...]

# Enforce a built-in MIT Security Policy Pack immediately (no account or key needed)
uvx fusewall --policy-pack sql-prod -- python3 my_db_mcp_server.py

# Protect local Atlassian Jira/Confluence MCP servers from leaking PII/PAN/secrets
uvx fusewall --policy-pack pci-hipaa -- uvx mcp-atlassian

# Enforce your own declarative YAML policy + live Human-in-the-Loop Approvals
uvx fusewall --policy examples/fusewall.yaml --port 4040 -- python3 my_mcp_server.py

# Verify cryptographic SHA-256 / HMAC-SHA256 integrity of an exported audit log
uvx fusewall --verify-audit fusewall-audit-<session>.json
```

Then open **`http://localhost:4040`** in your browser to watch live JSON-RPC traffic, approve or deny sensitive tool calls, inspect DLP redactions, and export signed compliance reports (`/api/export` and `/api/export/report`).

### Drop-in Setup for Cursor, Claude Desktop & Google Antigravity (`agy`)

Keep your existing MCP server intact — just prepend `uvx fusewall --` in your client config:

- **Cursor**: `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global)
- **Claude Desktop**: `claude_desktop_config.json`
- **Google Antigravity (`agy`)**: `~/.gemini/config/mcp_config.json` (then run `/mcp` in CLI)

Works with **any** local `stdio` MCP server (`uvx`, `npx`, `python`, `node`, Go binaries), including Postgres, GitHub, Filesystem, Playwright, and Atlassian Jira/Confluence (`mcp-atlassian`).

```json
{
  "mcpServers": {
    "local-database": {
      "command": "uvx",
      "args": [
        "fusewall",
        "--port",
        "4040",
        "--policy-pack",
        "sql-prod",
        "--",
        "python3",
        "/path/to/your_mcp_server.py"
      ]
    }
  }
}
```

---

## Why FuseWall? (The Blind Spot in Local AI Agents)

Every day, developers connect **Cursor**, **Claude Desktop**, **Windsurf**, and **Google Antigravity** to local databases, filesystems, Git repositories, Jira/Confluence (`mcp-atlassian`), and internal APIs via **Model Context Protocol (MCP) over `stdio`**.

Traditional cloud API gateways (Cloudflare, Kong, AWS) **cannot see local `stdio` traffic** running on a developer's laptop. Without a local guardrail, silent credential exfiltration, destructive tool calls, and runaway retry loops happen straight under the radar.

**FuseWall** sits transparently between your AI client and any local MCP server as a **sub-millisecond security fuse and live X-Ray console**.

| Risk / Workflow | Without FuseWall | With FuseWall (`uvx fusewall -- ...`) |
| :--- | :--- | :--- |
| **`.env`, API Keys & PII/PAN in tool output** | Uploaded in plaintext to cloud LLM providers | **Auto-redacted in transit** (`[REDACTED:AWS_ACCESS_KEY]`, `[REDACTED:DB_URL_SECRET]`, `[REDACTED:CREDIT_CARD_PAN]`) before leaving your machine |
| **Destructive tool calls (`DROP TABLE`, `rm -rf`, `terraform destroy`, `.ssh/` reads)** | Executed directly with zero guardrail | **Blocked deterministically in `<1 ms`** via `fusewall.yaml` or built-in Security Policy Packs |
| **Sensitive mutations (`DELETE FROM`, `UPDATE`, `kubectl apply`)** | Run autonomously without operator sign-off | **Paused in transit for Human-in-the-Loop Approve / Deny** at `http://localhost:4040` (fail-closed if denied or timed out) |
| **Infinite agent retry loops** | Burns tokens and hammers APIs/DBs until manually killed | **Circuit Breaker trips automatically** on the 4th identical consecutive call within 60s |
| **`stdio` JSON-RPC visibility** | Completely blind black box | **Live WebSocket X-Ray console** at `http://localhost:4040` with latency, token estimates, filters (`All`, `OK`, `Error`, `Blocked`, `Redacted`, `Approval`), and full JSON inspection |
| **Security & Compliance Audits** | Zero record of what local AI tools accessed | **Signed `SHA-256` / `HMAC-SHA256` Audit JSON** (`--verify-audit`) + **1-click printable PDF Compliance Report** (`/api/export/report`) for SOC 2, ISO 27001, PCI-DSS, HIPAA & EU AI Act reviews |

---

## Built-in Security Policy Packs

FuseWall ships four production-ready, zero-dependency security policy packs **100% free under MIT** (`uvx fusewall --list-packs`). Enforce battle-tested guardrails immediately without writing regexes from scratch:

| Pack (`--policy-pack`) | Target Stack | Blocked Automatically (`action: block`) | Human Approval (`Approve`/`Deny`) & Custom DLP |
| :--- | :--- | :--- | :--- |
| `sql-prod` | PostgreSQL, MySQL, SQLite MCPs | `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE`, `GRANT ALL`, `REVOKE`, `INTO OUTFILE`, `COPY ... TO PROGRAM`, `pg_read_server_files` | **Approve/Deny**: `DELETE FROM`, `UPDATE ... SET`, `ALTER TABLE` · **DLP**: `PGPASSWORD`, Bearer tokens |
| `pci-hipaa` | Regulated Fintech, Healthcare & Jira (`mcp-atlassian`) | Unapproved bulk dumps & bucket syncs (`pg_dump`, `mysqldump`, `mongodump`, `aws s3 sync`, `gsutil rsync`) | **DLP**: Credit Card PANs, IBANs, US SSNs, GCP API keys (`AIza...`), Azure Storage keys |
| `k8s-terraform` | Kubernetes, Helm, Terraform, AWS | `terraform destroy`, `kubectl delete namespace/pv/pvc/clusterrole`, `helm uninstall`, `aws iam create-access-key` | **Approve/Deny**: `terraform apply`, `kubectl apply/patch/exec/edit`, `kubectl get secret` · **DLP**: K8s JWTs |
| `workstation-strict` | Zero-Trust Developer Laptops | Credential theft (`.ssh/`, `.aws/credentials`, `.kube/config`, `.gnupg/`, `.netrc`, `.npmrc`, `.pypirc`, `/etc/shadow`) & `rm -rf` | **Approve/Deny**: Direct shell tools (`bash`, `sh`, `run_command`, `execute_command`, `shell_*`) |

```bash
# List all built-in policy packs
uvx fusewall --list-packs

# Enforce any built-in pack immediately
uvx fusewall --policy-pack workstation-strict -- npx -y @modelcontextprotocol/server-filesystem .

# Layer your own custom fusewall.yaml rules on top of a built-in pack
uvx fusewall --policy-pack k8s-terraform --policy ./fusewall.yaml -- npx my-k8s-mcp
```

---

## Architecture

```text
┌───────────────────┐   stdin (JSON-RPC)   ┌───────────────────────────────────────────────────────────────────────┐   stdin (intact bytes)   ┌──────────────────┐
│    MCP Client     │ ───────────────────▶ │                              FuseWall CLI                             │ ───────────────────────▶ │    MCP Server    │
│ (Cursor / Claude  │ ◀─────────────────── │  [Policy Gate] + [Human Approval] + [Loop Fuse] + [DLP Shield]       │ ◀─────────────────────── │ (Python/Node/Go) │
│   / Antigravity)  │   stdout (sanitized) └───────────────────────────────────┬───────────────────────────────────┘   stdout (raw response)  └──────────────────┘
└───────────────────┘                                                          │ Real-time events & approvals
                                                                               ▼
                                           ┌───────────────────────────────────────────────────────────────────────┐
                                           │                  FastAPI + Uvicorn (http://localhost:4040)            │
                                           │  • Live WebSocket Inspector (/ws — Host/Origin/CSRF protected)        │
                                           │  • Human Approval Gate (/api/approvals — ephemeral session token)     │
                                           │  • Signed SHA-256 Audit & PDF (/api/export, /api/export/report)       │
                                           └───────────────────────────────────────────────────────────────────────┘
```

---

## Core Capabilities

- **Declarative YAML Policy Engine (`--policy fusewall.yaml`)**: Block destructive calls (`DROP TABLE`, `TRUNCATE`, `rm -rf`, `/etc/shadow`, `.ssh/id_*`) before they ever touch your MCP server, and define custom DLP regexes with zero external dependencies.
- **Human-in-the-Loop Dashboard Approvals**: Mark sensitive mutations (`DELETE FROM`, `UPDATE`, `ALTER TABLE`) as `action: approve` in `fusewall.yaml`. FuseWall pauses the `tools/call` in transit, raises a live **Approve / Deny** banner at `http://localhost:4040`, and fails closed if denied, timed out, or headless.
- **Hardened Local Dashboard (`127.0.0.1`)**: Protected against DNS Rebinding (`Host` allowlist), Cross-Site Request Forgery (per-session `X-FuseWall-Token` + `Sec-Fetch-Site`/`Origin` checks + authenticated `/ws`), and clickjacking (`X-Frame-Options: DENY`).
- **Cryptographically Signed Audit Reports (`SHA-256` / `HMAC-SHA256`)**: Every `/api/export` JSON log includes a canonical `SHA-256` digest (plus optional `HMAC-SHA256` when `FUSEWALL_SIGNING_KEY` is set) verifiable via `fusewall --verify-audit <file.json>`, alongside a print-to-PDF Compliance Report at `/api/export/report`.
- **In-Transit DLP Wall (Enabled by Default)**: Recursively scans MCP responses before they reach the LLM and masks leaked secrets without breaking JSON-RPC framing:
  - `AWS_ACCESS_KEY` (`AKIA...` / `ASIA...`)
  - `OPENAI_API_KEY` (`sk-...`, `sk-proj-...`) & `ANTHROPIC_API_KEY` (`sk-ant-...`)
  - `GITHUB_TOKEN` (`ghp_...`, `github_pat_...`)
  - `SLACK_TOKEN` (`xoxb-...`), `STRIPE_SECRET_KEY` (`sk_live_...`)
  - `DB_URL_SECRET` (passwords inside `postgres://`, `mysql://`, `mongodb://`, `redis://` URIs)
  - `JWT_TOKEN` & PEM `PRIVATE_KEY` blocks
- **Deterministic Loop Circuit Breaker**: Fingerprints `tools/call` requests using canonicalized JSON arguments (`{"a":1,"b":2}` == `{"b":2,"a":1}`). If an agent repeats the same call more than 3 consecutive times within 60 seconds, FuseWall blocks it locally and returns a clear error before the call ever hits your MCP server.
- **Byte-for-Byte Transparent `stdio` Proxy**: Built on native Python `asyncio` with 16 MB frame buffering, write locks, and 100% `stderr` log isolation so `stdout` remains strictly pure MCP JSON-RPC 2.0.

---

## CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Dashboard bind address (keep loopback on untrusted networks) |
| `--port` | `4040` | Dashboard HTTP/WebSocket port |
| `--no-dashboard` | `false` | Headless mode (proxy + DLP + circuit breaker without web UI) |
| `--no-dlp` | `false` | Disable automatic in-transit secret redaction |
| `--policy` | `None` | Path to `fusewall.yaml` policy file (also reads `FUSEWALL_POLICY` env var) |
| `--policy-pack` | `None` | Load a built-in security pack (`sql-prod`, `pci-hipaa`, `k8s-terraform`, `workstation-strict`) |
| `--list-packs` | `false` | List available built-in Security Policy Packs and exit |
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

## Roadmap

- [x] **v0.1** — Transparent `stdio` JSON-RPC proxy, live WebSocket inspector, loop circuit breaker, JSON audit export
- [x] **v0.2** — In-transit DLP secret redaction (`.env`, AWS, OpenAI/Anthropic, GitHub, DB URLs, JWT, private keys)
- [x] **v0.3** — Custom YAML policy engine (`fusewall.yaml`), Human-in-the-Loop Dashboard Approvals (`Approve`/`Deny`), and cryptographically signed `SHA-256` / `HMAC-SHA256` audit reports + PDF compliance report
- [x] **v0.4** — Built-in Security Policy Packs (`sql-prod`, `pci-hipaa`, `k8s-terraform`, `workstation-strict`) & hardened local dashboard (`Host`/`Origin`/CSRF protection)
- [ ] **v0.5** — Per-tool rolling call budgets, format-preserving DLP placeholders, `default-deny` allowlist & `resources/read` policies, and OWASP MCP Security Testing Guide suite
- [ ] **v0.6** — Streamable HTTP reverse-proxy & Google Cloud Run sidecar / IAM bridge (`uvx fusewall --cloud-run https://...`)

## License

MIT — see [LICENSE](LICENSE).
