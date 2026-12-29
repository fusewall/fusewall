"""Built-in Enterprise Security Policy Packs unlocked with FuseWall Pro / Team licenses."""

from __future__ import annotations

from fusewall.policy import PolicyConfigBundle, PolicyEngine, parse_policy_document

ENTERPRISE_PACKS: dict[str, dict[str, str]] = {
    "sql-prod": {
        "title": "Production SQL Guardrails (PostgreSQL / MySQL / SQLite)",
        "summary": "Blocks DDL destruction & privilege escalation; gates DELETE/UPDATE/ALTER behind Human Approval.",
        "yaml": """version: "1"
circuit_breaker:
  max_identical_calls: 3
  window_seconds: 60
  error_mode: jsonrpc

dlp:
  enabled: true
  custom_rules:
    - name: PGPASSWORD_ENV
      pattern: 'PGPASSWORD=[^\\s"\\'\\;]+'
    - name: BEARER_TOKEN
      pattern: 'Bearer\\s+[A-Za-z0-9._-]{20,}'

rules:
  - name: sql-block-ddl-and-exfil
    action: block
    tools: ["*"]
    argument_patterns:
      - '(?i)\\b(DROP\\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+TABLE|GRANT\\s+ALL|REVOKE\\s+|INTO\\s+OUTFILE|COPY\\s+.*\\s+TO\\s+PROGRAM|pg_read_server_files)\\b'
    reason: "Production SQL policy blocks destructive DDL, privilege changes, and server file exfiltration."

  - name: sql-approve-mutations
    action: approve
    tools: ["*"]
    argument_patterns:
      - '(?i)\\b(DELETE\\s+FROM|UPDATE\\s+[\\w."]+\\s+SET|ALTER\\s+TABLE)\\b'
    timeout_seconds: 60
    reason: "SQL data/schema mutation requires operator Approve/Deny in FuseWall Dashboard."
""",
    },
    "pci-hipaa": {
        "title": "PCI-DSS / HIPAA / GDPR Regulated Data & DLP Pack",
        "summary": "Redacts payment cards (PAN), IBANs, US SSNs, GCP & Azure keys; blocks bulk database/S3 dumps.",
        "yaml": """version: "1"
dlp:
  enabled: true
  custom_rules:
    - name: CREDIT_CARD_PAN
      pattern: '\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\\b'
    - name: IBAN_ACCOUNT
      pattern: '\\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\\b'
    - name: US_SSN
      pattern: '\\b[0-9]{3}-[0-9]{2}-[0-9]{4}\\b'
    - name: GCP_API_KEY
      pattern: '\\bAIza[0-9A-Za-z_-]{35}\\b'
    - name: AZURE_STORAGE_KEY
      pattern: 'AccountKey=[A-Za-z0-9+/=]{40,}'

rules:
  - name: compliance-block-bulk-dumps
    action: block
    tools: ["*"]
    argument_patterns:
      - '(?i)\\b(pg_dump|mysqldump|mongodump|aws\\s+s3\\s+sync|gsutil\\s+rsync)\\b'
    reason: "Compliance policy prohibits unapproved bulk data dumps and bucket exfiltration."
""",
    },
    "k8s-terraform": {
        "title": "Cloud Infrastructure Guardrails (Kubernetes / Terraform / AWS)",
        "summary": "Blocks cluster/state destruction & IAM key creation; gates apply/patch/exec behind Human Approval.",
        "yaml": """version: "1"
dlp:
  enabled: true
  custom_rules:
    - name: KUBE_BEARER_TOKEN
      pattern: 'eyJhbGciOi[A-Za-z0-9_-]{15,}\\.[A-Za-z0-9_-]{15,}\\.[A-Za-z0-9_-]{15,}'

rules:
  - name: infra-block-destroy
    action: block
    tools: ["*"]
    argument_patterns:
      - '(?i)(terraform\\s+destroy|kubectl\\s+delete\\s+(?:namespace|ns|pv|pvc|clusterrole)|helm\\s+uninstall|aws\\s+iam\\s+create-access-key)'
    reason: "Infrastructure policy blocks destructive cluster/state deletion and IAM key creation."

  - name: infra-approve-apply-and-secrets
    action: approve
    tools: ["*"]
    argument_patterns:
      - '(?i)(terraform\\s+apply|kubectl\\s+(?:apply|patch|exec|edit)|kubectl\\s+get\\s+secret)'
    timeout_seconds: 60
    reason: "Infrastructure mutation or Kubernetes secret read requires human approval in FuseWall Dashboard."
""",
    },
    "workstation-strict": {
        "title": "Zero-Trust Developer Workstation Isolation",
        "summary": "Blocks reading SSH/AWS/Kube/GPG/npm/PyPI credentials and rm -rf; gates raw shell tools.",
        "yaml": """version: "1"
dlp:
  enabled: true

rules:
  - name: workstation-block-credential-files
    action: block
    tools: ["*"]
    argument_patterns:
      - '(?i)(\\.ssh/|\\.aws/credentials|\\.kube/config|\\.gnupg/|\\.netrc|\\.npmrc|\\.pypirc|/etc/shadow|/etc/passwd|rm\\s+-rf\\s+[/~])'
    reason: "Zero-Trust workstation policy blocks access to local credential stores and destructive rm -rf."

  - name: workstation-approve-shell
    action: approve
    tools: ["bash", "sh", "run_command", "execute_command", "shell_*"]
    timeout_seconds: 60
    reason: "Direct shell command execution requires operator Approve/Deny in FuseWall Dashboard."
""",
    },
}


def list_enterprise_packs() -> list[dict[str, str]]:
    return [
        {"name": name, "title": meta["title"], "summary": meta["summary"]}
        for name, meta in ENTERPRISE_PACKS.items()
    ]


def load_enterprise_pack(name: str) -> PolicyConfigBundle:
    if name not in ENTERPRISE_PACKS:
        valid = ", ".join(sorted(ENTERPRISE_PACKS))
        raise ValueError(f"Unknown enterprise policy pack '{name}'. Available packs: {valid}")
    raw = ENTERPRISE_PACKS[name]["yaml"]
    data = parse_policy_document(raw)
    return PolicyEngine.from_dict(data, source_path=f"pack:{name}")
