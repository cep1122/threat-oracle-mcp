# ThreatOracle SBOM & Pre-Commit Gate MCP Server

Zero-dependency **Model Context Protocol (MCP)** server by **IC Neural Systems** connecting AI coding agents (Claude Desktop, Claude Code, Cursor, Windsurf, and Antigravity) to live **CISA Known Exploited Vulnerabilities (KEV)**, global cyber/geopolitical/AI/market telemetry, local dependency/SBOM auditing, and a deterministic **AgentShield Pre-Commit Policy Gate**.

## Capabilities (5 MCP Tools)

| Tool | Purpose |
| --- | --- |
| `get_live_threat_brief` | Live sanitized cyber, CISA KEV, NATO/defense geopolitics, AI, and US markets telemetry from `https://www.icneuralsystems.com/api/cyber-oracle` |
| `check_cisa_kev` | Real-time search across the official CISA KEV catalog by CVE ID, vendor, or product |
| `audit_project_dependencies` | Read-only local audit of `package.json`, `requirements.txt`, `pyproject.toml`, or CycloneDX/SPDX SBOM JSON for unpinned versions and active CISA KEV matches |
| `evaluate_agent_action_gate` | Deterministic pre-commit containment gate enforcing hard USD session spend cages, destructive-action blocks, UUID nonces, and SHA-256 receipts (`< 2ms`) |
| `get_first_mover_signals` | Actionable security and engineering opportunity signals mapped from live world events |

## Quick Start (Zero `pip install` Required)

Requires **Python 3.11+** (pure Python standard library, zero external packages).

### 1. Clone

```bash
git clone https://github.com/cep1122/threat-oracle-mcp.git
cd threat-oracle-mcp
```

### 2. Add to Your MCP Client (`mcpServers`)

Works out of the box with Claude Desktop, Cursor, Windsurf, and Antigravity:

```json
{
  "mcpServers": {
    "threat-oracle": {
      "command": "python",
      "args": ["/ABS/PATH/TO/threat-oracle-mcp/server.py"]
    }
  }
}
```

## Security Guarantees

- **Anti-Prompt-Injection Sanitization:** External feed titles and descriptions are stripped of HTML, code fences, control characters, and instruction-like triggers before reaching your model context.
- **Read-Only Local Manifest Inspection:** `audit_project_dependencies` rejects binary payloads and files larger than 2 MB; it never executes project scripts or modifies files.
- **Deterministic Pre-Commit Gate:** `evaluate_agent_action_gate` applies pure mathematical spend ceilings (`session_spend_usd + estimated_cost_usd <= max_session_budget_usd`) and destructive-command rules with cryptographic SHA-256 audit receipts.
- **Zero Telemetry Exfiltration & Zero Paid Keys:** 100% free public intelligence endpoints; no customer data ever leaves your machine.

## Testing

```bash
python -m pytest tests/test_server.py -v
```

---

Built by **IC Neural Systems** · Live Threat Oracle & Enterprise Agent Governance at [https://www.icneuralsystems.com](https://www.icneuralsystems.com)
