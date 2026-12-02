<div align="center">

# Kavach (कवच)

**A verified application coupling map & standards-grounded security audit workflow for AI coding agents.**

[![CI](https://github.com/Mayurkhalse/Kavach/actions/workflows/ci.yml/badge.svg)](https://github.com/Mayurkhalse/Kavach/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)

[User Guide](USERGUIDE.md) · [Architecture & Design](ARCHITECTURE.md) · [MCP Tools](#mcp-integration) · [CLI Reference](USERGUIDE.md#cli-quick-reference)

</div>

---

## Why Kavach?

AI coding agents write code faster than humans can review it, and they explore repositories by grepping:

- **No structural map:** Nobody has a trustworthy picture of which React component calls which API route, which middleware guards it, or which database table it mutates.
- **Unstructured security reviews:** Asking an agent to *"review this repo for vulnerabilities"* has no coverage guarantee, no standards mapping, and no verification that cited code evidence is real.

**Kavach** solves both with two pillars sharing one SQLite graph:

1. **The Map** — Deterministically parses source files (`tree-sitter` for JS/TS/JSX/TSX, `ast` for Python) into an evidence-backed coupling graph (`UI → ApiCall → Endpoint → Middleware → Handler → Model/DataStore`).
2. **The Shield** — Orchestrates a security audit *performed by your coding agent* against **OpenCRE**-grounded checks, enforcing SHA-256 snippet hash validation and reporting honest coverage + `NOT_ASSESSED` items.

---

## Key Features

- **Zero-LLM, local-first scanning:** Kavach never calls an LLM or executes target code; it writes only inside `.kavach/` (plus explicit `init` agent config files).
- **Cross-boundary API linking:** Normalises URLs (`:id`, `{id}`, `<int:id>`, `[id]`, `${id}`) into a segment trie and links frontend `fetch`/`axios` calls to Express and FastAPI endpoints with confidence scores.
- **Interactive offline HTML map:** Self-contained SVG layered viewer (`.kavach/out/graph.html`) with click-to-trace, confidence styling, and public/guarded endpoint highlighting.
- **OpenCRE standards by reference:** Checks map to OpenCRE IDs, OWASP ASVS, CWE, and Cheat Sheets via a bundled offline snapshot.
- **Anti-hallucination evidence validator:** Rejects agent audit submissions if cited files, line ranges, or whitespace-normalised SHA-256 snippet hashes do not match the repository.
- **Harness-neutral:** Works over **MCP (stdio)** and **CLI (`--json`)** for Claude Code, Codex, and Antigravity.

---

## Quick Start

### 1. Install

```bash
pip install -e .
# or with uv:
uv pip install -e .
```

### 2. Initialize & Scan a Repository

```bash
cd /path/to/your-app
kavach init --agent all --yes
kavach scan
```

### 3. View the Coupling Map

```bash
# Generate and open the interactive offline HTML map
kavach graph --format html --open

# Or trace a specific UI component / endpoint in the terminal
kavach trace UserList
```

### 4. Run a Security Audit (with your AI Agent or CLI)

```bash
kavach audit plan --profile quick
# Your agent runs: kavach_audit_next -> inspect files -> kavach_audit_submit -> kavach_audit_report
```

---

## Supported Stacks (v0.1 MVP)

| Layer | Currently Supported |
|---|---|
| **Frontend** | React (components, hooks, JSX composition), `fetch`, `axios` |
| **Backend** | Express (routes, router mounts, middleware, raw SQL), FastAPI (routes, `APIRouter`, `Depends`, outbound `requests`/`httpx`) |
| **Data & Config** | SQLAlchemy (models, ORM & raw SQL), raw SQL queries in Express, `.env*` keys (values never stored) |
| **Standards** | Bundled OpenCRE snapshot (14 CREs covering 17 checks across authn/authz, injection, data protection, config, resilience) |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design specification and P1–P4 roadmap.

---

## MCP Integration

`kavach init` configures `.mcp.json` and agent instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`) so your coding agent can call:

- **Graph tools:** `kavach_scan`, `kavach_graph_summary`, `kavach_find_node`, `kavach_node`, `kavach_neighbors`, `kavach_trace`, `kavach_impact`, `kavach_endpoint`, `kavach_unresolved`, `kavach_resolve_unresolved`, `kavach_render`
- **Audit tools:** `kavach_audit_plan`, `kavach_audit_next`, `kavach_audit_submit`, `kavach_audit_status`, `kavach_audit_report`
- **Standards tools:** `kavach_standard_lookup`, `kavach_standard_search`

---

## Documentation

- **[USERGUIDE.md](USERGUIDE.md)** — Complete step-by-step usage guide, graph visualization walkthrough, audit loop examples, and CLI reference.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Full design document, data model, resolver ladder, validation rules, and roadmap.
- **[NOTICE](NOTICE)** & **[LICENSE](LICENSE)** — Apache-2.0 license and third-party attributions (OpenCRE, OWASP, CWE).
