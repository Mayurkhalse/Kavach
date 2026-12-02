# Kavach User Guide

This guide walks you through installing **Kavach**, scanning a repository, exploring the coupling map, connecting AI coding agents via MCP, and running a verified security audit.

---

## 1. Installation & Environment Check

Kavach requires **Python 3.11+**.

```bash
# Clone and install in editable mode (or install the built wheel via pip/pipx)
git clone https://github.com/Mayurkhalse/Kavach.git
cd Kavach
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
```

Verify your installation and the bundled OpenCRE standards snapshot:

```bash
kavach --json doctor
```

Expected output:

```json
{
  "kavach_version": "0.1.0",
  "python": "3.11.0",
  "repo": "/path/to/repo",
  "graph_exists": false,
  "standards_cre_count": 14,
  "catalog_lint_errors": [],
  "optional_scanners": {
    "semgrep": false,
    "gitleaks": false,
    "osv-scanner": false
  }
}
```

---

## 2. Initializing a Target Repository

Navigate to the repository you want to map and audit, then run `kavach init`:

```bash
cd /path/to/your-project
kavach init --agent all --yes
```

What this creates:
1. `kavach.toml` — Project configuration (excluded paths, sensitive models, intentionally public endpoints, CI gate thresholds).
2. `.kavach/` — Local working directory (added to `.gitignore` automatically).
3. Agent integration files (wrapped in `<!-- kavach:begin -->` / `<!-- kavach:end -->` markers so `init` is idempotent):
   - `AGENTS.md` (generic + Codex + Antigravity)
   - `CLAUDE.md` & `.claude/skills/kavach/SKILL.md` (Claude Code)
   - `.agent/skills/kavach/SKILL.md` (Antigravity)
   - `.mcp.json` (MCP server entry running `kavach serve`)

To cleanly remove Kavach blocks from agent files later:

```bash
kavach init --remove
```

---

## 3. Scanning the Codebase (The Map)

Run a scan to extract facts and build the coupling graph in `.kavach/graph.sqlite`:

```bash
kavach scan
```

### What `kavach scan` outputs

```text
Scan complete (42 ms) — scan_id: 2026-12-02T17:00:00Z-a1b2c3
Files: 4 indexed, 0 reused, 0 errors
Nodes: {'Component': 1, 'ApiCall': 2, 'Endpoint': 3, 'Handler': 3, 'Middleware': 1, 'DataStore': 1}
Coverage: UI calls linked 100.0%, Endpoints handled 100.0%
```

Add `--json` before `scan` (`kavach --json scan`) for machine-readable output.

### Incremental vs. Full Scans
- By default, `kavach scan` hashes every file with `blake2b` and reuses cached facts for unchanged files.
- To force a full re-extraction from scratch, run:

```bash
kavach scan --full
```

---

## 4. How Results & Graphs Are Displayed

Kavach supports **five** ways to view the coupling graph:

### 4.1 Interactive Offline HTML Map (Recommended)

```bash
kavach graph --format html --open
```

This writes a single self-contained file to `.kavach/out/graph.html` (no network requests, strict Content Security Policy) and opens it in your browser.

**How the HTML viewer displays the graph:**
- **4 Left-to-Right Layer Columns:**
  1. **UI:** `Component`, `Hook`, `Page`, `ApiClient`
  2. **API:** `ApiCall`, `Endpoint`
  3. **Backend:** `Middleware`, `Handler`, `Service`
  4. **Data / Async / Ext:** `Model`, `DataStore`, `Queue`, `Job`, `ExternalService`, `EnvVar`, `InfraUnit`
- **Confidence Line Styles:**
  - **Solid line:** High confidence (`>= 0.80`)
  - **Dashed line:** Medium / inferred confidence (`0.50 – 0.79`)
  - **Dotted line:** Low confidence (`< 0.50`) — can be hidden using the **"Hide <0.50 conf"** checkbox
- **Security Posture Borders on Endpoints:**
  - **Amber border:** `public_candidate = true` (no `authn` middleware detected in chain)
  - **Green border:** `public_candidate = false` (guarded by `authn` middleware)
- **Click-to-Trace:** Click any node to highlight its entire upstream caller chain and downstream data/external dependencies while dimming unrelated nodes. The right sidebar shows file/line metadata, JSON attributes, and a **"Copy as agent context"** button.
- **Filters & Deep Links:** Filter by node kind or search text, or link directly to a node via `#node=<id>`.

### 4.2 Mermaid Flowchart

```bash
kavach graph --format mermaid
```

Prints a `flowchart LR` diagram grouped into layer subgraphs (`UI`, `API`, `Backend`, `Data`, etc.) with confidence labels on edges (`-->` for high confidence, `-.->` for inferred). You can paste this directly into Markdown or GitHub PRs.

### 4.3 Terminal Request-Path Trace

```bash
kavach trace UserList
# Or filter by target kind:
kavach trace UserList --to DataStore
```

Prints each discovered end-to-end chain directly in your terminal:

```text
[1] Component:UserList -> ApiCall:GET /api/users -> Endpoint:GET /api/users -> Handler:listUsers -> DataStore:users
```

### 4.4 Reverse-Dependency Impact

```bash
kavach impact endpoint:GET:/api/users
```

Lists all upstream nodes (API calls, React components, hooks) that depend on the target node.

### 4.5 JSON, DOT, and GraphML Exports

```bash
kavach graph --format json --out graph.json
kavach graph --format dot --out graph.dot
kavach graph --format graphml --out graph.graphml
```

- **JSON** includes `schema_version`, `scan_id`, `nodes[]`, `edges[]` (with `evidence` file/line/hash), `unresolved[]`, and `stats`.
- **DOT / GraphML** can be opened in Graphviz, Gephi, or yEd.

### Choosing a Subgraph View

All `kavach graph` commands accept `--view`:
- `overview` (default) — Architectural layers (excludes raw `File` and `Package` nodes)
- `ui-api` — Only `Component`, `Hook`, `ApiClient`, `ApiCall`, and `Endpoint`
- `request-path` / `endpoint` — Neighborhood around `--focus <node_id>`
- `impact` — Reverse-reachable nodes from `--focus <node_id>`

---

## 5. Inspecting Unresolved Links

If Kavach encounters a dynamic URL it cannot match deterministically (e.g., `fetch(\`/api/\${resource}/\${id}\`)`), it records an open item in `unresolved`:

```bash
kavach unresolved list
```

Coding agents can resolve or dismiss these items via the MCP tool `kavach_resolve_unresolved` by supplying verified file/line/hash evidence.

---

## 6. Using Kavach with AI Coding Agents (MCP)

Start the MCP server manually (or let your harness launch it via `.mcp.json`):

```bash
kavach serve
```

### Debugging Workflow
When you ask your agent *"Why does Save Profile return 500?"*:
1. The agent calls `kavach_find_node` or `kavach_endpoint` instead of grepping.
2. It calls `kavach_trace` to see the exact `Component → ApiCall → Endpoint → Middleware → Handler → DataStore` path.
3. It reads only the files and line ranges cited by the graph.

### Security Audit Workflow
When you ask your agent *"Run a Kavach security audit"*:
1. **Plan:** `kavach_audit_plan(profile="standard")` (or `"quick"`, `"deep"`, `"resilience"`).
2. **Loop:** `kavach_audit_next` returns a batch of nodes, pre-computed graph facts (e.g., `authn_in_chain: false`), OpenCRE standards refs, and `files_to_read`.
3. **Assess & Submit:** The agent inspects the listed files and calls `kavach_audit_submit` with:
   - One `NodeAssessment` (`pass`, `fail`, `uncertain`, `not_applicable`) per node in scope
   - `FindingSubmission` items for any failures, with `Evidence(file, start_line, end_line, snippet_sha256)`
4. **Validation:** Kavach verifies every evidence item's file path, line bounds, and whitespace-normalised SHA-256 hash. Fabricated or stale hashes are **rejected** with structured errors.
5. **Second-Pass Verification:** For `high` or `critical` findings, Kavach creates a fresh `verify` task without the original rationale to confirm or refute the finding.
6. **Report:** `kavach_audit_report(run_id, format="md")` writes the final report.

---

## 7. Running Audits & CI Gates from the CLI

You can also drive or inspect audits from the command line:

```bash
# 1. Plan an audit run
kavach --json audit plan --profile quick

# 2. Fetch the next task payload
kavach audit next --run <run_id> --count 1

# 3. Submit a TaskResult JSON file
kavach audit submit --task <task_id> --file result.json

# 4. Check progress and surface coverage
kavach audit status --run <run_id>

# 5. Generate reports (md | html | json | sarif)
kavach audit report --run <run_id> --format md
kavach audit report --run <run_id> --format sarif

# 6. Compare two audit runs (new, fixed, persistent findings)
kavach audit diff <run_a> <run_b>

# 7. Enforce a CI gate (exits non-zero if breached)
kavach audit gate --run <run_id> --fail-on high --min-coverage 70
```

### What the Audit Report Shows
Reports are saved under `.kavach/out/audit/<run_id>/` and contain:
1. **Header & Disclaimer:** Scope statement noting this is a source/config review, not a load test or guarantee.
2. **Executive Summary:** Finding counts by severity, endpoints count, public candidates, surface coverage %, and evidence integrity %.
3. **Findings:** Sorted by severity, showing severity derivation, OpenCRE/ASVS/CWE references, verified file/line/snippet evidence, verification status, and remediation.
4. **Resilience Posture Matrix:** Per-attack-class posture (`INDICATORS_PRESENT`, `PARTIAL`, `INDICATORS_MISSING`, `NOT_ASSESSED`) with explicit runtime gaps.
5. **Not Assessed Appendix:** Every `runtime_only`, `out_of_budget`, or `rejected_after_retries` item.
6. **Dismissed After Verification:** Findings refuted during the second-pass verification step.

---

## 8. Browsing Standards & Checks

```bash
# List all security checks in the catalog
kavach check list

# Lint all checks against the pinned OpenCRE snapshot
kavach check lint

# Look up an OpenCRE ID or search by keyword
kavach standards show 270-568
kavach standards show SQL

# Import a custom OpenCRE JSON snapshot
kavach standards sync --from-file my-opencre.json
```

---

## 9. Configuration (`kavach.toml`)

You can customize Kavach in `kavach.toml` (or override via `KAVACH_<SECTION>__<KEY>` environment variables):

```toml
[project]
name = "my-app"
stacks = ["auto"]

[scan]
exclude = ["**/*.test.*", "**/__tests__/**", "storybook-static/**"]
max_file_bytes = 1000000

[graph]
min_confidence_display = 0.5
mermaid_max_nodes = 150
viewer_max_visible = 2000

[audit]
profile = "standard"
max_attempts = 3
sensitive_models = ["User", "Payment", "Token"]
public_endpoints = ["GET:/health", "POST:/auth/login"]

[audit.gate]
fail_on = "high"
min_coverage = 70

[privacy]
store_snippets = true
max_snippet_chars = 400
mask_secret_like = true
```

---

## 10. CLI Quick Reference

Global flags (must appear **before** the subcommand):
`--repo PATH`, `--json`, `--quiet`, `-v/-vv`, `--config PATH`

| Command | Purpose |
|---|---|
| `kavach init [--agent ...] [--yes] [--remove]` | Initialize config, `.kavach/`, and agent harness files |
| `kavach scan [--full]` | Scan repo and build/update `.kavach/graph.sqlite` |
| `kavach graph [--view V] [--format F] [--focus ID] [--out PATH] [--open]` | Render graph (`html`, `mermaid`, `json`, `dot`, `graphml`) |
| `kavach trace <query> [--to KIND] [--depth N]` | Trace request paths in the terminal |
| `kavach impact <node_id> [--depth N]` | Show reverse-dependency impact |
| `kavach unresolved list` | List open unresolved call sites |
| `kavach standards sync / show` | Manage and query OpenCRE snapshot |
| `kavach check list / lint` | List and validate security check catalog |
| `kavach audit plan / next / submit / status / report / diff / gate` | Run and inspect security audits |
| `kavach serve [--transport stdio]` | Start MCP server |
| `kavach doctor` | Check environment, OpenCRE snapshot, and scanners |
| `kavach clean [--all]` | Clean `.kavach/out/` or entire `.kavach/` |

Exit codes: `0` ok, `1` error, `2` usage error, `3` validation/gate failure, `4` standards missing/invalid, `5` graph missing (run `kavach scan`).
