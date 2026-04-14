# AEGIS — AI-Enabled Governance for Infrastructure Security

An AI-powered CLI that autonomously reviews vulnerability data from the NVD, maps CVEs to enterprise system inventories, scores risk across five dimensions, and produces a ranked, phased upgrade plan respecting operational constraints.

> Security scanners tell you *what* is vulnerable. AEGIS tells you *what to patch first, when, and why*.

---

## How It Works

```
USER (commands or natural language)
  │
  ▼
aegis CLI (interactive REPL)
  │
  ▼
Orchestrator (intent routing)
  │
  ├── Agent 1: Vulnerability Ingester
  │     Loads system inventory → queries NVD API → LLM triages matches
  │
  ├── Agent 2: Risk Assessor
  │     Scores across 5 dimensions → LLM validates + adds justifications
  │
  └── Agent 3: Upgrade Planner
        Builds phased schedule → respects dependencies + maintenance windows
        LLM adds rollback plans and downtime estimates
```

### Risk Scoring Dimensions

| Dimension | What it measures |
|---|---|
| **Cyber Risk** | CVSS base score + known exploit availability |
| **Business Impact** | System criticality, users affected, revenue exposure |
| **Regulatory Exposure** | PCI-DSS, SOX, GDPR, HIPAA, SEC compliance impact |
| **Exploit Likelihood** | Attack complexity + active exploitation in the wild |
| **Blast Radius** | Downstream systems affected via dependency map |

---

## Setup

### Prerequisites

- Python 3.10+
- An LLM backend (see below)
- NVD API key (free — [request one here](https://nvd.nist.gov/developers/request-an-api-key))

### Install

```bash
# Clone
git clone https://github.com/HackedRico/obv-nara-box.git
cd obv-nara-box

# Create virtual environment
python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # macOS/Linux

# Install dependencies
pip install -r requirements.txt
pip install -e .

# Configure
cp .env.example .env
# Edit .env — set LLM_BACKEND, API keys, and NVD_API_KEY
```

### LLM Backend

Set `LLM_BACKEND` in `.env`:

| Backend | Config | Use case |
|---|---|---|
| `featherless` (default) | `FEATHERLESS_API_KEY=...` | OpenAI-compatible API with open-source models |
| `claude` | `ANTHROPIC_API_KEY=sk-...` | Best reasoning quality |
| `ollama` | `OLLAMA_MODEL=qwen2.5` | Free, local. Run `ollama pull qwen2.5` first |

---

## Usage

```bash
aegis
```

This opens an interactive REPL. Available commands:

| Command | What it does |
|---|---|
| `pipeline <inventory.yaml>` | **Full auto:** ingest → assess → plan in one command |
| `ingest <inventory.yaml>` | Load system inventory, pull CVEs from NVD, match vulns |
| `assess` | Score all matched vulnerabilities across 5 risk dimensions |
| `plan` | Generate a ranked, phased upgrade schedule |
| `report` | Display the full prioritization report |
| `export <file.json\|file.md>` | Export upgrade plan as JSON or Markdown |
| `status` | Show current session state |
| `help` | Show available commands |
| `exit` | End session |

### Typical Flow

```
# One command — full pipeline
aegis > pipeline samples/inventory.yaml

# Or step by step
aegis > ingest samples/inventory.yaml
aegis > assess
aegis > plan
aegis > report
aegis > export upgrade_plan.md
```

After running the pipeline, you can ask questions naturally:

- *"Which vulnerability should we patch first?"*
- *"What's the risk to our payment gateway?"*
- *"Which systems have regulatory exposure?"*
- *"Explain why log4j is ranked higher than the OpenSSL issue"*

The LLM sees your full session context and can answer in detail.

---

## Input Files

AEGIS reads three YAML files (see `samples/` for examples):

### System Inventory (`inventory.yaml`)

Describes your enterprise systems, their software components, criticality, and regulatory scope.

```yaml
systems:
  - name: "payment-gateway"
    criticality: "mission-critical"
    environment: "production"
    software:
      - name: "apache-httpd"
        version: "2.4.49"
        cpe: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    owner: "payments-team"
    users_affected: 50000
    regulatory: ["PCI-DSS", "SOX"]
```

### Dependency Map (`dependencies.yaml`)

Describes how systems depend on each other (used for blast radius scoring and upgrade ordering).

```yaml
dependencies:
  - system: "analytics-dashboard"
    depends_on: ["payment-gateway", "user-database"]
```

### Operational Constraints (`constraints.yaml`)

Defines maintenance windows, resource limits, and rollback policy.

```yaml
constraints:
  maintenance_windows:
    - name: "weekly-saturday"
      day: "Saturday"
      start: "02:00"
      end: "06:00"
      max_systems: 3
  it_resources:
    available_engineers: 4
    max_parallel_upgrades: 2
  rollback_policy: "mandatory"
```

Place all three files in the same directory. When you `ingest` the inventory, AEGIS automatically detects `dependencies.yaml` and `constraints.yaml` as siblings.

---

## Project Structure

```
aegis/
├── cli.py                     # Interactive REPL entry point
├── orchestrator.py            # Intent routing → agents
├── agents/
│   ├── ingester.py            # NVD API + inventory matching + LLM triage
│   ├── risk_assessor.py       # 5-dimension risk scoring + LLM review
│   └── upgrade_planner.py     # Phased upgrade scheduling + LLM justifications
└── utils/
    ├── llm_client.py          # Ollama / Claude / Featherless abstraction
    ├── llm_json.py            # Robust JSON parsing for LLM output
    ├── terminal_ui.py         # Rich-based terminal output
    └── config.py              # .env loading + validation

samples/
├── inventory.yaml             # Example enterprise system inventory
├── dependencies.yaml          # Example inter-system dependency map
└── constraints.yaml           # Example maintenance windows + resource limits
```

---

## Tech Stack

| Layer | Tools |
|---|---|
| CLI | Python, prompt_toolkit, Rich |
| LLM | Featherless (Phi-4-mini), Claude API, or Ollama |
| Vulnerability Data | NVD REST API v2.0 |
| Config | YAML (system inventory), .env (secrets) |

---

## Legal & Ethical Use

This tool queries the public NVD API and processes data you provide. It does not scan or probe any live systems. All vulnerability data comes from public CVE databases.
