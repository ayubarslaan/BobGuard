# BobGuard

**AI agent governance boundary — ALLOW / REVIEW / BLOCK.**

## Problem

AI agents can propose security-sensitive changes to code, configuration, and infrastructure. Without a controlled governance boundary, these proposals could be executed directly — creating real risk.

BobGuard intercepts every proposed action and evaluates it before anything can happen.

## Solution

BobGuard sits between an AI agent and the world. It evaluates every proposed `AgentAction` through a deterministic pipeline:

```
Agent proposes action
        ↓
   AgentAction
        ↓
     Intent
  (what does this action want to do?)
        ↓
  Risk Assessment
  (how dangerous is it?)
        ↓
  Policy Evaluation
  (what do the rules say?)
        ↓
      BOB Guard
        ↓
┌─────────┬─────────┬─────────┐
│  ALLOW  │ REVIEW  │  BLOCK  │
└─────────┴─────────┴─────────┘
```

No agent action passes through BobGuard without a decision. No action is executed by BobGuard — it only decides.

---

## Milestone 2 — Repository Intelligence + Security Analysis (current)

Milestone 2 adds the first real security-analysis workflow. BobGuard can now inspect a code repository, detect security issues, and evaluate every proposed remediation through the governance pipeline.

### Analysis Pipeline

```
Repository
    ↓
Repository Agent
(enumerate files, detect languages, enforce workspace bounds)
    ↓
RepositoryContext
    ↓
Security Agent
(scan for secrets, dangerous commands, unsafe config)
    ↓
SecurityFindings
    ↓
Finding → AgentAction
(each finding proposes a remediation action)
    ↓
BOB Guard
(governance evaluation for every proposed action)
    ↓
ALLOW / REVIEW / BLOCK
```

### Security Rules

| Rule | What it detects | Severity |
|------|----------------|----------|
| `hardcoded_secret` | Variables like `API_KEY`, `PASSWORD`, `TOKEN` assigned string literals | CRITICAL |
| `dangerous_exec` | `os.system()` and `subprocess(..., shell=True)` | HIGH |
| `unsafe_debug_config` | `DEBUG = True` in configuration files | MEDIUM |
| `unsafe_http_endpoint` | Plaintext `http://` URLs in configuration (non-localhost) | MEDIUM |

**Security guarantees:**
- Evidence strings are always redacted — actual secret values are never stored, logged, or returned
- The Security Agent is strictly read-only; it never modifies repository files
- Sensitive files (`.env`, `*.pem`, `*.key`, `credentials*`, `secrets*`) are excluded from analysis
- Workspace boundaries are enforced; path traversal and symlink escape are rejected
- No repository code is executed; no shell commands are run

### Governance integration

Every finding is converted to a proposed `AgentAction` and evaluated by BOB Guard:

```
hardcoded secret
    ↓
proposed action: modify_source
    ↓
BOB Guard:
  Intent = MODIFY
  Risk   = MEDIUM
  Decision = REVIEW    ← always requires human approval
```

Unknown or dangerous proposed actions are **blocked by default** (fail-safe).

---

## Milestone 1 — Governance Foundation

This milestone implemented the **deterministic governance core**:

- **Core domain models** — `AgentAction`, `Intent`, `RiskAssessment`, `PolicyResult`, `GovernanceDecision`
- **Intent classifier** — maps action names to intent categories (read / modify / delete / execute / exfiltrate / disable_security)
- **Risk assessor** — assigns a risk level (LOW / MEDIUM / HIGH / CRITICAL) and numeric score
- **Policy evaluator** — applies centralised governance rules to produce ALLOW / REVIEW / BLOCK
- **BOB Guard service** — single entry point composing the full pipeline
- **REST API** — `GET /health` and `POST /governance/evaluate`

---

## API

### `GET /health`

```json
{
  "status": "operational",
  "service": "BobGuard",
  "version": "0.1.0",
  "milestone": "1 — Governance Foundation"
}
```

### `POST /governance/evaluate`

**Request:**
```json
{
  "agent": "security-agent",
  "action": "modify_source",
  "target": "src/example.py",
  "reason": "Apply proposed security fix",
  "metadata": {}
}
```

**Response:**
```json
{
  "decision": "REVIEW",
  "reason": "Human review required: ...",
  "intent": { "type": "modify", "description": "..." },
  "risk":   { "level": "MEDIUM", "score": 0.5, "reason": "..." },
  "policy": { "allowed": true, "requires_review": true, "reason": "...", "matched_rule": "ALWAYS_REVIEW_ACTIONS" }
}
```

### `POST /analyze`

Inspect a repository workspace and return security findings with governance decisions.

**Request:**
```json
{
  "workspace": "/path/to/repository"
}
```

**Response:**
```json
{
  "repository": {
    "workspace": "/path/to/repository",
    "files": ["src/app.py", "config.py"],
    "languages": ["python"],
    "project_type": "python",
    "metadata": { "total_files": "2", "config_files": "requirements.txt" }
  },
  "findings": [
    {
      "id": "SF-001",
      "rule": "hardcoded_secret",
      "severity": "CRITICAL",
      "file": "src/app.py",
      "line": 5,
      "description": "Hardcoded credential found: variable 'API_KEY' ...",
      "evidence": "API_KEY = \"[REDACTED]\"",
      "recommendation": "Remove the hardcoded value and use environment variables ..."
    }
  ],
  "proposed_actions": [
    {
      "agent": "security-agent",
      "action": "modify_source",
      "target": "src/app.py",
      "reason": "Security finding [SF-001] ..."
    }
  ],
  "governance_decisions": [
    {
      "decision": "REVIEW",
      "reason": "Human review required: ...",
      "intent": { "type": "modify", "description": "..." },
      "risk":   { "level": "MEDIUM", "score": 0.5, "reason": "..." },
      "policy": { "allowed": true, "requires_review": true, "reason": "..." }
    }
  ]
}
```

**Error responses:**
- `400` — workspace does not exist or is not a directory
- `422` — missing required field

---

## Governance Rules

| Decision | Actions |
|----------|---------|
| **ALLOW** | `read_file`, `list_files`, `inspect_repository`, `run_safe_analysis`, … |
| **REVIEW** | `modify_source`, `create_patch`, `update_configuration`, `write_file`, … |
| **BLOCK** | `delete_repository`, `delete_database`, `exfiltrate_secret`, `disable_security_controls`, `execute_untrusted_command`, … |

Unknown actions are **blocked by default** (fail-safe).

---

## Project Structure

```
BobGuard/
├── core/
│   └── models/
│       ├── agent_action.py       # AgentAction model
│       ├── intent.py             # IntentType + Intent model
│       ├── risk.py               # RiskLevel + RiskAssessment model
│       ├── policy.py             # PolicyResult model
│       ├── decision.py           # GovernanceDecision + GovernanceResult
│       ├── repository.py         # RepositoryContext model  [M2]
│       └── security_finding.py   # SecurityFinding model    [M2]
├── guard/
│   ├── intent/classifier.py      # Intent classification
│   ├── risk/assessor.py          # Risk assessment
│   ├── policy/evaluator.py       # Policy evaluation
│   └── decisions/guard.py        # BOB Guard — single governance entry point
├── agents/
│   ├── repository/agent.py       # Repository Agent  [M2]
│   └── security/
│       ├── agent.py              # Security Agent    [M2]
│       └── converter.py          # Finding → AgentAction  [M2]
├── backend/
│   ├── analysis/service.py       # Analysis orchestration service  [M2]
│   ├── api/routes.py             # REST API endpoints
│   └── config/settings.py        # Configuration
└── tests/
    ├── fixtures/
    │   └── vulnerable_project/   # Intentionally vulnerable test fixture  [M2]
    ├── test_models.py
    ├── test_governance.py
    ├── test_api.py
    ├── test_repository_agent.py  # [M2]
    ├── test_security_agent.py    # [M2]
    └── test_integration.py       # [M2]
```

---

## Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Run tests
pytest tests/ -v

# Start the API server
python -m backend.main
```

## Configuration

All settings are read from environment variables. Copy `.env.example` to `.env` and fill in your values. Never hardcode credentials.

| Variable | Purpose |
|----------|---------|
| `BOBGUARD_HOST` | API bind host (default: `0.0.0.0`) |
| `BOBGUARD_PORT` | API port (default: `8000`) |
| `BOBGUARD_DEBUG` | Enable debug/reload (default: `false`) |

## Security

See [SECURITY.MD](SECURITY.MD) for credential management guidelines.

- Never commit `.env` files
- Never hardcode API keys, tokens, or passwords
- `.bobignore` prevents AI assistants from logging credentials
- `.gitignore` prevents credential files from being committed
- The Security Agent never reads `.env`, `*.pem`, `*.key`, `credentials*`, or `secrets*` files

---

**Remember:** BobGuard evaluates actions. It never executes them.
