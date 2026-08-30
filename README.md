# BobGuard

**AI agent governance boundary — ALLOW / REVIEW / BLOCK.**

BobGuard governs agent actions and permits controlled remediation only when governance and approval requirements are satisfied.

## Problem

AI agents can propose security-sensitive changes to code, configuration, and infrastructure. Without a controlled governance boundary, these proposals could be executed directly — creating real risk.

BobGuard intercepts every proposed action, evaluates it, and permits execution only when governance rules and (where required) human approval are both satisfied.

---

## Architecture

```
AI Agent
    ↓
Security Finding
    ↓
Remediation Proposal
    ↓
BOB Guard
    ↓
┌─────────┬─────────┬─────────┐
│  ALLOW  │ REVIEW  │  BLOCK  │
└─────────┴─────────┴─────────┘
    ↓           ↓          ↓
  Execute   Approval    BLOCKED
    ↓           ↓         (permanent)
  Verify    Execute
              ↓
            Verify
```

**Security invariant:** `BLOCK + APPROVED = BLOCK`.
Human approval can never override a governance BLOCK.

The patch executor is bounded — it applies only one hardcoded deterministic strategy and enforces strict workspace, path-traversal, symlink, and sensitive-file guards. Verification (tests + re-scan) is a separate step from patch execution.

Secrets are always redacted before they reach any finding, proposal, action, API response, or UI.

---

## Milestones

| Milestone | Description | Status |
|-----------|-------------|--------|
| M1 | Governance Foundation | ✅ |
| M2 | Security Analysis | ✅ |
| M3 | Governed Remediation | ✅ |
| M4 | Governance Control Plane | ✅ |

---

## Milestone 4 — Governance Control Plane

M4 adds an operator-facing dashboard and read-only state API on top of the existing M3 governed remediation lifecycle.

### New API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/dashboard` | Aggregate governance statistics |
| `GET` | `/remediations` | List all submitted remediation states |
| `GET` | `/remediations/{approval_id}` | Single remediation lifecycle state |
| `GET` | `/ui` | Operator dashboard (HTML) |

### Dashboard

The dashboard (`GET /ui`) is served as a self-contained HTML page. It displays:

- **Aggregate tiles** — total findings, critical/high counts, pending approvals, governance blocks
- **Findings table** — finding ID, rule, severity, file:line, governance decision, approval state, execution status, verification status
- **Remediation detail panel** — full lifecycle view on row click:
  ```
  Finding → Proposal → Governance → Approval → Execution → Verification
  ```
- **Approval queue** — for REVIEW decisions, shows Approve / Reject buttons that call the existing backend API
- **Verification view** — shows test results, re-scan result, and final status
- **Security invariant banner** — clearly displays that BLOCK cannot be overridden

**All governance decisions come from the backend. The UI never duplicates or overrides governance logic.**

---

## Milestone 3 — Governed Remediation

M3 implements the complete governed remediation lifecycle:

```
SecurityFinding
    ↓ propose()
RemediationProposal
    ↓ proposal_to_action()
AgentAction
    ↓ guard.evaluate()
GovernanceResult (ALLOW / REVIEW / BLOCK)
    ↓
ApprovalGate (PENDING)
    ↓ [human approves via POST /remediation operation=approve]
APPROVED
    ↓ PatchExecutor.execute()
ExecutionResult (SUCCESS / REJECTED / ERROR)
    ↓ verify_remediation()
VerificationResult (PASSED / FAILED)
```

### Execution rules (enforced server-side)

| Governance | Approval | Execution |
|-----------|----------|-----------|
| BLOCK | any | ❌ Always blocked |
| REVIEW | PENDING | ❌ Blocked — awaiting approval |
| REVIEW | REJECTED | ❌ Blocked — rejected |
| REVIEW | APPROVED | ✅ Allowed |
| ALLOW | N/A | ✅ Allowed (no approval required) |

### Patch executor constraints

The executor supports exactly one strategy: `replace_hardcoded_secret_with_env_var`.

Before any file write it enforces:
1. Target path must be inside the workspace (path-traversal rejected)
2. Symlink escape rejected
3. Sensitive files rejected: `.env`, `.env.*`, `*.pem`, `*.key`, `credentials*`, `secrets*`
4. No shell commands are executed
5. No repository code is executed
6. Original secret values are never written, logged, or returned

Patch logic (deterministic, no LLM):

```python
API_KEY = "some_secret"   →   API_KEY = os.getenv("API_KEY")
```

---

## Milestone 2 — Security Analysis

M2 adds the security-analysis pipeline:

```
Repository Agent → RepositoryContext → Security Agent → SecurityFindings
    → Finding → AgentAction → BOB Guard → ALLOW / REVIEW / BLOCK
```

### Security rules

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

---

## Milestone 1 — Governance Foundation

M1 implemented the deterministic governance core:

- **Core domain models** — `AgentAction`, `Intent`, `RiskAssessment`, `PolicyResult`, `GovernanceDecision`
- **Intent classifier** — maps action names to intent categories (read / modify / delete / execute / exfiltrate / disable_security)
- **Risk assessor** — assigns a risk level (LOW / MEDIUM / HIGH / CRITICAL) and numeric score
- **Policy evaluator** — applies centralised governance rules to produce ALLOW / REVIEW / BLOCK
- **BOB Guard service** — single entry point composing the full pipeline
- **REST API** — `GET /health` and `POST /governance/evaluate`

Unknown actions are **blocked by default** (fail-safe).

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
  "intent":  { "type": "modify", "description": "..." },
  "risk":    { "level": "MEDIUM", "score": 0.5, "reason": "..." },
  "policy":  { "allowed": true, "requires_review": true, "reason": "...", "matched_rule": "ALWAYS_REVIEW_ACTIONS" }
}
```

### `POST /analyze`

Inspect a repository workspace and return security findings with governance decisions.

**Request:**
```json
{ "workspace": "/path/to/repository" }
```

**Response:** Repository metadata, findings (evidence redacted), proposed actions, governance decisions.

Errors: `400` — workspace not found; `422` — missing required field.

### `POST /remediation`

Single endpoint for the complete M3 governed remediation lifecycle.

**Operations:**

| `operation` | Required fields | Effect |
|-------------|----------------|--------|
| `submit` | `finding` | Submit a finding → proposal → BOB Guard → PENDING |
| `approve` | `approval_id` | Transition PENDING → APPROVED |
| `reject` | `approval_id` | Transition PENDING → REJECTED |
| `execute` | `approval_id`, `workspace` | Apply patch (only if governance + approval permit) |
| `verify` | `approval_id`, `workspace` | Re-scan + optional tests → PASSED / FAILED |

**Example — submit:**
```json
{
  "operation": "submit",
  "workspace": "/path/to/repo",
  "finding": {
    "finding_id": "SF-001",
    "rule": "hardcoded_secret",
    "severity": "CRITICAL",
    "file": "src/app.py",
    "line": 5,
    "description": "Hardcoded credential found: variable 'API_KEY'.",
    "evidence": "API_KEY = \"[REDACTED]\"",
    "recommendation": "Use environment variables."
  }
}
```

**Response:**
```json
{
  "operation": "submit",
  "approval_id": "SF-001",
  "governance_decision": "REVIEW",
  "approval_state": "PENDING",
  "message": "Finding submitted. Governance decision: REVIEW."
}
```

### `GET /dashboard` _(M4)_

Returns aggregate governance statistics.

```json
{
  "total_findings": 3,
  "critical_findings": 1,
  "high_findings": 1,
  "pending_approvals": 2,
  "approved": 1,
  "rejected": 0,
  "blocked_by_governance": 0,
  "allow_decisions": 0,
  "review_decisions": 3,
  "block_decisions": 0,
  "total_remediations": 3
}
```

### `GET /remediations` _(M4)_

Returns the lifecycle state of all submitted remediations.
Evidence fields are already redacted. No secret values are returned.

### `GET /remediations/{approval_id}` _(M4)_

Returns full lifecycle state for one remediation: finding, proposal, governance decision, approval state, execution status, verification status.

Returns `404` if `approval_id` is unknown.

### `GET /ui` _(M4)_

Returns the Governance Control Plane operator dashboard (HTML).

---

## Governance Rules

| Decision | Actions |
|----------|---------|
| **ALLOW** | `read_file`, `list_files`, `inspect_repository`, `run_safe_analysis`, … |
| **REVIEW** | `modify_source`, `create_patch`, `update_configuration`, `write_file`, `apply_patch`, … |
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
│       ├── repository.py         # RepositoryContext model           [M2]
│       ├── security_finding.py   # SecurityFinding model             [M2]
│       ├── remediation.py        # RemediationProposal model         [M3]
│       └── verification.py       # VerificationResult model          [M3]
├── guard/
│   ├── intent/classifier.py      # Intent classification
│   ├── risk/assessor.py          # Risk assessment
│   ├── policy/evaluator.py       # Policy evaluation
│   └── decisions/guard.py        # BOB Guard — single governance entry point
├── agents/
│   ├── repository/agent.py       # Repository Agent                  [M2]
│   ├── security/
│   │   ├── agent.py              # Security Agent                    [M2]
│   │   └── converter.py          # Finding → AgentAction             [M2]
│   └── remediation/
│       ├── agent.py              # Remediation proposal agent        [M3]
│       └── converter.py          # Proposal → AgentAction            [M3]
├── backend/
│   ├── analysis/service.py       # Analysis orchestration service    [M2]
│   ├── api/
│   │   ├── routes.py             # REST API endpoints
│   │   └── governance_ui.html    # Governance Control Plane UI       [M4]
│   ├── remediation/
│   │   ├── approval.py           # Approval gate                     [M3]
│   │   ├── executor.py           # Bounded patch executor            [M3]
│   │   └── service.py            # Remediation orchestration         [M3]
│   └── config/settings.py        # Configuration
└── tests/
    ├── fixtures/
    │   └── vulnerable_project/   # Intentionally vulnerable test fixture
    ├── test_models.py
    ├── test_governance.py
    ├── test_api.py
    ├── test_repository_agent.py  # [M2]
    ├── test_security_agent.py    # [M2]
    ├── test_integration.py       # [M2]
    ├── test_remediation.py       # [M3]
    └── test_m4.py                # [M4]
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

Once running, open `http://localhost:8000/ui` to access the Governance Control Plane dashboard, or `http://localhost:8000/docs` for the interactive API documentation.

## Configuration

All settings are read from environment variables. No credentials are hardcoded.

| Variable | Purpose |
|----------|---------|
| `BOBGUARD_HOST` | API bind host (default: `0.0.0.0`) |
| `BOBGUARD_PORT` | API port (default: `8000`) |
| `BOBGUARD_DEBUG` | Enable debug/reload (default: `false`) |

---

## Demo Flow

```bash
# 1. Start the server
python -m backend.main

# 2. Submit a security finding
curl -s -X POST http://localhost:8000/remediation \
  -H "Content-Type: application/json" \
  -d '{
    "operation": "submit",
    "workspace": "/path/to/repo",
    "finding": {
      "finding_id": "SF-001",
      "rule": "hardcoded_secret",
      "severity": "CRITICAL",
      "file": "src/app.py",
      "line": 5,
      "description": "Hardcoded credential found.",
      "evidence": "API_KEY = \"[REDACTED]\"",
      "recommendation": "Use environment variables."
    }
  }'
# → {"governance_decision": "REVIEW", "approval_state": "PENDING", ...}

# 3. Approve the remediation
curl -s -X POST http://localhost:8000/remediation \
  -H "Content-Type: application/json" \
  -d '{"operation": "approve", "workspace": ".", "approval_id": "SF-001"}'

# 4. Execute (only works because governance=REVIEW + approval=APPROVED)
curl -s -X POST http://localhost:8000/remediation \
  -H "Content-Type: application/json" \
  -d '{"operation": "execute", "workspace": "/path/to/repo", "approval_id": "SF-001"}'

# 5. Verify
curl -s -X POST http://localhost:8000/remediation \
  -H "Content-Type: application/json" \
  -d '{"operation": "verify", "workspace": "/path/to/repo", "approval_id": "SF-001"}'

# 6. View the control plane dashboard
open http://localhost:8000/ui
```

---

## Roadmap

| Milestone | Description |
|-----------|-------------|
| ✅ M1 | Governance Foundation — deterministic ALLOW / REVIEW / BLOCK |
| ✅ M2 | Security Analysis — repository scanning + finding detection |
| ✅ M3 | Governed Remediation — bounded patch executor + approval gate + verification |
| ✅ M4 | Governance Control Plane — operator dashboard + lifecycle state API |
| M5 | Persistent state — replace in-memory stores with a real database |
| M6 | Authentication — operator identity + audit trail |
| M7 | Additional remediation strategies — beyond `hardcoded_secret` |

---

## Security

See [SECURITY.MD](SECURITY.MD) for credential management guidelines.

- Never commit `.env` files
- Never hardcode API keys, tokens, or passwords
- `.bobignore` prevents AI assistants from logging credentials
- `.gitignore` prevents credential files from being committed
- The Security Agent never reads `.env`, `*.pem`, `*.key`, `credentials*`, or `secrets*` files
- The patch executor rejects any write to sensitive files, outside the workspace, or via symlink escape
- All evidence fields are redacted before reaching the API or UI
- `BLOCK` governance decisions cannot be overridden by human approval
