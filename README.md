# BobGuard

> **Governance boundary for AI agents: ALLOW / REVIEW / BLOCK.**

BobGuard is a security-focused control layer for AI agents that can inspect repositories and propose code remediation. It separates **AI recommendations from execution authority**: the agent proposes, BobGuard evaluates, humans approve when policy requires it, and a bounded executor performs only permitted remediation.

## Why BobGuard?

AI coding agents can make useful security fixes, but giving an agent unrestricted write or execution access creates a second problem: **who governs the agent itself?**

BobGuard is designed around that missing boundary.

```text
AI Agent
   ↓
Security Finding
   ↓
Remediation Proposal
   ↓
BOB Guard
   ↓
ALLOW / REVIEW / BLOCK
   ↓
Human Approval (when required)
   ↓
Bounded Execution
   ↓
Verification
```

### Core security invariant

> **BLOCK + APPROVED = BLOCK**
>
> Human approval can never override a governance BLOCK.

Governance remains authoritative even when a human attempts to approve a blocked action.

---

## Current Status

| Milestone | Status | Result |
|---|---|---|
| M1 — Governance Foundation | ✅ Complete | Deterministic intent, risk, policy and decision pipeline |
| M2 — Security Analysis | ✅ Complete | Repository inspection and security findings |
| M3 — Governed Remediation | ✅ Complete | Approval-gated, bounded remediation + verification |
| M4 — Governance Control Plane | ✅ Complete | Operator dashboard + lifecycle/state APIs |
| IBM watsonx.ai integration | 🔜 Next | AI-assisted analysis/explanation |
| IBM Cloud deployment | 🔜 Next | Cloud-hosted BobGuard runtime |
| Production hardening | 🔜 Future | Persistent audit, identity, isolation and broader remediation strategies |

### Test baseline

**208 tests passing, 0 failures.**

The current M4 implementation adds 26 tests on top of the 182-test M3 baseline.

---

## What exists today

### 1. Governance Foundation

Every proposed agent action passes through a deterministic governance pipeline:

```text
AgentAction
   → Intent Classification
   → Risk Assessment
   → Policy Evaluation
   → ALLOW / REVIEW / BLOCK
```

Unknown actions fail closed and are blocked by default.

### 2. Security Analysis

The repository/security pipeline currently detects:

- `hardcoded_secret` — CRITICAL
- `dangerous_exec` — HIGH
- `unsafe_debug_config` — MEDIUM
- `unsafe_http_endpoint` — MEDIUM

Security evidence is redacted and the analysis agent is read-only.

### 3. Governed Remediation

M3 connects security findings to a controlled remediation lifecycle:

```text
Finding
  ↓
RemediationProposal
  ↓
AgentAction
  ↓
BOB Guard
  ↓
ApprovalGate
  ↓
PatchExecutor
  ↓
Verification
```

The current executor deliberately supports only one deterministic strategy:

```text
hardcoded secret
      ↓
replace with environment variable
```

It does **not** execute arbitrary shell commands or repository code.

### 4. Governance Control Plane

M4 adds an operator-facing dashboard at `/ui` and state APIs for:

- aggregate governance statistics
- remediation lifecycle state
- approval state
- execution state
- verification state
- governance decisions
- the `BLOCK + APPROVED = BLOCK` invariant

The UI reads governance decisions from the backend; it does not implement its own governance rules.

> **Current demo note:** the dashboard is a live state view. A fresh server starts with empty in-memory remediation state until an analysis/remediation flow is submitted. The next integration milestone will make the judge-facing demo flow one-click and end-to-end.

---

## API Surface

### Core

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Service health |
| `POST` | `/governance/evaluate` | Evaluate an agent action |
| `POST` | `/analyze` | Analyze a repository for security findings |
| `POST` | `/remediation` | Submit, approve, reject, execute or verify remediation |

### M4 Control Plane

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/dashboard` | Aggregate governance statistics |
| `GET` | `/remediations` | List remediation lifecycle states |
| `GET` | `/remediations/{approval_id}` | Inspect one remediation |
| `GET` | `/ui` | Governance Control Plane dashboard |

---

## Security Model

BobGuard is intentionally conservative.

### Governance

| Decision | Meaning |
|---|---|
| **ALLOW** | Action can proceed without additional approval |
| **REVIEW** | Action requires human approval before execution |
| **BLOCK** | Action is permanently denied by governance |

### Remediation protections

The current executor enforces:

- workspace boundary checks
- path traversal protection
- symlink escape protection
- sensitive-file rejection
- no arbitrary shell execution
- no `eval`, `exec` or compilation of target code
- no repository code execution during patching
- secret redaction
- original secret values are never written, returned or logged

Verification is a separate stage from execution.

See [`SECURITY.MD`](SECURITY.MD) for the repository security policy.

---

## IBM Technology Roadmap

BobGuard is being prepared as an IBM-native AI governance demonstration.

### Next: IBM watsonx.ai

The planned integration will use watsonx.ai for **AI-assisted security reasoning and explanations**, for example:

- explain why a finding is risky
- explain why an action received ALLOW / REVIEW / BLOCK
- recommend a bounded remediation strategy
- provide operator-facing reasoning

The architecture will deliberately keep the authority boundary deterministic:

```text
watsonx.ai
   ↓
Recommendation / Explanation
   ↓
BOB Guard
   ↓
Authoritative Decision
```

**watsonx.ai will recommend; BobGuard will govern.**

### Next: IBM Cloud

The planned cloud deployment will move the BobGuard API/control plane from local development to IBM Cloud and provide an IBM-hosted runtime for the governed workflow.

Secrets and credentials will remain outside source control and will be supplied through environment/secret-management mechanisms.

### Future IBM integration

The final architecture is intended to demonstrate:

```text
IBM Cloud
   │
   ├── BobGuard Control Plane
   │       │
   │       ├── Security Analysis
   │       ├── BOB Governance
   │       ├── Approval Gate
   │       ├── Bounded Remediation
   │       └── Verification
   │
   └── watsonx.ai
           └── AI reasoning / explanation
```

IBM integrations are marked as **planned** until they are actually implemented and tested.

---

## Demo Vision

The final judge-facing flow will be:

```text
1. Run security analysis
        ↓
2. Detect hardcoded secret
        ↓
3. Generate remediation proposal
        ↓
4. BOB Guard → REVIEW
        ↓
5. Execution attempt while PENDING → BLOCKED
        ↓
6. Human APPROVES
        ↓
7. Controlled patch executes
        ↓
8. Security re-scan
        ↓
9. VERIFIED
```

Then demonstrate the stronger invariant:

```text
BOB Guard → BLOCK
        ↓
Human → APPROVED
        ↓
Final result → STILL BLOCKED
```

This proves that human approval is **not** a governance bypass.

---

## Quick Start

### Install

```bash
pip install -r requirements.txt
```

### Run tests

```bash
pytest -q
```

Expected current result:

```text
208 passed
```

### Start locally

```bash
python -m uvicorn backend.api.routes:app --reload
```

Open:

- `http://127.0.0.1:8000/ui` — Control Plane
- `http://127.0.0.1:8000/docs` — API documentation
- `http://127.0.0.1:8000/health` — health check

### Configuration

Current configuration is environment-based. No credentials are hardcoded.

| Variable | Purpose |
|---|---|
| `BOBGUARD_HOST` | API bind host |
| `BOBGUARD_PORT` | API port |
| `BOBGUARD_DEBUG` | Debug/reload mode |

---

## Project Structure

```text
BobGuard/
├── agents/
│   ├── repository/        # Repository inspection
│   ├── security/          # Security analysis
│   └── remediation/       # Bounded remediation proposals
├── backend/
│   ├── analysis/          # Analysis orchestration
│   ├── api/               # REST API + Control Plane UI
│   ├── remediation/       # Approval, execution, verification
│   └── config/            # Configuration
├── core/models/            # Domain models
├── guard/                  # Intent, risk, policy and BOB Guard
└── tests/                  # Unit, integration and milestone tests
```

---

## Roadmap

### M4.5 — IBM AI Integration

- [ ] watsonx.ai client adapter
- [ ] IBM Granite model integration where appropriate
- [ ] AI-generated security explanations
- [ ] AI-assisted remediation reasoning
- [ ] Preserve deterministic governance authority

### M5 — IBM Cloud Deployment

- [ ] Containerized deployment
- [ ] IBM Cloud runtime
- [ ] Cloud secret management
- [ ] Production API configuration
- [ ] Hosted Control Plane

### M6 — Production Governance

- [ ] Persistent audit/event store
- [ ] User identity and role-based approvals
- [ ] Immutable audit trail
- [ ] Isolated verification environment
- [ ] Additional bounded remediation strategies
- [ ] Policy administration and versioning

### Long-term vision

BobGuard can evolve from a security remediation prototype into a general **governance control plane for autonomous software agents**:

```text
Agent proposes
      ↓
Governance evaluates
      ↓
Policy decides
      ↓
Human authorizes when required
      ↓
Constrained tools execute
      ↓
Independent verification proves outcome
```

The goal is not to make agents less capable. It is to make increasingly capable agents **governable**.

---

## Project Status

**Current release:** M4 — Governance Control Plane

**Current baseline:** 208 tests passing

**Next engineering priority:** operational end-to-end demo → watsonx.ai integration → IBM Cloud deployment → final hackathon hardening.

---

## License

See repository license and security documentation for project terms.
