# BobGuard

> **AI-assisted secure code maintenance with governed remediation.**

BobGuard is a security-focused developer workflow for finding, understanding, remediating, and verifying security issues in software repositories. It uses an agent-driven workflow to reduce manual security maintenance while keeping **execution authority deterministic and governed**.

The core idea is simple: **the AI can analyze and propose; BobGuard decides what may happen.**

## The Developer Workflow

Security remediation is often fragmented across scanners, code review, manual investigation, patching, testing, and re-scanning. BobGuard brings those steps into one governed workflow:

```text
Find
  ↓
Understand
  ↓
Propose remediation
  ↓
BOB Governance
  ↓
ALLOW / REVIEW / BLOCK
  ↓
Human approval when required
  ↓
Bounded execution
  ↓
Verification
```

### Core security invariant

> **BLOCK + APPROVED = BLOCK**
>
> Human approval can never override a governance BLOCK.

This makes BobGuard more than an automated fixer: it is a **governance boundary around agentic software maintenance**.

---

## Current Status

| Milestone | Status | Result |
|---|---|---|
| M1 — Governance Foundation | ✅ Complete | Deterministic intent, risk, policy and decision pipeline |
| M2 — Security Analysis | ✅ Complete | Repository inspection and security findings |
| M3 — Governed Remediation | ✅ Complete | Approval-gated, bounded remediation + verification |
| M4 — Governance Control Plane | ✅ Complete | Operator dashboard + lifecycle/state APIs |
| Bob 2.0 workflow integration | 🔜 Next | Demonstrate Agent mode, orchestration, parallel work and workflow automation |
| IBM watsonx.ai integration | 🔜 Next | AI-assisted security reasoning and explanations |
| IBM Cloud deployment | 🔜 Future | Cloud-hosted BobGuard runtime |
| Production hardening | 🔜 Future | Persistent audit, identity, isolation and broader remediation strategies |

### Test baseline

**208 tests passing, 0 failures.**

The M4 implementation adds 26 tests on top of the 182-test M3 baseline.

---

## What Exists Today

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

The current security pipeline detects:

- `hardcoded_secret` — CRITICAL
- `dangerous_exec` — HIGH
- `unsafe_debug_config` — MEDIUM
- `unsafe_http_endpoint` — MEDIUM

Security evidence is redacted and the analysis agent is read-only.

### 3. Governed Remediation

M3 connects findings to a controlled remediation lifecycle:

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

The current executor deliberately supports one deterministic strategy:

```text
hardcoded secret
      ↓
replace with environment variable
```

It does **not** execute arbitrary shell commands or repository code.

### 4. Governance Control Plane

M4 adds an operator-facing dashboard at `/ui` and state APIs for:

- governance statistics
- remediation lifecycle state
- approval state
- execution state
- verification state
- governance decisions
- the `BLOCK + APPROVED = BLOCK` invariant

The UI reads governance decisions from the backend; governance logic is not duplicated in the frontend.

> **Current local state:** the dashboard and APIs are operational, but the application currently starts with empty in-memory remediation state. A finding/remediation workflow must be submitted before the dashboard contains live lifecycle data. Making this a one-click, end-to-end judge demo is part of the next workflow-integration milestone.

---

## Current Proof Chain

The implemented M3/M4 path can be represented as:

```text
vulnerable repository
      ↓
Security Analysis
      ↓
hardcoded_secret (SF-001)
      ↓
RemediationAgent.propose()
      ↓
RemediationProposal
      ↓
proposal_to_action()
      ↓
AgentAction: apply_patch
      ↓
BOB Guard
      ↓
REVIEW
      ↓
ApprovalGate: PENDING
      ↓
execution blocked
      ↓
Human approval
      ↓
PatchExecutor
      ↓
bounded patch
      ↓
Verification
      ↓
VERIFIED
```

The important boundary is that approval is **downstream of governance**, not a replacement for it.

---

## Developer Workflow Impact

The project is being developed around a measurable improvement to secure code maintenance.

### Manual workflow

```text
Developer
  → inspect scanner output
  → locate affected code
  → understand vulnerability
  → design patch
  → review safety
  → apply patch
  → run tests
  → re-scan
  → confirm remediation
```

### BobGuard workflow

```text
Agent / Bob
  → repository understanding
  → security analysis
  → remediation proposal
  → BOB governance
  → approval when required
  → bounded remediation
  → automated verification
```

The next milestone will benchmark this workflow using the real sample project rather than relying on invented productivity numbers.

Target impact measurements include:

- time from repository scan to actionable finding
- time from finding to remediation proposal
- number of manual workflow steps
- rejected/unsafe remediation attempts
- verification and rework time
- end-to-end remediation time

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

## IBM Bob 2.0 Workflow Direction

The next milestone is to demonstrate Bob 2.0 as a **workflow orchestrator**, not merely as a coding assistant.

The intended prototype will use Bob's capabilities to coordinate multiple steps of the developer workflow:

```text
Bob Agent Mode
      │
      ├── Repository understanding
      ├── Security analysis
      ├── Parallel investigation
      ├── Remediation planning
      └── Verification
             │
             ▼
        BobGuard
             │
      ALLOW / REVIEW / BLOCK
             │
             ▼
      Controlled execution
```

The implementation will use only capabilities that are actually demonstrated in the final prototype. No future capability is presented as completed functionality.

---

## IBM Technology Roadmap

### IBM watsonx.ai — Planned

watsonx.ai is planned for AI-assisted security reasoning and explanations, such as:

- explaining why a finding is risky
- explaining governance decisions
- assisting remediation reasoning
- producing operator-facing security context

The authority boundary remains deterministic:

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

### IBM Cloud — Planned

The planned cloud deployment will move the BobGuard API/control plane from local development to IBM Cloud and provide an IBM-hosted runtime for the governed workflow.

Secrets and credentials will remain outside source control and be supplied through appropriate environment/secret-management mechanisms.

IBM integrations are marked as planned until they are actually implemented and tested.

---

## Final Demo Vision

The final judge-facing workflow should demonstrate a complete developer-maintenance loop:

```text
1. Start with a real/sample vulnerable repository
        ↓
2. Bob understands the repository
        ↓
3. Security issue is detected
        ↓
4. AI proposes a remediation
        ↓
5. BOB Guard evaluates the action
        ↓
6. REVIEW requires human approval
        ↓
7. Pending execution is blocked
        ↓
8. Human approves
        ↓
9. Bounded patch executes
        ↓
10. Tests / security re-scan run
        ↓
11. Remediation is verified
```

Then demonstrate the security boundary:

```text
BOB Guard → BLOCK
        ↓
Human → APPROVED
        ↓
Final result → STILL BLOCKED
```

This proves that increased automation does not mean reduced control.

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

### M4.5 — Bob 2.0 Workflow Proof

- [ ] Agent-mode workflow orchestration
- [ ] Parallel/subagent investigation where useful
- [ ] Document understanding where relevant
- [ ] One-click end-to-end demo flow
- [ ] Real before/after workflow benchmark
- [ ] Measured productivity and rework reduction

### M5 — IBM AI Integration

- [ ] watsonx.ai client adapter
- [ ] IBM Granite integration where appropriate
- [ ] AI-generated security explanations
- [ ] AI-assisted remediation reasoning
- [ ] Preserve deterministic governance authority

### M6 — IBM Cloud Deployment

- [ ] Containerized deployment
- [ ] IBM Cloud runtime
- [ ] Cloud secret management
- [ ] Production API configuration
- [ ] Hosted Control Plane

### M7 — Production Governance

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

The goal is not to make agents less capable. It is to make increasingly capable agents **governable and useful inside real developer workflows**.

---

## Project Status

**Current release:** M4 — Governance Control Plane

**Current baseline:** 208 tests passing, 0 failures

**Current local state:** API and dashboard operational; fresh instances begin with empty in-memory workflow state until a finding/remediation is submitted.

**Next engineering priority:** Bob 2.0 workflow proof → measurable developer-workflow impact → watsonx.ai integration → IBM Cloud deployment → final hackathon hardening.

---

## License

See repository license and security documentation for project terms.
