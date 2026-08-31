# BobGuard

> **Governance-first agentic security maintenance for software repositories.**

BobGuard is a local-first security workflow for AI-assisted software development. Agents can investigate security findings, assess risk, propose bounded remediation, and verify results—without receiving unrestricted execution authority.

> **AI proposes. BobGuard governs. Tools execute only within policy. Verification proves the outcome.**

## IBM TechXchange 2026 — Build with IBM BOB 2.0

BobGuard is designed for the IBM TechXchange BOB 2.0 hackathon and focuses on a real developer workflow: **security maintenance, debugging, testing, code remediation, and safe execution**.

The key idea is to make AI coding assistance more useful **without making it uncontrolled**.

```text
Developer / Issue
       ↓
IBM BOB / Agent
       ↓
Understand repository → Investigate → Propose fix
       ↓
    BOB GUARD
 Intent + Risk + Policy
       ↓
 ┌────────┬────────┬────────┐
 │ ALLOW  │ REVIEW │ BLOCK  │
 └───┬────┴────┬───┴────┬───┘
     ↓         ↓        ↓
 Execute    Human      Stop
            approval
     └────────┬────────┘
              ↓
 Security + Regression Tests
              ↓
          Verified Fix
              ↓
        Audit / Evidence
```

### Developer workflow contribution

| Developer stage | BobGuard contribution |
|---|---|
| Repository understanding | BOB/agents investigate relevant code, dependencies and security context |
| Security debugging | Security and risk agents collect evidence and prioritize findings |
| Remediation | Agent proposes a bounded fix instead of directly executing arbitrary commands |
| Code review | Intent, risk, scope and policy are evaluated before repository-changing actions |
| Testing | Security and regression verification is part of the remediation lifecycle |
| High-risk changes | `REVIEW` creates a human approval gate; `BLOCK` cannot be overridden |
| Auditability | Governance decisions, execution state and verification become developer evidence |

The goal is not to remove developers from the loop. It is to let AI handle investigation and repetitive maintenance while keeping consequential actions **bounded, explainable and controlled**.

## IBM BOB

IBM BOB is the primary IBM technology in the current project. BOB is treated as an agentic workflow participant—not an unrestricted code executor.

```text
BOB
 ↓
Understand repository
 ↓
Investigate security issue
 ↓
Coordinate specialist tasks
 ↓
Propose remediation
 ↓
BOB Guard
 ↓
ALLOW / REVIEW / BLOCK
 ↓
Bounded tools
 ↓
Verify
```

BOB-assisted work can support repository analysis, architecture, implementation, debugging, testing and documentation. Project artifacts remain in GitHub as the source of truth.

## IBM watsonx Alignment

BobGuard is **watsonx-ready by architecture**, but the current core runtime does **not** claim a completed watsonx.ai or watsonx.governance integration.

The model/provider layer is intentionally separated from the deterministic governance layer:

```text
          IBM watsonx ecosystem
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
   watsonx.ai       watsonx.governance
   AI / models       Governance / risk
        │                   │
        └─────────┬─────────┘
                  ▼
            BobGuard Adapter
                  ▼
          Local Policy Engine
                  ▼
        ALLOW / REVIEW / BLOCK
```

Potential future integrations include using **watsonx.ai** for optional security/remediation reasoning and evaluating **watsonx.governance** for enterprise AI lifecycle, risk, compliance and evidence workflows. These are clearly marked as planned until implemented and tested.

This separation means a model can be changed without weakening the security contract.

## Problem

AI coding agents can inspect repositories, find vulnerabilities, generate patches and operate developer tools. That productivity creates a control problem: an agent may propose an unsafe, destructive, over-broad or unauthorized change.

Traditional scanners detect findings; ordinary coding agents can make changes. BobGuard provides the governance boundary between an agent recommendation and the action that changes a repository.

## Security Lifecycle

```text
Repository
   ↓
Security Analysis
   ↓
Finding + Evidence
   ↓
Risk Assessment
   ↓
Remediation Proposal
   ↓
Policy Evaluation
   ↓
ALLOW / REVIEW / BLOCK
   ↓
Bounded Execution
   ↓
Security + Regression Tests
   ↓
Verification
   ↓
Audit
```

### Security invariant

> **BLOCK + APPROVED = BLOCK**

Human approval cannot override a policy-level BLOCK.

## Architecture

| Component | Responsibility |
|---|---|
| **BOB / Agent** | Agentic reasoning, workflow assistance and orchestration |
| **Security Agent** | Read-only security investigation and evidence collection |
| **Risk Agent** | Contextual risk assessment |
| **Remediation Agent** | Bounded remediation proposal |
| **BOB Guard** | Deterministic intent, risk and policy enforcement |
| **Patch Executor** | Narrow, validated changes only |
| **Verification** | Security and regression validation |
| **GitHub** | Source control and development evidence |

## Current Implementation

### Governance foundation

Every proposed agent action passes through:

```text
AgentAction
 → Intent Classification
 → Risk Assessment
 → Policy Evaluation
 → ALLOW / REVIEW / BLOCK
```

Unknown or unsupported actions fail closed.

### Security analysis

Current baseline findings include:

- `hardcoded_secret` — CRITICAL
- `dangerous_exec` — HIGH
- `unsafe_debug_config` — MEDIUM
- `unsafe_http_endpoint` — MEDIUM

Security analysis is read-only and evidence is redacted.

### Governed remediation

```text
Finding → RemediationProposal → AgentAction
       → BOB Guard → Approval Gate
       → Bounded Patch Executor → Verification
```

The executor deliberately avoids arbitrary shell execution or repository code execution during patching.

### Control plane

The local API/control plane exposes governance statistics, remediation state, approval state, execution state, verification state and governance decisions. Policy logic remains in the backend rather than being duplicated in the UI.

## Proof Chain

```text
Vulnerable repository
      ↓
Security Analysis
      ↓
Finding
      ↓
Remediation Proposal
      ↓
BOB Guard
      ↓
REVIEW
      ↓
Human approval when required
      ↓
Bounded Patch Executor
      ↓
Security + Regression Tests
      ↓
VERIFIED
```

## Security Model

| Decision | Meaning |
|---|---|
| **ALLOW** | Bounded action may proceed without additional approval |
| **REVIEW** | Action requires human approval |
| **BLOCK** | Action is prohibited and cannot be overridden by approval |

Protections include workspace boundary checks, path traversal protection, symlink escape protection, sensitive-file rejection, no arbitrary shell execution, no `eval`/`exec` of target code, secret redaction, and separate verification after execution.

See [`SECURITY.MD`](SECURITY.MD).

## Local-First AI

The core security-control plane does not depend on a hosted foundation model, cloud API key, watsonx.ai or IBM Cloud. This keeps the core demo reproducible and prevents the model layer from becoming the governance authority.

```text
Model Adapter
     ↓
Deterministic baseline / Local LLM / Future provider
     ↓
Security Recommendation
     ↓
BOB Guard
```

A future model provider can be added without changing the governance contract.

## Developer Impact Evaluation

BobGuard should measure real developer workflow improvement rather than invent benchmark numbers. Useful measures include:

- time from finding to verified remediation
- number of manual steps
- remediation success rate
- regression-test pass rate
- unsafe actions blocked
- approval-gated actions
- false-positive remediation attempts
- rework caused by incorrect or over-broad patches

## Repository Structure

```text
BobGuard/
├── agents/                 # Repository, security and remediation agents
├── backend/                # API, analysis and remediation control plane
├── core/models/            # Domain models
├── guard/                  # Intent, risk and policy enforcement
├── tests/                  # Unit and integration tests
├── docs/                   # Architecture, evaluation and demo evidence
├── examples/               # Safe demo repositories / fixtures
├── SECURITY.MD             # Security policy
├── README.md               # Project documentation
└── requirements.txt        # Python dependencies
```

## Quick Start

```bash
pip install -r requirements.txt
pytest -q
python -m uvicorn backend.api.routes:app --reload
```

Then open:

```text
http://127.0.0.1:8000/ui
http://127.0.0.1:8000/docs
http://127.0.0.1:8000/health
```

No cloud credential is required for the core application.

## Development & Source Control

GitHub is the source of truth for reproducible development. This includes source code, tests, prompts, configuration, documentation, demo artifacts and files created with BOB assistance.

Never commit `.env` files, API keys, credentials, access tokens, private keys, real secrets or sensitive repository contents.

## Hackathon Evidence

The repository is the evidence package for the IBM TechXchange BOB hackathon. Keep claims separated into:

- **Implemented** — exists in the submitted code
- **Demonstrated** — reproducibly shown in the demo
- **Planned** — future work, including optional IBM service integrations

Recommended judge evidence:

1. vulnerable sample repository
2. security finding and evidence
3. remediation proposal
4. BOB Guard policy decision
5. ALLOW example
6. REVIEW + approval example
7. BLOCK example
8. attempted approval override of BLOCK
9. post-remediation verification
10. GitHub source-control history

## Roadmap

### BOB Workflow Proof

- [ ] Demonstrate BOB agent/workflow orchestration
- [ ] Coordinate specialist security tasks
- [ ] Add one-click end-to-end judge demo
- [ ] Measure remediation workflow impact using real runs

### watsonx / AI Enhancement

- [ ] Model adapter interface
- [ ] Optional local LLM integration
- [ ] Optional watsonx.ai integration
- [ ] Structured security-analysis output
- [ ] Compare deterministic baseline vs model-assisted analysis
- [ ] Evaluate watsonx.governance for enterprise AI lifecycle evidence

### Evaluation & Hardening

- [ ] Larger labeled security dataset
- [ ] Precision/recall evaluation
- [ ] Remediation correctness evaluation
- [ ] Adversarial governance tests
- [ ] Isolated verification environment
- [ ] Persistent audit trail

## Final Demo Vision

```text
1. Open vulnerable sample repository
2. BOB/agent understands the repository
3. Security issue is investigated
4. Remediation is proposed
5. BOB Guard evaluates intent, risk and policy
6. REVIEW pauses execution when required
7. Human approves
8. Bounded patch executes
9. Security + regression tests run
10. Finding is verified as resolved
11. Evidence is recorded for the developer/team
```

Strongest demo:

```text
Policy → BLOCK
Human  → APPROVE
Result → STILL BLOCKED
```

This demonstrates that greater agent autonomy does not require surrendering control.

## Project Status

**Architecture:** Local-first, governance-first  
**Core runtime:** Python/FastAPI  
**Developer workflow:** Security maintenance, debugging, testing and safe remediation  
**Primary IBM technology:** IBM BOB 2.0  
**watsonx status:** Architecture-aligned; integrations are planned, not claimed as implemented  
**Cloud dependency:** None for core functionality  
**Source control:** GitHub
