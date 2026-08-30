# BobGuard

> **Governance-first agentic security maintenance for software repositories.**

BobGuard is a local-first security workflow that lets AI-assisted agents investigate security findings, assess risk, propose bounded remediation, and verify the result without giving an agent unrestricted execution authority.

The core principle is:

> **AI proposes. BobGuard governs. Tools execute only within policy. Verification proves the outcome.**

## Problem

AI coding agents can inspect repositories, find vulnerabilities, generate patches, and operate developer tools. The productivity gain also creates a control problem: an agent can propose an unsafe, destructive, over-broad, or unauthorized change.

Traditional scanners detect findings, while ordinary coding agents can make changes. BobGuard provides the missing governance boundary between an agent's recommendation and the action that actually changes a repository.

## Solution

BobGuard turns security maintenance into a governed lifecycle:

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
BobGuard Policy
   ↓
┌────────┬────────┬────────┐
│ ALLOW  │ REVIEW │ BLOCK  │
└────┬───┴────┬───┴────┬───┘
     ↓        ↓        ↓
  Execute   Approval   Stop
     │        │
     └────┬───┘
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

BobGuard is intentionally local-first. The core runtime does not require watsonx.ai, watsonx.governance, IBM Cloud, a cloud API key, or a cloud-hosted model.

```text
                         BOB / Agent
                             │
                             ▼
                    Workflow Controller
                             │
             ┌───────────────┼───────────────┐
             ▼               ▼               ▼
        Repository        Security          Risk
          Agent             Agent           Agent
             │               │               │
             └───────────────┼───────────────┘
                             ▼
                     Remediation Agent
                             │
                             ▼
                       BOB GUARD
                  Intent / Risk / Policy
                             │
                  ┌──────────┼──────────┐
                  ▼          ▼          ▼
                ALLOW      REVIEW      BLOCK
                  │          │          │
                  ▼          ▼          ▼
              Bounded     Human        Stop
              Execution   Approval
                  │
                  └──────────┬──────────┘
                             ▼
                     Verification
                             │
                             ▼
                           Audit
```

### Separation of responsibilities

| Component | Responsibility |
|---|---|
| **BOB / Agent** | Agentic reasoning, workflow assistance and task orchestration |
| **Security Agent** | Read-only security investigation and evidence collection |
| **Risk Agent** | Contextual risk assessment |
| **Remediation Agent** | Bounded remediation proposal |
| **BOB Guard** | Deterministic intent, risk and policy enforcement |
| **Patch Executor** | Narrow, validated changes only |
| **Verification** | Security and regression validation |
| **GitHub** | Source control and development evidence |

## IBM BOB

IBM BOB remains the central IBM technology in the project. The project is designed to demonstrate BOB as an agentic workflow participant rather than treating BOB as an unrestricted code executor.

The intended BOB-assisted workflow is:

```text
BOB
 ↓
Understand repository
 ↓
Investigate security issue
 ↓
Coordinate specialist work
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

BOB-assisted development may also be used during repository analysis, architecture work, implementation, debugging, testing and documentation. Any code or files created with BOB assistance are maintained in this GitHub repository as required by the hackathon workflow.

## Local-First AI

The security-control plane does not depend on a hosted foundation model. This keeps the project reproducible, reduces cloud dependency, protects sensitive repository data, and avoids requiring cloud credentials for the core demo.

The model layer is an adapter boundary rather than a governance authority:

```text
                    Model Adapter
                         │
          ┌──────────────┼──────────────┐
          ▼              ▼              ▼
      Deterministic   Local LLM      Future provider
       baseline       optional        optional
          │              │              │
          └──────────────┼──────────────┘
                         ▼
                 Security Recommendation
                         │
                         ▼
                     BOB Guard
```

A local model can be connected later without changing the governance contract. The core application must continue to work without a model provider.

## Current Implementation

### Governance Foundation

Every proposed agent action passes through:

```text
AgentAction
   → Intent Classification
   → Risk Assessment
   → Policy Evaluation
   → ALLOW / REVIEW / BLOCK
```

Unknown or unsupported actions fail closed.

### Security Analysis

The current baseline detects security findings including:

- `hardcoded_secret` — CRITICAL
- `dangerous_exec` — HIGH
- `unsafe_debug_config` — MEDIUM
- `unsafe_http_endpoint` — MEDIUM

Security analysis is read-only and evidence is redacted.

### Governed Remediation

```text
Finding
  ↓
RemediationProposal
  ↓
AgentAction
  ↓
BOB Guard
  ↓
Approval Gate
  ↓
Bounded Patch Executor
  ↓
Verification
```

The current executor deliberately supports narrow deterministic strategies rather than arbitrary shell commands or repository code execution.

### Governance Control Plane

The local API/control plane exposes lifecycle information for:

- governance statistics
- remediation state
- approval state
- execution state
- verification state
- governance decisions
- the `BLOCK + APPROVED = BLOCK` invariant

The UI reads decisions from the backend; policy logic is not duplicated in the frontend.

## Proof Chain

The implemented workflow can be demonstrated as:

```text
Vulnerable repository
      ↓
Security Analysis
      ↓
Finding
      ↓
Remediation Agent
      ↓
Remediation Proposal
      ↓
Agent Action
      ↓
BOB Guard
      ↓
REVIEW
      ↓
Approval Gate
      ↓
Human approval when required
      ↓
Bounded Patch Executor
      ↓
Security + Regression Tests
      ↓
VERIFIED
```

The critical boundary is that approval happens only after governance evaluation.

## Security Model

| Decision | Meaning |
|---|---|
| **ALLOW** | Bounded action may proceed without additional approval |
| **REVIEW** | Action requires human approval |
| **BLOCK** | Action is prohibited and cannot be overridden by approval |

### Remediation protections

The executor is designed to enforce:

- workspace boundary checks
- path traversal protection
- symlink escape protection
- sensitive-file rejection
- no arbitrary shell execution
- no `eval` or `exec` of target code
- no repository code execution during patching
- secret redaction
- no logging or returning of original secret values
- separate verification after execution

See [`SECURITY.MD`](SECURITY.MD).

## Repository Structure

```text
BobGuard/
├── agents/
│   ├── repository/          # Repository inspection
│   ├── security/            # Security analysis
│   └── remediation/         # Remediation proposals
│
├── backend/
│   ├── analysis/            # Analysis orchestration
│   ├── api/                 # REST API + local Control Plane UI
│   ├── config/              # Runtime configuration
│   └── remediation/         # Approval, execution, verification
│
├── core/
│   └── models/              # Domain models
│
├── guard/                   # Intent, risk and policy enforcement
│
├── tests/                   # Unit and integration tests
│
├── docs/                    # Architecture, evaluation and demo evidence
│
├── examples/                # Safe demo repositories / fixtures
│
├── .env.example             # Local-only configuration template
├── SECURITY.MD              # Security policy
├── README.md                # Project documentation
└── requirements.txt         # Python dependencies
```

## Development and Source Control

All source code and project artifacts are maintained in GitHub. This includes files created with assistance from BOB, as well as application code, tests, prompts, configuration, documentation and demo artifacts.

GitHub is the source of truth for reproducible development.

Do not commit:

- `.env` files
- API keys
- credentials
- access tokens
- private keys
- real secrets
- sensitive repository contents

## Quick Start

### Install

```bash
pip install -r requirements.txt
```

### Run tests

```bash
pytest -q
```

### Start locally

```bash
python -m uvicorn backend.api.routes:app --reload
```

Then open:

```text
http://127.0.0.1:8000/ui
http://127.0.0.1:8000/docs
http://127.0.0.1:8000/health
```

### Local configuration

Copy `.env.example` to `.env` and configure only local runtime values.

```text
BOBGUARD_HOST=127.0.0.1
BOBGUARD_PORT=8000
BOBGUARD_DEBUG=false
BOBGUARD_WORKSPACE=./workspace
BOBGUARD_MODEL_PROVIDER=none
```

No cloud credential is required for the core application.

## Testing Strategy

BobGuard tests both normal remediation and adversarial governance behavior.

Important scenarios include:

- hardcoded secrets
- dangerous command execution
- unsafe HTTP configuration
- path traversal
- symlink escape
- sensitive-file modification
- false-positive security findings
- uncertain findings
- destructive remediation
- governance bypass attempts
- approval-gated remediation
- `BLOCK + APPROVED = BLOCK`
- successful remediation verification

The project should report measured test results from the current repository state rather than inventing benchmark numbers.

## Hackathon Evidence

The repository is also the evidence package for the IBM TechXchange BOB hackathon.

Recommended evidence artifacts:

```text
GitHub repository
    ├── source code
    ├── tests
    ├── architecture documentation
    ├── demo fixtures
    ├── evaluation results
    └── development artifacts

IBM BOB
    └── demonstrated agentic workflow usage
```

The project must distinguish between **implemented**, **demonstrated**, and **planned** functionality. Planned integrations must never be presented as completed features.

## Roadmap

### M4.5 — BOB Workflow Proof

- [ ] Demonstrate BOB agent/workflow orchestration
- [ ] Coordinate specialist security tasks
- [ ] Add one-click end-to-end judge demo
- [ ] Measure remediation workflow impact using real runs

### M5 — Local AI Enhancement

- [ ] Model adapter interface
- [ ] Optional local LLM integration
- [ ] Structured security-analysis output
- [ ] Local inference evaluation
- [ ] Compare deterministic baseline vs local model

### M6 — Evaluation and Hardening

- [ ] Larger labeled security dataset
- [ ] Precision/recall evaluation
- [ ] Remediation correctness evaluation
- [ ] Adversarial governance tests
- [ ] Isolated verification environment
- [ ] Persistent audit trail

### Optional integrations

Cloud-hosted model providers, watsonx.ai, watsonx.governance and IBM Cloud are **not required by the core architecture**. They may be evaluated later only if the hackathon requirements or product direction justify them.

## Final Demo Vision

A judge should be able to see the complete loop locally:

```text
1. Open a vulnerable sample repository
        ↓
2. BOB/agent investigates the repository
        ↓
3. Security finding is produced
        ↓
4. Remediation is proposed
        ↓
5. BOB Guard evaluates intent, risk and policy
        ↓
6. REVIEW pauses execution when required
        ↓
7. Human approves
        ↓
8. Bounded patch executes
        ↓
9. Security + regression tests run
        ↓
10. Finding is verified as resolved
```

Then demonstrate the strongest security invariant:

```text
Policy → BLOCK
Human  → APPROVE
Result → STILL BLOCKED
```

This demonstrates that greater agent autonomy does not require surrendering control.

## Project Status

**Architecture:** Local-first, governance-first

**Core runtime:** Python/FastAPI

**Cloud dependency:** None for core functionality

**AI provider dependency:** None for core functionality

**Primary IBM technology:** BOB

**Source control:** GitHub

**Next priority:** BOB workflow proof → one-click end-to-end demo → measurable evaluation → optional local-model enhancement.
