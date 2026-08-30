# BobGuard Architecture

## Goal

BobGuard is a local-first governance control plane for AI-assisted software security maintenance.

The architecture deliberately separates **reasoning**, **governance**, **execution**, and **verification**.

## Runtime flow

```text
Agent / BOB
    |
    v
Workflow Controller
    |
    +--> Repository Agent ------+
    |                            |
    +--> Security Agent --------+--> Finding + Evidence
    |                            |
    +--> Risk Agent ------------+
                                 |
                                 v
                         Remediation Agent
                                 |
                                 v
                            BOB Guard
                       Intent / Risk / Policy
                                 |
                    +------------+------------+
                    |            |            |
                    v            v            v
                  ALLOW        REVIEW        BLOCK
                    |            |            |
                    v            v            v
                 Execute      Approval       Stop
                    |            |
                    +------+-----+
                           |
                           v
                    Verification
                           |
                           v
                         Audit
```

## Security boundary

The model or agent never becomes the policy authority.

```text
AI recommendation != authorization

Policy decision -> authorization
```

`BLOCK` is terminal for the proposed action. Human approval cannot turn a policy-level BLOCK into an executable action.

## Local-first model boundary

The core system does not require a hosted model. The AI layer is an adapter boundary so a local model can be added without changing governance semantics.

```text
Model Adapter
    |
    +--> deterministic baseline
    +--> optional local LLM
    +--> future provider
    |
    v
Security Recommendation
    |
    v
BOB Guard
```

The application remains useful when `BOBGUARD_MODEL_PROVIDER=none`.

## Agent responsibilities

### Repository Agent

- inspect repository structure
- identify relevant files
- provide read-only context
- never modify the target repository

### Security Agent

- inspect security-relevant code
- identify supported findings
- collect evidence
- redact sensitive values

### Risk Agent

- combine finding severity with context
- identify affected assets and environments
- provide a contextual risk classification

### Remediation Agent

- convert a finding into a minimal remediation proposal
- identify affected paths
- define expected verification
- never receive unrestricted execution authority

## Governance pipeline

Every action should have enough structured information for deterministic policy evaluation:

```text
AgentAction
  -> Intent
  -> Risk
  -> Policy
  -> GovernanceDecision
```

Unknown or unsupported actions fail closed.

## Execution boundary

The executor is deliberately narrow. It should validate:

- workspace boundaries
- path traversal
- symlink escapes
- sensitive-file access
- allowed action types
- patch scope

It must not execute arbitrary shell commands or target repository code as part of patching.

## Verification

Verification is independent from the remediation proposal and execution request.

```text
Proposed change
     |
     v
Governance
     |
     v
Bounded execution
     |
     v
Security tests
     +
Regression tests
     |
     v
Verified / Failed
```

A successful execution is not equivalent to a successful remediation. The finding must be re-evaluated or otherwise verified.

## Source control

GitHub is the source of truth for the project. Source code, tests, documentation, prompts, fixtures, and files created with BOB assistance belong in the repository.

No cloud credential is required by the core runtime.
