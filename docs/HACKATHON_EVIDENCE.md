# Hackathon Evidence

## IBM BOB usage

BobGuard is designed to demonstrate IBM BOB as an agentic workflow participant. BOB-assisted development is also recorded through the repository history and project artifacts.

## Source-control requirement

All project code and files created for the project, including files created with BOB assistance, are maintained in this GitHub repository.

Repository:

`https://github.com/ayubarslaan/BobGuard`

## Evidence categories

### Implemented

- deterministic governance pipeline
- ALLOW / REVIEW / BLOCK decisions
- fail-closed handling for unknown actions
- bounded remediation executor
- approval gate
- security and regression verification
- local API and governance control plane
- security-focused tests

### Demonstrated

- repository security analysis
- remediation proposal flow
- governance enforcement
- approval-gated execution
- BLOCK + APPROVED = BLOCK invariant

### Planned / optional

- richer BOB workflow orchestration
- local LLM provider integration
- larger security evaluation dataset
- persistent audit storage
- isolated verification environment

Cloud-hosted model services are intentionally outside the core runtime.

## Demo evidence to collect

For the final submission, capture reproducible evidence for:

1. a vulnerable sample repository
2. the security finding and evidence
3. the remediation proposal
4. BOB Guard's policy evaluation
5. an ALLOW example
6. a REVIEW + approval example
7. a BLOCK example
8. an attempted approval override of BLOCK
9. post-remediation security/regression verification
10. GitHub source-control history

## Judge-facing claim discipline

Only claim functionality that is implemented and demonstrable in the submitted repository. Keep IBM services, model providers, and future integrations marked as planned until they have been implemented and tested.
