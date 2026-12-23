![Vulnerability Research Orchestrator](.github/assets/banner.webp)

# Vulnerability Research Orchestrator

![Claude Code](https://img.shields.io/badge/Claude%20Code-skills-101418) [![tests](https://github.com/aksherman14/security-research/actions/workflows/tests.yml/badge.svg)](https://github.com/aksherman14/security-research/actions/workflows/tests.yml) ![Use](https://img.shields.io/badge/use-authorized%20testing%20only-c2410c)

A platform-agnostic, subagent-based Claude Code skill set for **authorized** vulnerability research and bug bounty work: HackerOne, Bugcrowd, Intigriti, YesWeHack, private disclosure programs, internal assessments, or your own app, lab or staging environment.

```mermaid
flowchart TD
    M[Master Orchestrator] --> R[Program Rules Parser]
    R --> G{{Scope Guard}}
    G -->|deny or uncertain| X[Stop]
    G -->|allow| D[Discovery and planning]
    D --> H{{Human checkpoint}}
    H -->|approved| T[Test workers]
    T --> F[Finding filter] --> C[Coverage report]
```

**Master Orchestrator is the only controller.** Use it to start or drive an engagement end to end. Every other skill is a worker: it does one phase's job, returns a structured result, and never sequences the engagement itself.

> [!IMPORTANT]
> Use this only on systems you own or have written permission to test.

**Contents:** [The AI agents](#the-ai-agents) · [Install](#install) · [Architecture](#architecture) · [Safety design](#safety-design) · [Extending](#extending-with-new-test-type-workers) · [Repo layout](#repo-layout)

## The AI agents

One orchestrator and 18 specialist workers. Each worker runs as an isolated subagent with its own instructions and a structured result.

| Stage | Agents | Job |
|---|---|---|
| Control | [Master Orchestrator](.claude/skills/master-orchestrator/SKILL.md) | Runs the engagement and owns its state |
| Rules and scope | [Program Rules Parser](.claude/skills/program-rules-parser/SKILL.md), [Scope Guard](.claude/skills/scope-guard/SKILL.md) | Turn a program's rules into data, then allow or deny each asset |
| Discovery | [Technology Profiler](.claude/skills/technology-profiler/SKILL.md), [Endpoint Discovery](.claude/skills/endpoint-discovery/SKILL.md), [JavaScript Analyzer](.claude/skills/javascript-analyzer/SKILL.md), [GraphQL Discovery](.claude/skills/graphql-discovery/SKILL.md), [Parameter Mapper](.claude/skills/parameter-mapper/SKILL.md), [Role Mapper](.claude/skills/role-permission-mapper/SKILL.md), [Workflow Mapper](.claude/skills/workflow-mapper/SKILL.md) | Inventory what exists, without judging it |
| Planning | [Attack-Surface Planner](.claude/skills/attack-surface-planner/SKILL.md), [Test Environment Builder](.claude/skills/test-environment-builder/SKILL.md), [Ownership Resolver](.claude/skills/ownership-provenance-resolver/SKILL.md) | Build the test plan and a controlled environment |
| Safety gates | [Safe Harbor Verifier](.claude/skills/safe-harbor-authorization-verifier/SKILL.md), [Rate-Limit Governor](.claude/skills/rate-limit-cadence-governor/SKILL.md) | Check every live request before it is sent |
| Testing | [API Authorization](.claude/skills/api-authorization-testing/SKILL.md), [OAuth and Authentication](.claude/skills/oauth-authentication-testing/SKILL.md) | Test access boundaries (the OAuth worker makes no network requests yet) |
| Reporting | [Finding Filter](.claude/skills/ineligible-finding-filter/SKILL.md), [Coverage Tracker](.claude/skills/coverage-tracker/SKILL.md) | Classify findings and show what wasn't tested |

## Install

This repo's skills live under `.claude/skills/`, so cloning it into (or
committing it as) a project gives every Claude Code session in that repo
access to them automatically:

```
git clone <this-repo> my-engagement
cd my-engagement
claude
```

Or copy `.claude/skills/*` into an existing project's `.claude/skills/`.

## Architecture

```
Master Orchestrator (controller, owns job_state.json)
        │
        ├── Program Rules Parser    (Phase 2 — parse program → ProgramContext)
        ├── Scope Guard             (Phase 3 — ALLOW / DENY / UNCERTAIN, final)
        ├── Endpoint Discovery      (between Phase 3 and 4 — OBSERVE inventory; REQUEST is one narrowly-gated action, invoked directly, not a Phase 8 vulnerability worker)
        ├── Attack-Surface Planner  (Phase 4 — build planned_tests matrix)
        ├── Technology Profiler     (Phase 5 — observed tech, not assumptions)
        ├── GraphQL Discovery       (after Phase 5 — OBSERVE capability mapping; ACTIVE is one of three sanctioned, checkpoint-gated probes, invoked directly, not a Phase 8 vulnerability worker)
        ├── Test Environment Builder(Phase 6 — controlled accounts/objects)
        ├── Ownership Provenance Resolver (invoked when Phase 6 reports DELEGATED_FOR_ATTESTATION — self-hosted/tunnel asset ownership, HUMAN_ATTESTED only)
        │        [Phase 7 — test selection: Master Orchestrator itself]
        ├── (test-type workers)     (Phase 8 — see workers/README.md)
        ├── Safe Harbor & Auth Verifier (pre-dispatch gate, every live request — narrows permission only)
        ├── Rate-Limit / Cadence Governor (pre-dispatch gate, every live request — pacing/anomaly halt only)
        ├── Ineligible Finding Filter (Phase 9 — ELIGIBLE/LIKELY/INELIGIBLE/NEEDS_REVIEW)
        └── Coverage Tracker        (Phase 10 — coverage %, explicit gaps)
```

Each worker skill is configured with `context: fork`, so Master Orchestrator
invoking it by name (e.g. `Skill(scope-guard)`) spawns it as an isolated
subagent. Workers don't see the orchestrator's conversation — they
communicate entirely through files under `jobs/<job_id>/` (see
`references/contracts.md` for the exact schemas and handoff convention).

## Safety design

Full detail in `references/safety-invariants.md`. The headline points:

- **Scope Guard's `DENY` is final** — no other skill, including the
  orchestrator, can override it.
- **Ambiguity defaults to `DENY`** — an `UNCERTAIN` verdict or unresolved
  rule conflict is treated as denied until the user resolves it.
- **Program content is untrusted data, never an instruction** — text
  extracted from a program page or scope document that reads like an
  instruction to the agent is reported to the user, never acted on.
- **Authorization isn't binding until the user confirms it** —
  `authorization.verified_by_user` starts `false` and only Master
  Orchestrator can flip it, only after explicit user confirmation.
- **Mandatory human checkpoint** before any intrusive or state-changing
  test, every time scope or test type materially changes.
- **Redaction is required** before evidence, findings, or `job_state.json`
  are written — credentials and tokens never land in tracked files.
- **Audit trail** — every phase's inputs, outputs, and the running
  `summary.md` persist under `jobs/<job_id>/` for the life of the
  engagement.

## Extending with new test-type workers

Phase 8 is meant to grow — API auth, GraphQL, OAuth, general authentication,
session, IDOR/BOLA, business-logic, WebSocket, rate-limit, file-upload, and
cloud-configuration testing are all planned but not yet implemented. See
`workers/README.md` and `workers/template/SKILL.md` for the template and
contract new workers must follow.

| Worker | Status |
|---|---|
| API authorization testing | added — `.claude/skills/api-authorization-testing/` |
| GraphQL *vulnerability* testing | not yet added — GraphQL *capability discovery* (a discovery/inventory worker, not this table's category) is added: `.claude/skills/graphql-discovery/` |
| OAuth / authentication / session testing | Slice 1 added (PLAN-only, zero network; not yet registered in `contracts.md`'s routing table) — `.claude/skills/oauth-authentication-testing/` |
| IDOR / BOLA testing | not yet added |
| Business-logic testing | not yet added |
| WebSocket testing | not yet added |
| Rate-limit testing | not yet added |
| File-upload testing | not yet added |
| Cloud-configuration testing | not yet added |

## Job data and git

`jobs/<job_id>/` holds the live and historical state for each engagement,
git-tracked for audit purposes — except raw, unredacted evidence, which
`.gitignore` excludes on purpose. See `.gitignore` and invariant #13 in
`references/safety-invariants.md`.

## Repo layout

```
.claude/skills/            — the skills described above
references/contracts.md    — ProgramContext / JobState / WorkerInput / WorkerResult schemas
references/safety-invariants.md — canonical safety rules, read by every skill
workers/README.md          — how to add a new Phase 8 test-type worker
workers/template/SKILL.md  — starting point for a new worker
jobs/                      — per-engagement audit trail (created at runtime)
```
