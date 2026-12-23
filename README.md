![Vulnerability Research Orchestrator](.github/assets/banner.webp)

# Vulnerability Research Orchestrator

![Claude Code](https://img.shields.io/badge/Claude%20Code-skills-101418) [![tests](https://github.com/aksherman14/security-research/actions/workflows/tests.yml/badge.svg)](https://github.com/aksherman14/security-research/actions/workflows/tests.yml) ![Use](https://img.shields.io/badge/use-authorized%20testing%20only-c2410c)

A platform-agnostic, subagent-based Claude Code skill set for **authorized** vulnerability research and bug bounty work: HackerOne, Bugcrowd, Intigriti, YesWeHack, private disclosure programs, internal assessments, or your own app, lab or staging environment.

## At a glance

| | |
|---|---|
| **The problem** | Security testing done carelessly can break rules or reach systems nobody approved. |
| **What this does** | Reads a program's rules, plans the allowed tests, runs them in order and reports what wasn't covered. |
| **The team** | 1 orchestrator and 18 specialist workers |
| **What keeps it safe** | Scope and safety checks run before every live request, and any of them can stop it. |
| **Who decides** | A person approves every intrusive step. |
| **Proof** | 1,180 automated tests |

![One orchestrator and 18 workers in five stages](.github/assets/agents.webp)

**Master Orchestrator is the only controller.** Use it to start or drive an engagement end to end. Every other skill is a worker: it does one phase's job, returns a structured result, and never sequences the engagement itself.

> [!IMPORTANT]
> Use this only on systems you own or have written permission to test.

**Contents:** [The AI agents](#the-ai-agents) · [The production run](#the-production-run) · [Install](#install) · [Architecture](#architecture) · [Safety design](#safety-design) · [Extending](#extending-with-new-test-type-workers) · [Repo layout](#repo-layout)

## The AI agents

One orchestrator and 18 specialist workers. Each worker runs as an isolated subagent with its own instructions and a structured result.

| Stage | Agent | Role | Not allowed to |
|---|---|---|---|
| Control | [Master Orchestrator](.claude/skills/master-orchestrator/SKILL.md) | Runs the engagement and owns its state | Override a denied asset |
| Rules and scope | [Program Rules Parser](.claude/skills/program-rules-parser/SKILL.md) | Turns a program's rules into data | Start or approve testing |
| Rules and scope | [Scope Guard](.claude/skills/scope-guard/SKILL.md) | Allows or denies each asset, and its answer is final | Treat unclear as allowed |
| Discovery | [Technology Profiler](.claude/skills/technology-profiler/SKILL.md) | Records the technologies actually seen | Assume |
| Discovery | [Endpoint Discovery](.claude/skills/endpoint-discovery/SKILL.md) | Lists the endpoints already known | Call anything a vulnerability |
| Discovery | [JavaScript Analyzer](.claude/skills/javascript-analyzer/SKILL.md) | Reads code already held for routes and secrets | Use the network, or try a secret |
| Discovery | [GraphQL Discovery](.claude/skills/graphql-discovery/SKILL.md) | Maps operations and types | Run a change-making operation |
| Discovery | [Parameter Mapper](.claude/skills/parameter-mapper/SKILL.md) | Lists every input and its type | Use the network |
| Discovery | [Role and Permission Mapper](.claude/skills/role-permission-mapper/SKILL.md) | Lists declared roles and permissions | Claim that a role works |
| Discovery | [Workflow Mapper](.claude/skills/workflow-mapper/SKILL.md) | Lists declared states and steps | Run a step |
| Planning | [Attack-Surface Planner](.claude/skills/attack-surface-planner/SKILL.md) | Builds the test matrix, each test tied to a rule | Plan against an asset that isn't allowed |
| Planning | [Test Environment Builder](.claude/skills/test-environment-builder/SKILL.md) | Prepares the tester's own accounts and objects | Use a real person's data |
| Planning | [Ownership Resolver](.claude/skills/ownership-provenance-resolver/SKILL.md) | Records proof that an asset is the tester's | Accept a claim without a record |
| Safety gates | [Safe Harbor Verifier](.claude/skills/safe-harbor-authorization-verifier/SKILL.md) | Checks that each live request is authorized | Widen permission |
| Safety gates | [Rate-Limit Governor](.claude/skills/rate-limit-cadence-governor/SKILL.md) | Decides if the next request may go now | Approve a test |
| Testing | [API Authorization](.claude/skills/api-authorization-testing/SKILL.md) | Tests access boundaries between the tester's own accounts | Try other people's IDs |
| Testing | [OAuth and Authentication](.claude/skills/oauth-authentication-testing/SKILL.md) | Plans login and token tests. It makes no network requests yet. | Attack passwords or bypass MFA |
| Reporting | [Finding Filter](.claude/skills/ineligible-finding-filter/SKILL.md) | Classifies findings against the program's rules | Delete a finding |
| Reporting | [Coverage Tracker](.claude/skills/coverage-tracker/SKILL.md) | Shows what was tested and what wasn't | Call an engagement complete with gaps |

## The production run

```mermaid
flowchart TD
    IN[1 Intake] --> RP[2 Rules parser]
    RP --> C1{{Person confirms<br/>authorization}}
    C1 -->|no| STOP[Stop]
    C1 -->|yes| SG{{3 Scope guard}}
    SG -->|deny or uncertain| STOP
    SG -->|allow| DI[4 Profile and discover<br/>seven passive workers]
    DI --> PL[5 Attack-surface planner]
    PL --> EN[6 Test environment<br/>and proof of ownership]
    EN --> SE{{7 Test selection<br/>scope and rule gates}}
    SE -->|not permitted| SK[Skipped, with reason]
    SE -->|planned| HC{{Person approves<br/>intrusive steps}}
    HC -->|no| SK
    HC -->|yes| GA{{Safe harbor and<br/>rate-limit checks}}
    GA -->|not authorized| SK
    GA -->|clear| TE[8 Test workers]
    TE -->|before each request| GA
    TE --> FF[9 Finding filter]
    FF --> CT[10 Coverage tracker]
    SK --> CT
    CT --> RE[Report with gaps shown]
```

[Every phase, gate and failure in detail](docs/workflow.md)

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

The phases are numbered in the diagram above. The orchestrator chooses tests in phase 7 itself, and no worker can start another.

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
