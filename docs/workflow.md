# How an engagement runs

Permission is checked four times: when the engagement starts, for each asset, for each test and for each live request.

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

## Step by step

| Step | Starts when | Who | Produces | Gate to pass |
|---|---|---|---|---|
| 1. Intake | A person starts an engagement | Orchestrator | A new job folder | None |
| 2. Rules | Program material is provided | Program Rules Parser | Scope and rules as data | A person confirms they are authorized |
| 3. Scope | Rules are confirmed | Scope Guard | Allow, deny or uncertain per asset | Only allowed assets continue |
| 4. Discover | Assets are allowed | Seven discovery workers | Technologies, endpoints, inputs, roles, workflows | Passive by default. An active probe needs its own approval. |
| 5. Plan | Discovery is done | Attack-Surface Planner | A test matrix | Every test names the rule behind it |
| 6. Prepare | A test needs accounts | Test Environment Builder, Ownership Resolver | The tester's own accounts and proof | No third-party data |
| 7. Select | The matrix is ready | Orchestrator | Tests marked planned or skipped | Scope allows it and a rule clearly permits it |
| 8. Test | A person approves | Test workers | Evidence with secrets removed | Safe harbor and rate-limit checks, for every request |
| 9. Classify | There are candidate findings | Finding Filter | Eligible, ineligible or needs review | Nothing is deleted |
| 10. Cover | Testing ends | Coverage Tracker | Coverage and open gaps | Gaps are shown, never hidden |

## When something goes wrong

| What happens | Response |
|---|---|
| Scope is unclear | It counts as denied until a person settles it. |
| The rules don't mention a technique | The test is blocked, not assumed to be fine. |
| A page tells the agent to do something | It is reported to the person and never followed. |
| A response looks unusual | The rate-limit governor holds or stops the next request. |
| A run is interrupted | State is on disk in `jobs/`, so work resumes from the last finished phase. |

## What only a person can do

- Confirm authorization.
- Approve intrusive or state-changing tests, again whenever the scope changes.
- Allow automated testing.
- Submit a report.

## Run it

Open the repo in Claude Code and ask: *"Use master-orchestrator to start an engagement."* Use it only on systems you own or have written permission to test.

### One live request

```mermaid
sequenceDiagram
    participant P as Person
    participant M as Orchestrator
    participant V as Safe harbor
    participant R as Rate limit
    participant T as Test worker
    M->>P: May I run this test?
    P-->>M: Yes, for this scope
    M->>V: Is this exact request authorized?
    V-->>M: Authorized
    M->>R: May it go now?
    R-->>M: Continue
    M->>T: Run one request
    T-->>M: Result, with secrets removed
    M->>R: Anything unusual in the response?
    R-->>M: Continue, review or stop
```
