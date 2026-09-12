# Adding a new test-type worker skill

Phase 8 (Testing) is designed to grow. Planned additions include: API
authorization testing, GraphQL testing, OAuth testing, general
authentication testing, session testing, IDOR/BOLA testing, business-logic
testing, WebSocket testing, rate-limit testing, file-upload testing, and
cloud-configuration testing. API authorization testing
(`.claude/skills/api-authorization-testing/`) is the first of these to be
implemented, and is a working example of the template and contract below;
the rest do not exist yet — this folder holds the template and contract
they must follow.

## Steps

1. Copy `workers/template/SKILL.md` to
   `.claude/skills/<test-type>/SKILL.md` (e.g. `.claude/skills/idor-bola/`).
2. Fill in every `REPLACE-ME` with the actual test procedure for that
   vulnerability class or technology.
3. Keep the frontmatter shape: `context: fork`, `agent: general-purpose`,
   `background: false`. This is what makes Master Orchestrator's delegation
   pattern work — invoking the skill by name spawns it as an isolated
   subagent that blocks until it returns a result.
4. Keep the three non-negotiable behaviors from the template:
   - only test a target Scope Guard has marked `ALLOW`, as given in
     `WorkerInput.scope_verdict` — never re-derive scope yourself,
   - never expand scope or decide the human checkpoint is satisfied,
   - redact evidence and stop at minimum-necessary-proof.
5. Register it deterministically: add your worker's canonical
   `vulnerability_class` values (one row each) to the routing table in
   `references/contracts.md` ("Canonical `vulnerability_class` values and
   Phase 8 routing"), and make sure Attack-Surface Planner emits those exact
   strings for the categories your worker owns. Master Orchestrator routes
   by exact string match against that table — it does not infer a match
   from a worker's name or description, so a category with no row in the
   table will never be delegated to your worker.
6. Add a short entry to the root `README.md` worker table.

## Contract every worker must satisfy

Read `references/contracts.md` and `references/safety-invariants.md` in
full before writing a new worker — don't paraphrase them from memory into
the new skill. Every worker:

- reads its `WorkerInput` from the file path passed in `$ARGUMENTS`,
- does exactly its phase's job,
- writes a `WorkerResult` to `jobs/<job_id>/outputs/<test_id>-output.json`,
- returns a short plain-text summary as its final answer,
- never writes to `job_state.json` directly,
- never widens `program_context.scope`,
- never overrides a Scope Guard `DENY`.

A worker that finds itself wanting to do any of the "never" items above
should instead report it as a `blocker` or `warning` in its `WorkerResult`
and let Master Orchestrator decide.
