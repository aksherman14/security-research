# Adding a new test-type worker skill

Phase 8 (Testing) is designed to grow. Planned additions include: API
authorization testing, GraphQL testing, OAuth testing, general
authentication testing, session testing, IDOR/BOLA testing, business-logic
testing, WebSocket testing, rate-limit testing, file-upload testing, and
cloud-configuration testing. None of these exist yet — this folder just
holds the template and contract they must follow.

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
5. Register it in Master Orchestrator's Phase 8 delegation logic (or just
   let Master Orchestrator discover it by name when Attack-Surface Planner
   produces a `vulnerability_class` matching your worker — no code change
   needed there, but update the Phase 8 section of
   `.claude/skills/master-orchestrator/SKILL.md` if you want it explicitly
   named in the phase description).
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
