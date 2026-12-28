# Project memory

Rules that come from real bugs, and a short log of work sessions. Limit: 400 lines. When the log grows, remove its oldest entries; the git history keeps them.

## Mandatory fixed rules

A rule is added only after a real bug, with a number that is not used again. Each states the problem, the fix and the test that pins it.

No rule exists yet, because the repository has no application code.

## Session log

Newest first, at most three lines for each session.

- **2026-12-29.** `dark-factory` runs whole phases and sets the status on the project board. The owner deferred the trials of phase 0 (VD-44) and asked for
  phase 2 to be completed with the factory.
- **2026-12-29.** Skill `dark-factory` added. It was tested with stand-ins for claude and gh in a temporary repository; no real story has been run.
- **2026-12-29.** Push gate, CI, AGENTS.md and this file added. The repository had no Go module, so the gate was tested with a small module in a
  temporary clone. Open items: [REMAINING_WORK_2026-12-29.md](REMAINING_WORK_2026-12-29.md).
