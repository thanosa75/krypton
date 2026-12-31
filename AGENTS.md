# How work is done in this repository

For anyone who changes this repository, people and coding agents alike. Each rule gives its reason and what enforces it:
**hook** (git hook in `dev/githooks`), **CI** (`.github/workflows/ci.yml`), **test**, **GitHub** (branch protection) or **review** (nothing automatic).

## 1. Overview

Krypton is a planned password vault that syncs between the devices of a group. State on 2026-12-30: **design**, followed by a first Go module, `sync/`,
whose package `peer` holds the device keys, the joining code, the invitation, the creation of a group, the relay list, the choice of relay regions, the signed list of members and devices with the rules for handover and recovery links, the removal of people and devices, the encrypted session with the exchange of the member list, the network node of each group, local discovery of the devices of a group, the limits on relay use, the exchange of device records for a join on the local network, and the join session that adds a new person's device after its approval, a further device of the same person that a member approves, and compares a six-digit number before the approval, while `replica` has no code yet. The repository holds the plan, 132 user stories, a press kit, a static landing page, that module, the generator of test
vectors in `doc/vectors`, a second program in `doc/recheck` that recalculates the vectors from the text of the specifications, and the checks described here. It has no npm project, no container image and no deployment.

| Path | Content |
|---|---|
| `doc/` | Plan, requirements, decisions, gaps, stories, diagrams |
| `doc/vectors/` | Go module that generates the test vectors of the specifications; run `go run .` there after a change |
| `doc/recheck/` | Go module, standard library only, that recalculates the test vectors from the text of the specifications; run `go run .` there after a change |
| `site/` | Landing page: static HTML and CSS, not published |
| `press-kit/` | Logos, icons, colours and facts |
| `sync/` | Go module `github.com/thanosa75/krypton/sync` with the packages `peer` (device keys, joining code, invitation, creation of a group, relay list, choice of relay regions, signed list of members and devices with the rules for handover and recovery links, removal of people and devices, encrypted session with the exchange of the member list, network node of each group, local discovery of the devices of a group, limits on relay use (traffic, retries and one connection per region), the exchange of device records for a join on the local network, and the join session that adds a new person's device after its approval, a further device of the same person that a member approves, and compares a six-digit number before the approval) and `replica` (no code yet) |
| `dev/`, `Makefile` | Checks, used by the hooks and by CI |
| `.claude/skills/dark-factory/` | Runs stories or whole phases, in parallel, up to merged pull requests |

Planned code, none of it present ([doc/README.md](doc/README.md), section 4):

| Path | Content | Story |
|---|---|---|
| `trials/<name>/` | Throwaway trials of phase 0, each with its own `go.mod` | KR-001 to KR-009 |
| `app/` | Module with the Wails app; `app/core` does not import Wails | KR-065 |

The app will run on the user's device. The project runs no server; the relays belong to Tailscale (VD-25).

## 2. Build and test commands

| Command | Effect |
|---|---|
| `make hooks` | Installs the git hooks. Run it once in each clone |
| `make help` | Lists all targets |
| `make ci` | Every check of a pull request, on the working tree |
| `make prepush` | The push gate on a clean checkout of `HEAD`, without pushing |
| `make fmt` | Formats the Go files |
| `make tidy-check` | Fails when a `go.mod` or `go.sum` is not tidy |
| `make lib-check` | Checks the modules in `LIB_DIRS`: forbidden dependencies, and builds without C for macOS and Windows |
| `make go-bump V=X.Y.Z` | Changes the Go version in every module and `golang:` image |

Settings are in [`dev/gate.env`](dev/gate.env): modules, npm projects, coverage floor, tool versions. The Go targets run in every directory of `GO_DIRS`,
which now holds `sync`, `doc/vectors` and `doc/recheck`. `LIB_DIRS` lists the modules that other programs import. Needed on the machine: Go, a C compiler (for the race detector), make, Python 3, and npm once `WEB_DIRS` is set.

**Adding a Go module or npm project:** add its directory to `GO_DIRS` or `WEB_DIRS` in the same commit. `dev/projects.sh` fails when a tracked `go.mod`,
`package.json` or `.go` file is not covered, because the gate would otherwise pass without checking it. (hook, CI)

An npm project needs the scripts `typecheck`, `lint` and `test` and a lock file, because `make web-check` calls them.

What the push gate does:

- It checks each pushed commit in a temporary worktree, so uncommitted files cannot hide a failure.
- It runs, in order: project list, Go version, tidy, format, vet, lint, govulncheck, library check, tests with the race detector and coverage, web checks,
  integration tests when `INTEGRATION_RE` matches, and repeated runs of changed tests.
- It skips the code checks only when every changed file is a `.md` file or a `.mmd`, `.png` or `.svg` file under `doc/`.
- A missing tool fails the push.
- A commit without `dev/gates.sh` cannot be pushed. Rebase older branches on `develop` first.

## 3. Branches and pull requests

- Branch from `develop` and open the pull request against `develop`. `main` receives reviewed states of `develop`. (review)
- `main` and `develop` accept changes only through pull requests on which the checks `lint`, `test`, `web` and `integration` pass, administrators
  included. A job that is renamed in `ci.yml` must also be renamed in the branch protection, or no pull request can be merged. (GitHub)
- Commit subjects start with the kind of change, such as `docs:` or `fix:`, as in the existing history. (review)
- Commit or push only when the owner asks, because the repository is public. A ticket or phase that the owner starts in the dark factory is such a request, for
  those tickets only. It includes setting their status on the project board, writing to and closing their issues, and deleting their `factory/` branches
  after the merge. (review)
- Never use `--no-verify` or change `core.hooksPath`, because both switch the checks off. (`dev/agent-guard.py` for Claude Code; review for others)

## 4. Code style

These rules apply to every Go file.

- Code is formatted with gofmt and passes `go vet` and the linters in `.golangci.yml`, so that reviews can concentrate on behaviour. (hook, CI)
- Logs use `log/slog` with key-value fields. `fmt.Print*`, `print` and `println` are refused by `forbidigo`. A library package uses the logger of its
  caller and does not write to stdout or stderr (LIB-02, LIB-04). (hook and CI for the print functions; review for the rest)
- Errors are wrapped with `%w` and compared with `errors.Is` or `errors.As`, so that callers can react to the cause. (hook and CI, `errorlint`)
- Code returns errors and does not panic, because a panic in a library ends the caller's program. (review)
- Each file that is not trivial has a `_test.go` file with the same base name, in the same change, so that tests are easy to find. (review)
- A file that handles requests or exposes calls to the interface starts with a comment that lists inputs, outputs with their source, and calls to other
  components. The comment changes with the code. (review)
- Shared values such as limits, time spans and the product name have one definition, and a test compares documents and interface with it. Two copies
  drift apart. (review; test once such a value exists)
- A contract that several components obey is written as numbered obligations, each pinned by a test, so that a gap is visible. (review)

## 5. Testing

- Unit tests use no network outside the computer and no real accounts, so that they give the same result everywhere. (review)
- Integration tests carry the build tag `integration` and run with `make test-integration`. The paths that need them go into `INTEGRATION_RE`. (hook, CI)
- Tests against live services, such as Tailscale's relays, are skipped unless an environment variable is set, because those services give this project no
  guarantee. (review)
- Tests do not use a sleep to wait for something. They poll with a deadline or use a simulated clock. Changed tests are repeated 30 times under the race
  detector to find timing faults. (hook for the repetition; review for the rest)
- Each module keeps at least 80% coverage, the value proposed in KR-026. (hook, CI)

## 6. Security baseline

**Holds today**

- No secret is in the repository, as far as a search by file name shows; no scanner runs. (review)
- CI has read access to the repository only, uses no stored secret, and pins its actions to commits. (review)
- Known vulnerabilities that the code can reach fail the check, on each change and every night. (hook, CI)

**Required of the first code, with nothing implemented yet**

- The security requirements are SEC-V01 to SEC-V19 in [doc/REQUIREMENTS.md](doc/REQUIREMENTS.md). They take precedence over this list.
- Secrets do not reach logs, error texts, crash reports or window titles (SEC-V09, KR-128).
- Configuration is read in one package and checked at start. Groups of optional settings are complete or absent. An incomplete set stops the start.
- A value supplied by another device does not grant access or serve as a cache key until its signature is checked.
- Anything that accepts connections, such as the control server inside the app (VD-43), limits message size, sets timeouts, bounds concurrent work,
  recovers from a panic, and reports ready only after a real check of what it depends on.
- The app window loads no remote content (SEC-V12).

Rules for CORS, a metrics listener and container images are left out because the plan has none of them. If a server is added, it gets
restrictive CORS, a separate metrics listener and a distroless image that does not run as root.

## 7. Rules for every change

- Keep replies short. State assumptions and ask when something is unclear. (review)
- Write the least code that meets the need and change only what the task requires. (review)
- Define a check for success before starting. For a bug, write the failing test first. (review)
- Every change that a user can notice updates [CHANGELOG.md](CHANGELOG.md). (review)
- There is no version constant yet, because there is no program. `sync/` will be versioned by tags `sync/vX.Y.Z` (KR-064) and the app by one constant
  (KR-065). From then on a landing on `develop` raises the patch number, and only the owner asks for a minor or major number. Of two open changes, the second rebases
  and takes the next number. If that causes repeated conflicts, propose assigning the number at release. (review)
- The first feature flag creates `doc/FEATURE_FLAGS.md`, with the default and the value in each environment. Each flag is updated there in the same push. (review)
- Diagrams are Mermaid sources in `doc/diagrams/*.mmd`, with the rendered PNG beside them, because not every reader renders Mermaid. Render with
  `mmdc -c doc/diagrams/mermaid-config.json -i X.mmd -o X.png`. (review)
- Vulnerabilities are fixed by an upgrade and not waived. If no fix exists, stop and ask the owner. (review)
- A failing gate is fixed at its cause. Lowering a limit or removing a linter needs the owner's agreement. (review)
- Work left open and bugs found but not fixed go into `doc/REMAINING_WORK_<YYYY-MM-DD>.md`, committed with the work, so that others see them. (review)
- A design question or decision goes into [doc/DECISIONS.md](doc/DECISIONS.md) or [doc/GAPS.md](doc/GAPS.md) with a number, because the stories refer to those numbers. (review)
- A procedure that is repeated, such as a release, becomes a skill in `.claude/skills/<name>/SKILL.md` and is updated with what it describes. It holds no
  secrets and no personal data. The first is [dark-factory](.claude/skills/dark-factory/SKILL.md). (review)

## 8. Before committing

Only what no hook checks:

1. The change does what the story asks, and its criteria are met.
2. New code has tests that fail without it.
3. CHANGELOG, stories and the documents in section 9 agree with the change.
4. Changed diagrams are rendered again.
5. No secret or personal data is in the change. The repository is public.

## 9. Documentation

**Living reference.** If one of these disagrees with the code, the document is wrong and is corrected.

| Document | Content |
|---|---|
| [doc/README.md](doc/README.md) | Plan: scope, architecture, security design, phases |
| [doc/REQUIREMENTS.md](doc/REQUIREMENTS.md) | Numbered requirements |
| [doc/DECISIONS.md](doc/DECISIONS.md) | Decisions, working defaults, actions for the owner |
| [doc/GAPS.md](doc/GAPS.md) | Known gaps and the rule for each |
| [doc/PEER_SPEC.md](doc/PEER_SPEC.md) | Identities, sessions and keys of `peer`; version 2, reviewed in KR-025 |
| [doc/PEER_GROUPS_SPEC.md](doc/PEER_GROUPS_SPEC.md) | Joining, membership, removal and recovery of `peer`; version 3; version 2 reviewed in KR-025, version 3 from KR-046, not reviewed |
| [doc/PEER_NETWORK_SPEC.md](doc/PEER_NETWORK_SPEC.md) | Addresses, relay regions, paths and use of relays of `peer`; version 4; version 2 reviewed in KR-025, version 3 from KR-143, version 4 from KR-046, not reviewed |
| [doc/PEER_REVIEW.md](doc/PEER_REVIEW.md) | Review record of the three `peer` specifications, with the findings; closed |
| [doc/WALKTHROUGH.md](doc/WALKTHROUGH.md) | Processes step by step |
| [doc/SCREENS.md](doc/SCREENS.md) | The 54 approved screens |
| [doc/stories/README.md](doc/stories/README.md) | Stories, order, dependencies, assumptions |
| [doc/MEMORY.md](doc/MEMORY.md) | Rules that come from real bugs, and the session log |
| [CHANGELOG.md](CHANGELOG.md) | Changes that a user can notice |

**Dated analysis or plan.** These describe one point in time. Verify a statement before acting on it.

| Document | Content |
|---|---|
| [doc/SECURITY-BULLETIN.md](doc/SECURITY-BULLETIN.md) | Design for an external reviewer, based on plan version 0.15 |
| [doc/USER-STORIES-PROMPT.md](doc/USER-STORIES-PROMPT.md) | Prompt that produced the stories on 2026-12-28 |
| [doc/REMAINING_WORK_2026-12-29.md](doc/REMAINING_WORK_2026-12-29.md) | Open items of the push gate and CI |
