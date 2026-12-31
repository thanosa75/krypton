#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Dark factory: takes tickets, or whole phases of them, from doc/stories to merged pull requests.

Inputs:  tickets and phases named on the command line; story texts from the reviewed branch; phase
         (milestone), links "blocked by", state and board status of the issues on GitHub; CI state;
         decisions from the command line or the web page.
Outputs: one web page per ticket and one per flow on 127.0.0.1; one pull request per ticket; the
         status of each ticket on the project board; nudges to the orchestrator's pane. All state is
         in the event logs <home>/runs/<run>/events.jsonl and <home>/flows/<flow>/events.jsonl, and
         each page is a pure function of its log (see step() and flow_step()).
Calls:   claude (headless, one process per agent), git, make, gh, herdr or tmux.
"""
import argparse
import contextlib
import fcntl
import fnmatch
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path(os.environ.get("FACTORY_REPO") or HERE.parents[2])
HOME = Path(os.environ.get("FACTORY_HOME") or Path.home() / ".local/state/dark-factory" / REPO.name)
POLL = float(os.environ.get("FACTORY_POLL", "15"))  # seconds between looks at GitHub
LINGER = float(os.environ.get("FACTORY_LINGER", "900"))  # seconds the page stays up after the end
FIRST_PORT = int(os.environ.get("FACTORY_PORT", "8741"))
ROOM = float(os.environ.get("FACTORY_ROOM", "15")) * 1e9  # free bytes on the disk that agents, checks and pushes need to start
CACHE_AGE = 2 * 60 * 60  # Go renews the time of a cache file in use only once an hour, so younger files may belong to a running build

BASE = "develop"
MAX_TICKETS = 5  # at work at once; a ticket that waits for a decision gives its place away
MAX_WAITING = 5  # a flow starts nothing new while this many tickets wait for a decision
MAX_LAUNCHES = 4  # of one ticket by one flow, when its runner dies
LADDER = ["haiku", "sonnet", "opus"]
REPAIR = "repair"  # stands for the task of findings that belong to no task of the plan
CI_JUDGES = ("gate", "push gate", "CI")  # all three run the checks of 'make ci'
CI_FAILS = 4  # failures of them in a row on sonnet, before a decision is needed
# role: (first model, most agents at once)
ROLES = {
    "explorer": ("haiku", 2),
    "planner": ("opus", 1),
    "reviewer": ("opus", 1),
    "implementer": ("haiku", 4),
    "verifier": ("sonnet", 2),
}
PHASES = ["setup", "explore", "plan", "review", "implement", "gate", "verify", "publish", "checks"]
AGENT_TIMEOUT = 45 * 60
GATE_TIMEOUT = 60 * 60
CHECKS_TIMEOUT = 60 * 60
LIMIT_PATIENCE = 6 * 60 * 60  # at a usage limit whose end is not known
LIMIT_TEXT = re.compile(r"hit your .{0,40}limit|usage limit|out of usage credits", re.I)
# Status of a ticket on the project board. A column that the board lacks is replaced by In Progress.
BOARD = {"setup": "Planning", "explore": "Planning", "plan": "Planning", "review": "Planning", "implement": "In Progress",
         "gate": "In Progress", "verify": "Verifying", "publish": "Merging", "checks": "Merging"}
COLUMNS = {"Todo": ("GREEN", "This item hasn't been started"), "Planning": ("BLUE", "The factory maps the code and plans the work"),
           "In Progress": ("YELLOW", "This is actively being worked on"), "Verifying": ("ORANGE", "Two verifiers check the change against the plan"),
           "Merging": ("PINK", "The pull request waits for its checks"), "Needs decision": ("RED", "The factory waits for an answer"),
           "Manual check": ("GRAY", "Merged; a person must do the checks named in the issue and then close it"),
           "Done": ("PURPLE", "This has been completed")}
NEEDED_ON_BASE = ["AGENTS.md", "CLAUDE.md", "Makefile", "dev/gates.sh", "dev/githooks/pre-push", ".github/workflows/ci.yml"]
# These switch the checks on or off, so a change to them must be named in the approved plan.
# AGENTS.md is left out by a decision of the owner: a ticket may correct facts in it, and the verifiers refuse a change to its rules.
PROTECTED = ["dev/", ".github/", ".claude/", "Makefile", ".golangci.yml", "CLAUDE.md"]
# Every ticket adds lines to these; both sides are kept when two tickets collide.
UNION_FILES = ["CHANGELOG.md", "doc/MEMORY.md"]
SUBJECT = re.compile(r"(feat|fix|docs|test|refactor|build|ci|chore): \S.{2,80}")

# Every role may read the web. --strict-mcp-config keeps all other MCP servers out; --chrome adds the user's own browser.
WEB = ["WebFetch", "WebSearch", "mcp__claude-in-chrome__*"]
# Read rules and not --add-dir, which would let implementers edit there as well.
GO_SOURCE = ["Read(//usr/local/go/src/**)", "Read(~/go/pkg/mod/**)"]
READ_TOOLS = ["--chrome", "--tools", "Read,Grep,Glob,WebFetch,WebSearch,ToolSearch", "--permission-mode", "manual", "--allowedTools", *WEB, *GO_SOURCE]
# A hook of the user may put "rtk" before a command to shorten its output. These are commands that the agents may run without it too.
RTK = [f"Bash(rtk {c} *)" for c in ("go", "gofmt", "make", "npm", "curl", "git status", "git diff", "git log", "git show", "ls", "grep", "read", "wc")] + ["Bash(rtk git status)", "Bash(rtk git diff)"]
RTK += ["Bash(rtk bypass go *)", "Bash(rtk golangci-lint *)", "Bash(rtk recall *)"] + [f"Bash(rtk git -C * {c}{end})" for c in ("status", "diff", "log") for end in ("", " *")]
LINT = ["Bash(golangci-lint *)"] + [f"Bash(sh {up}dev/golangci-lint.sh *)" for up in ("", "../", "../../")]
SMALL = [f"Bash({c}{end})" for c in ("nproc", "which", "mktemp") for end in ("", " *")]
# The second form catches options before the command, such as git -C DIR push, which the rules above could let through.
NO_GIT = [f"Bash({rtk}git {before}{c}{end})" for rtk in ("", "rtk ") for before in ("", "* ") for c in ("commit", "push", "reset", "checkout") for end in ("", " *")]
WRITE_TOOLS = ["--chrome", "--tools", "Read,Grep,Glob,Edit,Write,Bash,Skill,WebFetch,WebSearch,ToolSearch", "--permission-mode", "acceptEdits",
               "--allowedTools", *WEB, *GO_SOURCE, *LINT, *SMALL, "Bash(curl *)", "Bash(echo *)", "Bash(go *)", "Bash(gofmt *)", "Bash(make *)", "Bash(npm *)", "Bash(python3 *)", "Bash(mmdc *)", *RTK,
               "--disallowedTools", *NO_GIT, "Bash(gh *)"]


def obj(**props):
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def arr(items):
    return {"type": "array", "items": items}


STR = {"type": "string"}
FINDINGS = arr(obj(task=STR, file=STR, problem=STR, fix=STR))
SCHEMAS = {
    "explorer": obj(summary=STR, files=arr(obj(path=STR, why=STR)), constraints=arr(STR), risks=arr(STR)),
    "planner": obj(summary=STR, commit_subject=STR,
                   tasks=arr(obj(id=STR, title=STR, files=arr(STR), instructions=STR, depends_on=arr(STR))),
                   criteria=arr(obj(criterion=STR, met_by=STR)), manual_checks=arr(STR), question=STR),
    "reviewer": obj(approved={"type": "boolean"}, summary=STR, findings=FINDINGS),
    "implementer": obj(summary=STR, tests_run=STR, problems=STR),
    "verifier": obj(approved={"type": "boolean"}, summary=STR, findings=FINDINGS),
}


class Blocked(Exception):
    """The run cannot go on without a decision from the orchestrator."""


class BadOutput(Exception):
    """An agent ended without a usable result. Counts as a rejection."""


class AgentError(Exception):
    """The claude process itself failed."""


class Limited(AgentError):
    """The account is at a usage limit; until is the time of its reset, or None."""

    def __init__(self, text, until):
        super().__init__(text)
        self.until = until


def sh(*cmd, cwd=REPO, check=True, timeout=300, env=None):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))[:200]} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-1500:]}")
    return p


TRIES = 1  # a detached process sets more, because it must outlive a short loss of the network


def online(*cmd, **kw):
    """sh() for reads over the network."""
    for n in range(1, TRIES + 1):
        try:
            return sh(*cmd, **kw)
        except (RuntimeError, subprocess.TimeoutExpired):
            if n == TRIES:
                raise
        time.sleep(min(POLL * n, 120))


def graphql(query, **values):
    args = [x for k, v in values.items() for x in ("-f", f"{k}={v}")]
    return json.loads(online("gh", "api", "graphql", "-F", "owner={owner}", "-F", "repo={repo}", "-f", f"query={query}", *args).stdout)["data"]


def one_line(text, limit=300):
    text = re.sub(r"[\x00-\x20\x7f]+", " ", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------- state: a pure fold over events

def new_state():
    return {"run": "", "ticket": "", "title": "", "issue": None, "branch": "", "tree": "", "url": "", "pid": 0,
            "phase": "setup", "phases": {p: {"visits": 0, "seconds": 0, "since": None} for p in PHASES},
            "agents": {}, "ladder": {}, "maps": {}, "plan": None, "built": [], "findings": [], "verified": False,
            "head": None, "checked": None, "corrected": [],  # last commit, the one the verifiers last read, and the findings since then
            "verdicts": [], "notes": [], "pr": None, "waiting": None, "outcome": None, "status": "",
            "nudges": {}, "cost": 0.0, "started": None, "ended": None, "log": [], "board": None, "paused": None, "halted": False}


def role_of(lane):
    return lane.split("-")[0]


def lanes(role, plan):
    """Lanes with their own count of rejections. Implementers have one for each task, so that only a task whose work is rejected moves up."""
    if role == "implementer":
        return [f"{role}-{t['id']}" for t in (plan or {"tasks": []})["tasks"]] + [f"{role}-{REPAIR}"]
    return [f"{role}-{i}" for i in range(1, ROLES[role][1] + 1)] if role in ("explorer", "verifier") else [role]


def assign(findings, plan, tree=""):
    """Gives each finding to the task that owns its file, so that tasks can be corrected at the same time. An empty task means the repair."""
    tasks, taken, out = (plan or {"tasks": []})["tasks"], {}, []
    for f in findings:
        path = re.sub(r"(:\d[\d:-]*)?$", "", re.split(r"[\s,;]", f["file"].strip().strip("`"))[0], count=1).removeprefix(f"{tree}/")
        task = next((t["id"] for t in tasks if path and owns(t["files"], path)), "")
        if not task and f["task"] in [t["id"] for t in tasks]:
            task = taken.setdefault(path, f["task"]) if path else f["task"]  # a file that the plan does not name still gets one owner
        out.append({**f, "task": task})
    return out


def rung(state, lane):
    return state["ladder"].get(lane) or {"model": ROLES[role_of(lane)][0], "rejects": 0, "exhausted": False, "ci_fails": 0, "top_fails": 0}


def reject(r, lane, judge):
    """Applies one rejection to a rung. Returns what it changes, for the log."""
    at = LADDER.index(r["model"])
    top = at + 1 == len(LADDER)
    if role_of(lane) == "implementer":
        if top:  # one correction on the highest model, then the one below it again
            r.update(model=LADDER[at - 1], rejects=0, ci_fails=0, top_fails=r["top_fails"] + 1)
            r["exhausted"] = r["top_fails"] == 2
            return f"; work of {LADDER[at]} was rejected twice, a decision is needed" if r["exhausted"] else f"; {lane} goes back to {r['model']}"
        if judge in CI_JUDGES and at + 2 == len(LADDER):  # failures of 'make ci' do not reach the highest model
            r["ci_fails"] += 1
            r["exhausted"] = r["ci_fails"] == CI_FAILS
            return f"; {CI_FAILS} failed checks in a row on {r['model']}, a decision is needed" if r["exhausted"] else ""
        r["ci_fails"] = 0
    r["rejects"] += 1
    if r["rejects"] < 2:
        return ""
    if top:
        r["exhausted"] = True
        return f"; {lane} is already on {r['model']}, a decision is needed"
    r.update(model=LADDER[at + 1], rejects=0)
    return f"; {lane} moves up to {r['model']}"


def nudge_step(s, e):
    if e["type"] == "nudge":
        s["nudges"][str(e["id"])] = {"id": e["id"], "t": e["t"], "text": e["text"], "via": e["via"], "state": "waiting"}
        return None
    s["nudges"][str(e["id"])]["state"] = "delivered" if e["ok"] else "failed"
    return f"Nudge {'delivered' if e['ok'] else 'not delivered'}: {e['detail']}"


def step(s, e):
    """Applies one event. No clock, no input and no randomness: the same log gives the same page."""
    kind, t = e["type"], e["t"]
    log = None
    if kind == "run.start":
        s.update({k: e[k] for k in ("run", "ticket", "title", "issue", "branch", "tree", "url", "pid")})
        s["started"] = s["started"] or t
        s.update(board=None, paused=None, halted=False)
        s["phases"][s["phase"]]["since"] = None  # the time without a runner is not work
        for a in s["agents"].values():  # agents of a runner that died
            if a["state"] == "running":
                a.update(state="lost", ended=t)
        log = "Run started" if len(s["log"]) == 0 else "Run resumed"
    elif kind == "phase":
        old = s["phases"][s["phase"]]
        if old["since"] is not None:
            old["seconds"] += t - old["since"]
            old["since"] = None
        s["phase"], s["status"] = e["name"], ""
        s["phases"][e["name"]]["visits"] += 1
        s["phases"][e["name"]]["since"] = t
        log = f"Phase {e['name']}"
    elif kind == "status":
        s["status"] = log = e["text"]
    elif kind == "agent.start":
        s["agents"][e["id"]] = {"id": e["id"], "role": role_of(e["lane"]), "lane": e["lane"], "model": e["model"], "label": e["label"],
                                "task": e.get("task"), "state": "running", "activity": "", "started": t, "ended": None, "pid": e["pid"]}
        s["paused"] = None
        log = f"{e['lane']} started on {e['model']}: {e['label']}"
    elif kind == "paused":
        s["paused"] = {"until": e["until"], "reason": e["reason"]}
        log = f"Paused: {e['reason']}"
    elif kind == "board":
        s["board"] = e["status"]
        log = f"Board: {e['status']}"
    elif kind == "agent.activity":
        s["agents"][e["id"]]["activity"] = e["text"]
    elif kind == "agent.end":
        a = s["agents"][e["id"]]
        a.update(state="done" if e["ok"] else "failed", activity=e["summary"], ended=t)
        s["cost"] += e.get("cost") or 0
        if e["ok"] and a["role"] == "implementer" and a["task"]:
            s["built"] = sorted({*s["built"], a["task"]})
        log = f"{a['lane']} {a['state']}: {e['summary']}"
    elif kind == "map":
        s["maps"][e["lane"]] = e["result"]
    elif kind == "plan":
        s.update(plan=e["plan"], built=[], verified=False, checked=None, corrected=[])
        log = f"Plan with {len(e['plan']['tasks'])} tasks: {e['plan']['summary']}"
    elif kind == "verdict":
        found, hit = e["findings"], [e["lane"]]
        if e["lane"] == "implementer":
            found = assign(found, s["plan"], s["tree"])
            hit = lanes("implementer", s["plan"]) if e["approved"] else [f"implementer-{i}" for i in e.get("tasks") or sorted({f["task"] or REPAIR for f in found})]
            if e["judge"] == "verify":  # 'make ci' passed before it
                for r in s["ladder"].values():
                    r["ci_fails"] = 0
        moved = ""
        for lane in hit:
            r = s["ladder"][lane] = dict(rung(s, lane))
            if e["approved"]:
                r.update(rejects=0, ci_fails=0, top_fails=0)
            else:
                moved += reject(r, lane, e["judge"])
        if role_of(e["lane"]) in ("planner", "implementer"):
            s["findings"] = found
        if e["judge"] == "verify":
            s.update(verified=e["approved"], checked=s["head"], corrected=found)
        elif e["lane"] == "implementer" and e["judge"] != "result check":
            s["corrected"] = s["corrected"] + found
        s["verdicts"].append({k: e[k] for k in ("t", "judge", "lane", "approved", "findings")})
        log = f"{e['judge']} {'approved' if e['approved'] else 'rejected'} {e['lane']}{moved}"
    elif kind == "conflict":
        s["findings"] = assign(e["findings"], s["plan"], s["tree"])
        s["corrected"] = s["corrected"] + s["findings"]
        log = "Merge conflict with " + BASE
    elif kind == "commit":
        if e["by"] == "implementer":
            s["verified"], s["findings"] = False, []
        s["head"] = e["sha"]
        log = f"Commit {e['sha'][:9]}: {e['subject']}"
    elif kind == "pr":
        s["pr"] = {"number": e["number"], "url": e["url"]}
        log = f"Pull request #{e['number']}"
    elif kind in ("nudge", "nudge.end"):
        log = nudge_step(s, e)
    elif kind == "wait":
        s["waiting"] = {"id": e["id"], "reason": e["reason"], "since": t}
        log = f"Waiting for a decision: {e['reason']}"
    elif kind == "decision":
        s["waiting"] = None
        if e["note"]:
            s["notes"].append(e["note"])
        for r in s["ladder"].values():
            if r["exhausted"]:
                r.update(rejects=0, exhausted=False, ci_fails=0, top_fails=0)
        if e["choice"] == "replan":
            s.update(built=[], verified=False)  # the planner gets the old plan and the open findings
        log = f"Decision: {e['choice']}" + (f" ({e['note']})" if e["note"] else "")
    elif kind == "stopped":
        p = s["phases"][s["phase"]]
        if p["since"] is not None:
            p["seconds"] += t - p["since"]
            p["since"] = None
        s["halted"] = True
        log = "Runner stopped; start the ticket again to resume"
    elif kind == "done":
        p = s["phases"][s["phase"]]
        if p["since"] is not None:
            p["seconds"] += t - p["since"]
            p["since"] = None
        s.update(outcome=e["outcome"], ended=t, status="", waiting=None, paused=None)
        log = f"Run ended: {e['outcome']}"
    else:
        raise ValueError(f"unknown event {kind}")
    if log:
        s["log"] = (s["log"] + [{"t": t, "kind": kind, "text": one_line(log, 400)}])[-400:]
    return s


def read_events(path):
    """Reads the log. A last line cut off by a crash is dropped from the file."""
    events, good = [], 0
    raw = path.read_bytes() if path.exists() else b""
    for line in raw.splitlines(keepends=True):
        try:
            if not line.endswith(b"\n"):
                break
            events.append(json.loads(line))
        except ValueError:
            break
        good += len(line)
    return events, good


WORKERS = {"explore": "explorer", "plan": "planner", "review": "reviewer", "implement": "implementer", "verify": "verifier"}


def progress(s):
    """The phases of a run for the progress bars: where it is, and the models that work or last worked in each phase."""
    at, out = PHASES.index(s["phase"]), []
    for i, p in enumerate(PHASES):
        mine = [a for a in s["agents"].values() if a["role"] == WORKERS.get(p)]
        busy = [a["model"] for a in mine if a["state"] == "running"]
        state = "past" if i < at or s["outcome"] == "merged" else "next" if i > at else "stuck" if s["waiting"] or s["outcome"] else "paused" if s["paused"] else "here"
        out.append({"name": p, "state": state, "models": [] if state == "next" else busy or [a["model"] for a in mine[-1:]], "busy": bool(busy),
                    "rounds": s["phases"][p]["visits"], "by": "agents" if p in WORKERS else "program"})
    return out


def load(run):
    s = new_state()
    for e in read_events(HOME / "runs" / run / "events.jsonl")[0]:
        step(s, e)
    return s


# ---------------------------------------------------------------- tickets

def parse_stories(text):
    out = {}
    for m in re.finditer(r"^### (KR-\d+) (.+?)\n(.*?)(?=^#{2,3} |\Z)", text, re.M | re.S):
        body = m[3]
        deps = re.search(r"^- Depends on: (.+)$", body, re.M)
        owner = re.search(r"^- Owner action needed: (.+)$", body, re.M)
        if not deps or not owner:
            raise RuntimeError(f"{m[1]}: the story has no 'Depends on' or 'Owner action needed' line")
        out[m[1]] = {"id": m[1], "title": m[2].strip(), "text": m[0].strip(), "deps": re.findall(r"KR-\d+", deps[1]), "phase": "",
                     "owner": "" if owner[1].strip() == "none" else owner[1].strip(), "owners": re.findall(r"OA-\d+", owner[1])}
    return out


def read_stories():
    """Reads the stories from the reviewed branch. Issue texts are not used: anyone can write one in a public repository."""
    names = sh("git", "ls-tree", "--name-only", f"origin/{BASE}", "doc/stories/").stdout.split()
    return without_deferred([parse(sh("git", "show", f"origin/{BASE}:{n}").stdout) for n in names if re.search(r"/phase-\d+\.md$", n)])


def parse(text):
    """The stories of one file, and whether the owner has deferred them all with a line that begins with **Deferred."""
    return parse_stories(text), bool(re.search(r"^\*\*Deferred\b", text, re.M))


def without_deferred(files):
    """Leaves out deferred stories. A story that depends on one does not wait for it, but its agents are told."""
    off = {t for stories, deferred in files if deferred for t in stories}
    out = {t: s for stories, deferred in files if not deferred for t, s in stories.items()}
    for s in out.values():
        skip_deferred(s, off)
    return out


def skip_deferred(story, off):
    story["deferred"] = sorted({d for d in story["deps"] if d in off} | set(story.get("deferred", [])))
    story["deps"] = [d for d in story["deps"] if d not in off]


ISSUES = """query($owner: String!, $repo: String!, $after: String) { repository(owner: $owner, name: $repo) {
  issues(first: 100, after: $after, labels: ["krypton"]) { pageInfo { hasNextPage endCursor } nodes {
    number title state stateReason milestone { title } blockedBy(first: 50) { nodes { number title state stateReason } }
    projectItems(first: 10) { nodes { id project { id } fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { name } } } } } } } }"""
PROJECTS = """query($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { projectsV2(first: 20) { nodes {
  id title closed field(name: "Status") { ... on ProjectV2SingleSelectField { id options { id name color description } } } } } } }"""


def read_board():
    """The first open project of the repository that has a field Status, or None."""
    for p in graphql(PROJECTS)["repository"]["projectsV2"]["nodes"]:
        if not p["closed"] and p["field"]:
            return {"project": p["id"], "title": p["title"], "field": p["field"]["id"], "options": p["field"]["options"]}
    return None


def read_github():
    """What GitHub holds about each ticket. Only people with write access can set the label krypton, a milestone or a link."""
    def name(issue):
        m = re.match(r"((?:KR|OA)-\d+) ", issue["title"])
        return m[1] if m else f"#{issue['number']}"
    g = {"number": {}, "phase": {}, "blockers": {}, "item": {}, "status": {}, "done": set(), "merged": set(), "board": read_board()}
    after = {}
    while True:
        page = graphql(ISSUES, **after)["repository"]["issues"]
        for i in page["nodes"]:
            t = name(i)
            g["number"][t] = i["number"]
            g["phase"][t] = (i["milestone"] or {}).get("title", "")
            g["blockers"][t] = [name(b) for b in i["blockedBy"]["nodes"]]
            g["done"] |= {name(x) for x in (i, *i["blockedBy"]["nodes"]) if x["state"] == "CLOSED" and x["stateReason"] == "COMPLETED"}
            for item in i["projectItems"]["nodes"]:
                if g["board"] and item["project"]["id"] == g["board"]["project"]:
                    g["item"][t], g["status"][t] = item["id"], (item["fieldValueByName"] or {}).get("name", "")
        if not page["pageInfo"]["hasNextPage"]:
            break
        after = {"after": page["pageInfo"]["endCursor"]}
    for p in json.loads(online("gh", "pr", "list", "--state", "merged", "--base", BASE, "--limit", "1000",
                               "--json", "headRefName,isCrossRepository").stdout):
        if not p["isCrossRepository"] and (m := re.fullmatch(r"factory/(KR-\d+)(-r\d+)?", p["headRefName"])):
            g["merged"].add(m[1])
    return g


def read_tickets():
    """Returns (stories, state on GitHub). A dependency counts when the story or a link on GitHub names it. Whether an owner
    action holds a ticket is decided by the links alone, because some stories name one only for a case that may not occur."""
    fetch()
    stories, g = read_stories(), read_github()
    for t, s in stories.items():
        if t in g["number"]:
            links = [b for b in g["blockers"][t] if b not in s["deferred"]]
            s.update(phase=g["phase"][t], deps=list(dict.fromkeys(s["deps"] + [b for b in links if b.startswith("KR-")])),
                     owners=[b for b in links if not b.startswith("KR-")])
    return stories, g


def ancestors(ticket, stories):
    seen, todo = set(), list(stories[ticket]["deps"])
    while todo:
        d = todo.pop()
        if d not in seen:
            seen.add(d)
            todo += stories[d]["deps"] if d in stories else []
    return seen


def owner_left(story, done):
    return [a for a in story["owners"] if a not in done]


def why_not(ticket, stories, done, busy, owner_done=False, merged=frozenset()):
    """Reasons that keep a ticket from starting; empty when it can start next to the tickets in busy."""
    if ticket not in stories:
        return [f"no story in doc/stories on origin/{BASE}"]
    out = []
    if ticket in done:
        out.append("already complete")
    elif ticket in merged:
        out.append("merged already, but its issue is open: do the manual check and close it, or pass --again with what failed")
    if missing := [d for d in stories[ticket]["deps"] if d not in done]:
        out.append("depends on " + ", ".join(missing))
    for other in sorted(busy - {ticket}):
        if other in stories and (other in ancestors(ticket, stories) or ticket in ancestors(other, stories)):
            out.append(f"linked by a dependency to {other}, which is in this batch or running")
    if not owner_done and (left := owner_left(stories[ticket], done)):
        out.append(f"owner action {', '.join(left)} is open ({stories[ticket]['owner'] or 'linked on GitHub'}); pass --owner-done if it is not needed or done")
    return out


# ---------------------------------------------------------------- plan rules

def owns(files, path):
    return any(path == f or (f.endswith("/") and path.startswith(f)) or fnmatch.fnmatch(path, f) for f in files)


def finding(problem, task="", file="", fix=""):
    return {"task": task, "file": file, "problem": problem, "fix": fix}


def tidy_ids(plan):
    """Writes the task ids in the form that check_plan asks for. A plan is not rejected for a capital letter."""
    tidy = lambda i: re.sub(r"[^a-z0-9]+", "-", i.lower()).strip("-")[:20]
    return {**plan, "tasks": [{**t, "id": tidy(t["id"]), "depends_on": [tidy(d) for d in t["depends_on"]]} for t in plan["tasks"]]}


def check_plan(plan):
    """Rules a plan must meet before a reviewer reads it."""
    out, tasks = [], plan["tasks"]
    ids = [t["id"] for t in tasks]
    most = ROLES["implementer"][1]
    if not 1 <= len(tasks) <= most:
        out.append(finding(f"The plan has {len(tasks)} tasks; it needs 1 to {most}."))
    if len(set(ids)) != len(ids) or not all(re.fullmatch(r"[a-z0-9-]{1,20}", i) for i in ids) or REPAIR in ids:
        out.append(finding("Task ids must be unique, 1 to 20 characters of a-z, 0-9 and '-', and not 'repair'."))
    if not SUBJECT.fullmatch(plan["commit_subject"]):
        out.append(finding("commit_subject must be one line such as 'feat: add the sync module', at most 80 characters after the prefix."))
    for t in tasks:
        if not t["files"]:
            out.append(finding("The task names no files.", t["id"]))
        for f in t["files"]:
            if f.startswith(("/", "~")) or ".." in f.split("/") or f in ("", ".", "./", "*", "**"):
                out.append(finding(f"'{f}' is not a path inside the repository.", t["id"], f))
        if unknown := set(t["depends_on"]) - set(ids):
            out.append(finding(f"Unknown dependency: {', '.join(sorted(unknown))}.", t["id"]))
    for i, a in enumerate(tasks):
        for b in tasks[i + 1:]:
            if both := sorted({f for f in a["files"] if owns(b["files"], f)} | {f for f in b["files"] if owns(a["files"], f)}):
                out.append(finding(f"Tasks {a['id']} and {b['id']} both own {', '.join(both)}. A file belongs to one task.", a["id"], both[0]))
    if not out and waves(tasks, []) is None:
        out.append(finding("The dependencies between tasks form a circle."))
    return out


def waves(tasks, built):
    """Groups tasks into rounds; tasks in one round do not depend on each other. None for a circle."""
    done, left, out = set(built), [t for t in tasks if t["id"] not in built], []
    while left:
        ready = [t for t in left if set(t["depends_on"]) <= done]
        if not ready:
            return None
        out.append(ready)
        done |= {t["id"] for t in ready}
        left = [t for t in left if t["id"] not in done]
    return out


def gate_floor(text):
    return {k: int(v) for k, v in re.findall(r"^(COVER_MIN|STRESS_COUNT)=(\d+)$", text, re.M)}


# ---------------------------------------------------------------- nudges

def find_channel(env=os.environ):
    """herdr when the orchestrator runs inside it, else tmux, else nothing."""
    if env.get("HERDR_ENV") == "1" and env.get("HERDR_PANE_ID"):
        return {"via": "herdr", "pane": env["HERDR_PANE_ID"], "bin": env.get("HERDR_BIN_PATH") or "herdr"}
    if env.get("TMUX") and env.get("TMUX_PANE"):
        return {"via": "tmux", "pane": env["TMUX_PANE"], "bin": "tmux"}
    return {"via": "none", "pane": "", "bin": ""}


def send_nudge(channel, text):
    """Types the text into the orchestrator's pane. Returns (delivered, detail)."""
    b, pane = channel["bin"], channel["pane"]
    try:
        if channel["via"] == "herdr":  # herdr itself refuses while the agent shows a question
            p = sh(b, "agent", "prompt", pane, text, check=False, timeout=30)
        elif channel["via"] == "tmux":
            screen = sh(b, "capture-pane", "-p", "-t", pane, check=False, timeout=30).stdout
            if re.search(r"esc to cancel|enter to (select|confirm)", screen, re.I):  # Enter would answer the question
                return False, "the pane shows a question"
            p = sh(b, "send-keys", "-t", pane, "-l", "--", text.rstrip(";"), check=False, timeout=30)
            if p.returncode == 0:
                time.sleep(0.5)  # otherwise the terminal app takes Enter as part of the paste
                p = sh(b, "send-keys", "-t", pane, "Enter", check=False, timeout=30)
        else:
            return False, "no herdr or tmux pane"
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, one_line(e)
    return p.returncode == 0, f"{channel['via']} {pane}" if p.returncode == 0 else one_line(p.stderr or p.stdout)


# ---------------------------------------------------------------- locks

def try_lock(path, wait=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    f = open(path, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        return f
    except BlockingIOError:
        f.close()
        return None


def fetch():
    """Runners share one repository, and two fetches at once can fail on a ref lock."""
    with try_lock(HOME / "git.lock", wait=True):
        online("git", "fetch", "-q", "origin")


def alive(run):
    """True while a runner holds the lock of this run."""
    if f := try_lock(HOME / "runs" / run / "lock"):
        f.close()
        return False
    return True


def all_runs():
    def key(name):
        m = re.fullmatch(r"KR-(\d+)(?:-r(\d+))?", name)
        return (int(m[1]), int(m[2] or 1)) if m else None
    root = HOME / "runs"
    names = [p.name for p in root.iterdir() if key(p.name)] if root.exists() else []
    return sorted(names, key=key)


def latest_run(ticket):
    return next((r for r in reversed(all_runs()) if re.fullmatch(rf"{ticket}(-r\d+)?", r)), None)


# ---------------------------------------------------------------- disk space

def trim_go_cache():
    """Deletes what no build has used for CACHE_AGE. Go itself waits 5 days, in which the repeated tests of the gate fill a disk."""
    try:
        root = Path(sh("go", "env", "GOCACHE").stdout.strip() or "/dev/null")
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        return
    for path in root.glob("[0-9a-f][0-9a-f]/*"):
        if not re.fullmatch(r"[0-9a-f]{64}-[ad]", path.name):
            continue
        with contextlib.suppress(OSError):  # another process may delete it at the same time
            if time.time() - path.lstat().st_mtime > CACHE_AGE:
                shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()


def make_room():
    """Whether the disk has room for new work. Trims Go's build cache first when it has not."""
    low = lambda: shutil.disk_usage(HOME).free < ROOM
    if low():
        with try_lock(HOME / "room.lock", wait=True):
            if low():
                trim_go_cache()
    return not low()


def no_room():
    return f"Less than {ROOM / 1e9:.0f} GB is free on the disk of {HOME}, also after trimming Go's build cache. No new work starts until there is more"


# ---------------------------------------------------------------- the runner of one ticket

class Journal:
    """A folder with a configuration, an event log and the state computed from it."""

    def __init__(self, folder, fold, state):
        self.dir, self.fold, self.state = folder, fold, state
        self.config = json.loads((folder / "config.json").read_text())
        self.lock = threading.RLock()
        path = folder / "events.jsonl"
        events, good = read_events(path)
        for e in events:
            fold(state, e)
        if path.exists():
            os.truncate(path, good)
        self.seq = len(events)
        self.log = open(path, "a")
        self.nudges = ThreadPoolExecutor(1)  # one after the other, so that they arrive in order

    def emit(self, kind, **data):
        with self.lock:
            self.seq += 1
            e = {"seq": self.seq, "t": round(time.time(), 1), "type": kind, **data}
            self.fold(self.state, e)
            self.log.write(json.dumps(e, ensure_ascii=False) + "\n")
            self.log.flush()
            return self.seq

    def nudge(self, text):
        text = one_line(f"[dark-factory {self.tag}] {text}", 1200)
        channel = self.config["channel"]
        with self.lock:
            nid = self.emit("nudge", id=self.seq + 1, text=text, via=channel["via"])

        def deliver():
            for _ in range(30):  # the pane may be busy with a question for some minutes
                ok, detail = send_nudge(channel, text)
                if ok or channel["via"] == "none":
                    break
                time.sleep(min(POLL, 10))
            self.emit("nudge.end", id=nid, ok=ok, detail=detail)
        return self.nudges.submit(deliver)


def woken(since):
    """True when 'wake' was called after this time."""
    wake = HOME / "wake"
    return wake.exists() and wake.stat().st_mtime > since


class Runner(Journal):
    page = "ui.html"

    def __init__(self, run):
        super().__init__(HOME / "runs" / run, step, new_state())
        self.run, self.tag, self.tree = run, self.config["ticket"], HOME / "trees" / run
        self.children = {}
        self.merge_turn, self.place, self.stopping, self.leftovers = None, None, False, []
        self.board_queue = ThreadPoolExecutor(1)  # one after the other, so that the last status wins

    def snapshot(self):
        with self.lock:
            s = json.loads(json.dumps({k: v for k, v in self.state.items() if k != "maps"}))
        return {**s, "order": PHASES, "ladder_order": LADDER, "limits": {r: n for r, (_, n) in ROLES.items()}, "flow": flow_url(),
                "rungs": {r: [{"lane": lane, **rung(s, lane)} for lane in lanes(r, s["plan"])] for r in ROLES}, "others": others(self.run), "steps": progress(s)}

    def board(self, status):
        """Shows the status on the project board. The board never holds up the work."""
        b = self.config.get("board")
        if not b or self.state["board"] == status:
            return
        self.emit("board", status=status)

        def send():
            try:
                set_status(b, status)
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
                self.emit("status", text=f"The board was not updated: {one_line(e, 200)}")
        self.board_queue.submit(send)

    def enter(self, phase):
        self.emit("phase", name=phase)
        self.board(BOARD[phase])

    def take_place(self):
        said = False
        while not self.place:
            for n in range(MAX_TICKETS):
                if hold := try_lock(HOME / "places" / str(n + 1)):
                    self.place = hold
                    return
            if not said:
                said = True
                self.emit("status", text=f"Waiting for one of the {MAX_TICKETS} places")
            time.sleep(min(POLL, 1))

    def free_place(self):
        if self.place:
            self.place.close()
            self.place = None

    def git(self, *args, **kw):
        return sh("git", *args, cwd=self.tree, **kw)

    def head(self):
        return self.git("rev-parse", "HEAD").stdout.strip()

    def room(self):
        """Waits until the disk has room, because a full disk cuts off files that are being written."""
        said = False
        while not make_room():
            if not said:
                said = True
                self.emit("status", text=no_room())
                if not self.config.get("flow"):  # a flow nudges once for all its tickets
                    self.nudge(f"DISK ALMOST FULL: {no_room()} | It goes on by itself")
            time.sleep(min(POLL, 15))

    # ---- agents

    def agent(self, role, lane, label, prompt, task=None):
        """Runs one headless claude process and returns its structured result."""
        model = rung(self.state, lane if role != "implementer" else f"implementer-{task}")["model"]
        cmd = [*claude(), "-p", "--model", model, "--output-format", "stream-json", "--verbose", "--no-session-persistence",
               "--strict-mcp-config", "--permission-prompts", "none", "--add-dir", str(self.dir),
               "--json-schema", json.dumps(SCHEMAS[role]), *(WRITE_TOOLS if role == "implementer" else READ_TOOLS)]
        # The pane and session variables would make the child report its state as the orchestrator's.
        drop = re.compile(r"HERDR_|TMUX|AI_AGENT$|CLAUDECODE$|CLAUDE_(PID|EFFORT)$|CLAUDE_CODE_(ENTRYPOINT|EXECPATH|SESSION|CHILD|MESSAGING|STARTER)")
        env = {k: v for k, v in os.environ.items() if not drop.match(k)}
        if chrome := shutil.which("google-chrome") or shutil.which("chromium"):
            env.setdefault("PUPPETEER_EXECUTABLE_PATH", chrome)  # mmdc renders with it when its own browser is not installed
        with self.lock:
            if self.stopping:
                raise AgentError("the runner is stopping")
            aid = f"{lane}.{sum(a['lane'] == lane for a in self.state['agents'].values()) + 1}"
            errors = open(self.dir / f"{aid}.stderr", "w+")
            p = subprocess.Popen(cmd, cwd=self.tree, env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=errors, start_new_session=True)
            self.children[aid] = p
            self.emit("agent.start", id=aid, lane=lane, model=model, label=one_line(label, 120), task=task, pid=p.pid)
        late = threading.Event()
        timer = threading.Timer(AGENT_TIMEOUT, lambda: (late.set(), kill_group(p.pid)))
        timer.start()
        result, last, limit = None, "", {}
        try:
            with contextlib.suppress(BrokenPipeError):
                p.stdin.write(prompt)
                p.stdin.close()
            with open(self.dir / f"{aid}.jsonl", "w") as transcript:
                for line in p.stdout:
                    transcript.write(line)
                    try:
                        m = json.loads(line)
                    except ValueError:
                        continue
                    if m.get("type") == "result":
                        result = m
                    elif m.get("type") == "rate_limit_event":
                        limit = m.get("rate_limit_info") or {}
                    elif m.get("type") == "assistant" and (text := activity(m, self.tree)) and text != last:
                        last = text
                        self.emit("agent.activity", id=aid, text=text)
            p.wait()
        finally:
            timer.cancel()
            kill_group(p.pid)  # tools it left running
            self.children.pop(aid, None)
            errors.seek(0)
            stderr = errors.read()
            errors.close()
        cost = (result or {}).get("total_cost_usd")
        out = (result or {}).get("structured_output")
        if out is not None and not result.get("is_error"):
            self.emit("agent.end", id=aid, ok=True, cost=cost, summary=one_line(out.get("summary", "done")))
            return out
        if late.is_set():
            why, error = f"no result after {AGENT_TIMEOUT // 60} minutes", BadOutput
        elif result and (not result.get("is_error") or "structured_output" in str(result.get("subtype"))):
            why, error = "ended without a result in the required form", BadOutput
        else:
            why, error = one_line((result or {}).get("result") or stderr or f"claude ended with status {p.returncode}"), AgentError
        self.emit("agent.end", id=aid, ok=False, cost=cost, summary=why)
        if limit.get("status") == "rejected" or (error is AgentError and LIMIT_TEXT.search(why)):
            raise Limited(why, limit.get("resetsAt") if limit.get("status") == "rejected" else None)
        raise error(why)

    def steady(self, *args, **kw):
        """agent(), tried a second time when the process itself failed, and as often as needed around a usage limit."""
        failed, since = 0, time.time()
        while True:
            self.room()
            try:
                return self.agent(*args, **kw)
            except Limited as e:
                now = time.time()
                known = e.until and e.until > now
                if not known and now - since > LIMIT_PATIENCE:
                    raise Blocked(f"claude is still at a usage limit after {LIMIT_PATIENCE // 3600} hours: {e}") from e
                until = e.until if known else now + POLL * 40
                self.emit("paused", until=round(until), reason=str(e))
                while (left := until + POLL * 2 - time.time()) > 0 and not woken(now):
                    time.sleep(min(left, POLL))  # in short pieces, because a sleeping computer stops the timer
                if known:
                    since = time.time()
            except AgentError as e:
                failed += 1
                if failed == 2:
                    raise Blocked(f"claude does not run: {e}") from e
                time.sleep(min(POLL, 20))

    def ask(self, role, lane, label, prompt, valid=lambda out: True):
        """For explorers, the reviewer and verifiers: repeats, on higher models, until the result is usable."""
        while True:
            if rung(self.state, lane)["exhausted"]:
                raise Blocked(f"{lane} gave no usable result on any model")
            try:
                out = self.steady(role, lane, label, prompt)
                if not valid(out):
                    raise BadOutput("rejected the work without naming a finding")
            except BadOutput as e:
                self.emit("verdict", judge="result check", lane=lane, approved=False, findings=[finding(str(e))])
                continue
            if rung(self.state, lane)["rejects"]:
                self.emit("verdict", judge="result check", lane=lane, approved=True, findings=[])
            return out

    def together(self, jobs):
        """Runs the jobs at the same time, waits for all of them, then raises the first error."""
        with ThreadPoolExecutor(len(jobs)) as pool:
            futures = [pool.submit(j) for j in jobs]
        return [f.result() for f in futures]

    def prompt(self, name, **values):
        s = self.state
        base = {"ticket": s["ticket"], "tree": self.tree, "story": self.config["story"],
                "notes": "\n".join(f"- {n}" for n in [*self.config.get("notes", []), *s["notes"]]) or "None.",
                "plan": json.dumps(s["plan"], indent=1, ensure_ascii=False) if s["plan"] else "None.",
                "maps": json.dumps(s["maps"], indent=1, ensure_ascii=False),
                "findings": json.dumps(s["findings"], indent=1, ensure_ascii=False) if s["findings"] else "None."}
        values = {k: str(v) for k, v in {**base, **values}.items()}
        text = (HERE / "prompts" / "common.md").read_text() + "\n" + (HERE / "prompts" / f"{name}.md").read_text()
        return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], text)

    def judge(self, judge, lane, findings, **more):
        self.emit("verdict", judge=judge, lane=lane, approved=not findings, findings=findings, **more)
        return not findings

    # ---- phases: each returns the next one and can be entered again after a stop

    def do_setup(self):
        s = self.state
        fetch()
        if not (self.tree / ".git").exists():
            old = sh("git", "rev-parse", "-q", "--verify", f"refs/heads/{s['branch']}", check=False).returncode == 0
            with try_lock(HOME / "git.lock", wait=True):
                sh("git", "worktree", "add", "-q", "-f", str(self.tree), *([s["branch"]] if old else ["-b", s["branch"], "--no-track", f"origin/{BASE}"]))
        self.emit("status", text=f"Checking that {BASE} passes the gate before any work")
        ok, tail = self.gate()
        if not ok:
            raise Blocked(f"{BASE} does not pass 'make ci' before any change: {one_line(tail[-600:], 600)}")
        return "explore"

    def do_explore(self):
        focus = {"explorer-1": "Code: the files, packages and interfaces that the change touches or extends, and what exists already.",
                 "explorer-2": "Rules: the requirements, decisions, gaps, checks and documents that the change must obey or update."}

        def job(lane):
            out = self.ask("explorer", lane, focus[lane].split(":")[0], self.prompt("explorer", focus=focus[lane]))
            self.emit("map", lane=lane, result=out)
        if todo := [lane for lane in focus if lane not in self.state["maps"]]:
            self.together([lambda lane=lane: job(lane) for lane in todo])
        return "plan"

    def do_plan(self):
        if rung(self.state, "planner")["exhausted"]:
            raise Blocked(f"The plan was rejected twice in a row on the highest model. Last finding: {self.last_finding()}")
        try:
            plan = self.steady("planner", "planner", "Plan the ticket", self.prompt("planner", most=ROLES["implementer"][1]))
        except BadOutput as e:
            self.judge("result check", "planner", [finding(str(e))])
            return "plan"
        if plan["question"].strip():
            raise Blocked(f"The planner asks: {plan['question']}")
        plan = tidy_ids(plan)
        self.emit("plan", plan=plan)
        if problems := check_plan(plan):
            self.judge("plan rules", "planner", problems)
            return "plan"
        return "review"

    def do_review(self):
        out = self.ask("reviewer", "reviewer", "Review the plan", self.prompt("reviewer"), lambda o: o["approved"] or o["findings"])
        ok = self.judge("review", "planner", [] if out["approved"] else out["findings"])
        return "implement" if ok else "plan"

    def do_implement(self):
        s = self.state
        if any(rung(s, lane)["exhausted"] for lane in lanes("implementer", s["plan"])):
            raise Blocked(f"The work was rejected twice in a row on the highest model. Last finding: {self.last_finding()}")
        tasks, found = s["plan"]["tasks"], s["findings"]
        ids = {t["id"] for t in tasks}
        of = lambda f: f["task"] or REPAIR
        unbuilt = ids - set(s["built"])
        todo = unbuilt | {of(f) for f in found} - {REPAIR}
        # The order of tasks matters only while they are built. Corrections run together, because each task has its own files.
        rounds = waves([{**t, "depends_on": [d for d in t["depends_on"] if d in unbuilt]} for t in tasks if t["id"] in todo], [])
        if loose := [f for f in found if of(f) == REPAIR]:  # last and alone, because it may change every file
            rounds.append([{"id": REPAIR, "title": "Repair the change", "instructions": "Correct every finding below.", "depends_on": [],
                            "files": sorted({f for t in tasks for f in t["files"]} | {f["file"] for f in loose if f["file"]})}])
        problems, finished = [], set()

        def job(slot, t):
            mine = [f for f in found if of(f) == t["id"]]
            others = [f for o in tasks if o["id"] != t["id"] for f in o["files"]] if t["id"] != REPAIR else []
            try:
                self.steady("implementer", f"implementer-{slot}", t["title"],
                            self.prompt("implementer", task=json.dumps(t, indent=1, ensure_ascii=False),
                                        others="\n".join(f"- {f}" for f in others) or "None.",
                                        findings=json.dumps(mine, indent=1, ensure_ascii=False) if mine else "None."), task=t["id"])
                finished.add(t["id"])
            except BadOutput as e:
                problems.append(finding(f"The implementer {e}.", t["id"] if t["id"] in ids else ""))
        for group in rounds:
            self.together([lambda i=i, t=t: job(i, t) for i, t in enumerate(group, 1)])
            if problems:
                self.judge("result check", "implementer", [f for f in found if of(f) not in finished] + problems, tasks=sorted({of(f) for f in problems}))
                return "implement"
        left = [f for f in self.git("diff", "--name-only", "--diff-filter=U").stdout.split("\n") if f and
                (self.tree / f).exists() and re.search(r"^(<{7}|>{7}) ", (self.tree / f).read_text(errors="replace"), re.M)]
        if left:
            self.judge("result check", "implementer", [finding("Conflict markers are still in the file.", file=f) for f in left])
            return "implement"
        self.commit(s["plan"]["commit_subject"] if not found else f"fix: correct findings on {s['ticket']}")
        return "gate"

    def commit(self, subject):
        sh("make", "-s", "fmt", cwd=self.tree, check=False)
        self.git("add", "-A")
        merging = self.git("rev-parse", "-q", "--verify", "MERGE_HEAD", check=False).returncode == 0
        if merging or self.git("diff", "--cached", "--quiet", check=False).returncode:
            self.git("commit", "-q", "-m", f"Merge {BASE} into {self.state['branch']}" if merging else subject, "-m", f"Ticket: {self.state['ticket']}")
        self.emit("commit", by="implementer", sha=self.head(), subject=subject)

    def changed(self):
        return [f for f in self.git("diff", "--name-only", f"origin/{BASE}...HEAD").stdout.split("\n") if f]

    def as_base(self, path):
        """True if the file is the same as on the base branch now, which can be newer than the commit that this branch started from."""
        return not self.git("diff", "--quiet", f"origin/{BASE}", "HEAD", "--", path, check=False).returncode

    def gate(self):
        return self.long("gate", "make", "ci")

    def long(self, name, *cmd):
        """Runs a command that stop() must be able to end with everything it started. Returns whether it passed, and the end of its output."""
        self.room()
        log = self.dir / f"{name}.log"
        with open(log, "w") as f:
            p = subprocess.Popen(cmd, cwd=self.tree, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            self.children[name] = p
            try:
                code = p.wait(GATE_TIMEOUT)
            except subprocess.TimeoutExpired:
                code = 1
                f.write(f"\nstopped after {GATE_TIMEOUT // 60} minutes\n")
            finally:
                end_group(p.pid)
                self.children.pop(name, None)
        return code == 0, log.read_text(errors="replace")[-6000:]

    def do_gate(self):
        planned = [f for t in self.state["plan"]["tasks"] for f in t["files"]]
        changed = self.changed()
        problems = [] if changed else [finding("The branch has no change.")]
        problems += [finding(f"'{f}' controls the checks or the rules, and the approved plan does not name it. Restore it to its state on origin/{BASE}.", file=f)
                     for f in changed if owns(PROTECTED, f) and not owns(planned, f) and not self.as_base(f)]
        now = gate_floor((self.tree / "dev/gate.env").read_text())
        for k, v in gate_floor(self.git("show", f"origin/{BASE}:dev/gate.env").stdout).items():
            if now.get(k, 0) < v:
                problems.append(finding(f"{k} was lowered from {v}. That needs the owner's agreement; restore it.", file="dev/gate.env"))
        if not problems:
            ok, tail = self.gate()
            if not ok:
                problems = [finding("'make ci' failed. End of its output:\n" + tail, fix="Correct the cause. Do not weaken the check.")]
        if problems:
            self.judge("gate", "implementer", problems)
            return "implement"
        self.emit("status", text="make ci passed")
        return "publish" if self.state["verified"] else "verify"

    def do_verify(self):
        """Reads the whole change once. After that, only what was corrected since the verifiers last read it."""
        s, diff = self.state, self.dir / "diff.patch"
        planned = [f for t in s["plan"]["tasks"] for f in t["files"]]
        extra = [f for f in self.changed() if not owns(planned, f)]
        values = {"diff": diff, "gate": self.dir / "gate.log", "extra": "\n".join(f"- {f}" for f in extra) or "None."}
        if since := s["checked"]:
            merged = self.git("rev-list", "--merges", f"{since}..HEAD").stdout.strip()
            only = ["--", *self.changed()] if merged else []  # leaves out what came in from other tickets
            diff.write_text(self.git("diff", since, "HEAD", *only).stdout)
            name, values["findings"] = "recheck", json.dumps(s["corrected"], indent=1, ensure_ascii=False) if s["corrected"] else "None."
            focus = {"verifier-1": "Findings: every finding below is corrected, in the files and not only in words.",
                     "verifier-2": "Side effects: the corrections break nothing, follow the plan and AGENTS.md, and have tests where they change behaviour."}
        else:
            diff.write_text(self.git("diff", f"origin/{BASE}...HEAD").stdout)
            name = "verifier"
            focus = {"verifier-1": "Plan and story: every acceptance criterion and every task of the plan is met by the change, and nothing else was added.",
                     "verifier-2": "Rules and tests: AGENTS.md is followed, tests fail without the change, no secret or personal data is added, documents agree with the code."}
        outs = self.together([lambda lane=lane: self.ask(
            "verifier", lane, ("Corrections, " if since else "") + focus[lane].split(":")[0],
            self.prompt(name, focus=focus[lane], **values), lambda o: o["approved"] or o["findings"]) for lane in focus])
        ok = self.judge("verify", "implementer", [f for o in outs if not o["approved"] for f in o["findings"]])
        return "publish" if ok else "implement"

    def end_turn(self):
        if self.merge_turn:
            (HOME / "merge.lock").write_text("")
            self.merge_turn.close()
            self.merge_turn = None

    def do_publish(self):
        """One ticket at a time from here on, so that each is tested on top of the one merged before it. It keeps its turn while it corrects conflicts
        and failed checks, so nothing is merged in between. The turn ends with the merge, a decision or the end of the process."""
        s = self.state
        if not self.merge_turn:
            path = HOME / "merge.lock"
            self.merge_turn = try_lock(path)
            if not self.merge_turn:
                self.emit("status", text=f"Waiting for {path.read_text() or 'another ticket'} to finish its merge")
                self.merge_turn = try_lock(path, wait=True)
            path.write_text(s["ticket"])
            self.emit("status", text="It is this ticket's turn to merge; the others wait")
        fetch()
        if self.git("merge-base", "--is-ancestor", f"origin/{BASE}", "HEAD", check=False).returncode:
            return self.take_base()
        self.emit("status", text="Pushing; the pre-push gate runs")
        for n in range(1, 5):  # GitHub sometimes refuses a push with an internal error
            ok, out = self.long("push", "git", "push", "-q", "-u", "origin", s["branch"])
            out = out.strip()
            if ok or "pre-push: gate failed" in out or n == 4:
                break
            self.emit("status", text=f"The push failed, attempt {n} of 4: {one_line(out[-200:], 200)}")
            time.sleep(min(POLL * n, 60))
        if not ok:
            if "pre-push: gate failed" not in out:
                raise Blocked(f"git push failed 4 times: {one_line(out[-300:], 300)}")
            self.judge("push gate", "implementer", [finding("The pre-push gate failed. End of its output:\n" + out[-6000:])])
            return "implement"
        if not s["pr"]:
            fields = ("gh", "pr", "list", "--head", s["branch"], "--state", "open", "--json", "number,url")
            if not json.loads(sh(*fields).stdout):
                (self.dir / "pr.md").write_text(self.pr_body())
                sh("gh", "pr", "create", "--base", BASE, "--head", s["branch"], "--title", s["plan"]["commit_subject"],
                   "--body-file", str(self.dir / "pr.md"), cwd=self.tree)
            pr = json.loads(sh(*fields).stdout)[0]
            self.emit("pr", number=pr["number"], url=pr["url"])
        return "checks"

    def take_base(self):
        self.emit("status", text=f"Merging the new state of {BASE} into the branch")
        self.git("merge", "-q", "--no-edit", f"origin/{BASE}", check=False)
        conflicts = [f for f in self.git("diff", "--name-only", "--diff-filter=U").stdout.split("\n") if f]
        if not conflicts:
            if self.git("merge-base", "--is-ancestor", f"origin/{BASE}", "HEAD", check=False).returncode:
                raise Blocked(f"git could not merge {BASE} into the branch")
            self.emit("commit", by="factory", sha=self.head(), subject=f"Merge {BASE}")
            return "gate"
        for f in [f for f in conflicts if f in UNION_FILES]:
            sides = []
            for n in (2, 1, 3):  # ours, common ancestor, theirs
                side = self.dir / f"side{n}"
                side.write_text(self.git("show", f":{n}:{f}", check=False).stdout)
                sides.append(str(side))
            (self.tree / f).write_text(sh("git", "merge-file", "-p", "--union", *sides).stdout)
            self.git("add", f)
            conflicts.remove(f)
        if conflicts:
            self.emit("conflict", findings=[finding(f"Conflict with {BASE}. Keep the intent of both sides and remove the markers.", file=f) for f in conflicts])
            return "implement"
        self.git("commit", "-q", "-m", f"Merge {BASE} into {self.state['branch']}")
        self.emit("commit", by="factory", sha=self.head(), subject=f"Merge {BASE}")
        return "gate"

    def pr_body(self):
        s, p = self.state, self.state["plan"]
        lines = [p["summary"].replace("@", "@\u200b"), "", f"Ticket: {s['ticket']} {s['title']}" + (f" (#{s['issue']})" if s["issue"] else ""), "", "| Criterion | Met by |", "|---|---|"]
        lines += [f"| {one_line(c['criterion'], 200)} | {one_line(c['met_by'], 200)} |".replace("@", "@\u200b") for c in p["criteria"]]
        if p.get("manual_checks"):
            lines += ["", "Left for a person after the merge; the issue stays open until then:", "", self.manual_checks()]
        return "\n".join(lines + ["", "`make ci` passed and two verifiers approved the change. The factory merges it when the required checks pass.", ""])

    def manual_checks(self):
        return "\n".join(f"- [ ] {one_line(c, 600)}".replace("@", "@\u200b") for c in (self.state["plan"] or {}).get("manual_checks") or [])

    def behind(self):
        """True if the base branch has commits that this branch lacks."""
        fetch()
        return bool(self.git("merge-base", "--is-ancestor", f"origin/{BASE}", "HEAD", check=False).returncode)

    def do_checks(self):
        s, n = self.state, str(self.state["pr"]["number"])
        sha, end = self.head(), time.time() + CHECKS_TIMEOUT
        required = self.config["checks"]
        shown, entered = None, True
        while time.time() < end:
            pr = json.loads(online("gh", "pr", "view", n, "--json", "state,headRefOid,statusCheckRollup").stdout)
            if pr["state"] == "MERGED":
                return self.finish(pr["headRefOid"])
            if pr["state"] == "CLOSED":
                raise Blocked(f"Pull request #{n} was closed without a merge")
            if entered and self.behind():  # after a wait: GitHub starts no checks while the branch conflicts with the base
                return "publish"
            entered = False
            checks = [c for c in pr["statusCheckRollup"] or [] if c["__typename"] == "CheckRun"]
            if pr["headRefOid"] == sha and checks:
                ended = {c["name"]: c["conclusion"] for c in checks if c["status"] == "COMPLETED"}
                bad = [c for c in checks if c["conclusion"] in ("FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "ACTION_REQUIRED")]
                if "CANCELLED" in ended.values() and not bad:
                    raise Blocked(f"A check of pull request #{n} was cancelled")
                if bad and all(c["status"] == "COMPLETED" for c in checks):  # GitHub gives no log before the whole run has ended
                    self.judge("CI", "implementer", [finding(f"The check '{c['name']}' failed on GitHub. End of its log:\n{self.ci_log(c)}") for c in bad])
                    return "implement"
                passed = {name for name, end_state in ended.items() if end_state == "SUCCESS"}
                if set(required) <= passed and all(c["status"] == "COMPLETED" for c in checks):
                    if self.behind():
                        return "publish"  # someone else merged meanwhile
                    self.emit("status", text="All checks passed; merging")
                    sh("gh", "pr", "merge", n, "--merge", "--match-head-commit", sha)
                    continue
                text = f"Checks passed: {len(passed & set(required))} of {len(required)}"
                if text != shown:
                    shown = text
                    self.emit("status", text=text)
            time.sleep(POLL)
        raise Blocked(f"The checks of pull request #{n} did not finish in {CHECKS_TIMEOUT // 60} minutes")

    def ci_log(self, check):
        """End of the log. An agent without it can only guess, so a missing log needs a decision."""
        if m := re.search(r"/runs/(\d+)/job/(\d+)", check["detailsUrl"] or ""):
            for _ in range(10):  # the log can come a little later than the result
                if log := sh("gh", "run", "view", "--job", m[2], "--log-failed", check=False).stdout.strip():
                    return re.sub(r"(?m)^[^\t\n]*\t[^\t\n]*\t\ufeff?(\S+Z )?", "", log)[-8000:]
                time.sleep(POLL)
        raise Blocked(f"The check '{check['name']}' failed on GitHub, and its log could not be read: {check['detailsUrl']}")

    def finish(self, merged):
        self.end_turn()
        for tidy in (self.close_issue, lambda: self.delete_remote_branch(merged)):
            for n in range(1, 4):  # one failed call to GitHub is not worth the attention of a person
                try:
                    tidy()
                    break
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:  # the merge stands; report what is left
                    problem = one_line(e, 200)
                time.sleep(min(POLL, 5))
            else:
                self.leftovers.append(problem)
                self.emit("status", text=f"Not tidied: {problem}")
        sh("git", "worktree", "remove", "--force", str(self.tree), check=False)
        sh("git", "branch", "-D", self.state["branch"], check=False)
        return None

    def close_issue(self):
        n = self.state["issue"]
        if n and (left := self.manual_checks()):  # not complete before a person has checked it
            sh("gh", "issue", "comment", str(n), "--body", f"Merged by pull request #{self.state['pr']['number']}. A person must still check:\n\n{left}\n\n"
               "Close this issue as completed when all of them pass. Tickets that depend on it start after that.")
            return self.emit("status", text=f"Left issue #{n} open for the manual check")
        if n and json.loads(online("gh", "issue", "view", str(n), "--json", "state").stdout)["state"] == "OPEN":
            sh("gh", "issue", "close", str(n), "--reason", "completed", "--comment", f"Completed by pull request #{self.state['pr']['number']}.")
            self.emit("status", text=f"Closed issue #{n}")

    def delete_remote_branch(self, merged):
        """Deletes only the branch of this run, and only while it holds nothing but the merged commit."""
        branch = self.state["branch"]
        if not re.fullmatch(r"factory/KR-\d+(-r\d+)?", branch):
            raise ValueError(f"{branch} is not a branch of the factory")
        tip = sh("git", "ls-remote", "origin", f"refs/heads/{branch}").stdout.split()
        if not tip:
            return  # GitHub or a person deleted it
        if tip[0] != merged:
            raise ValueError(f"{branch} on GitHub has commits that were not merged; it was kept")
        sh("gh", "api", "-X", "DELETE", f"repos/{{owner}}/{{repo}}/git/refs/heads/{branch}")
        self.emit("status", text=f"Deleted {branch} on GitHub")

    # ---- control

    def last_finding(self):
        found = self.state["findings"]
        return one_line(found[0]["problem"], 400) if found else "none"

    def wait_for_decision(self, reason):
        self.end_turn()
        self.free_place()
        self.board("Needs decision")
        with self.lock:
            wid = self.emit("wait", id=self.seq + 1, reason=reason)
        self.nudge(f"DECISION NEEDED in phase {self.state['phase']}: {one_line(reason, 500)} | Page: {self.state['url']} | Files: {self.dir} | "
                   f"Answer: uv run .claude/skills/dark-factory/factory.py decide {self.state['ticket']} retry|replan|abort --note \"...\"")
        path = self.dir / "decision.json"
        while True:
            with contextlib.suppress(FileNotFoundError):
                d = json.loads(path.read_text())
                path.unlink()
                if d["wait"] == wid:
                    self.emit("decision", choice=d["choice"], note=one_line(d["note"], 2000))
                    if d["choice"] != "abort":
                        self.take_place()
                    return d["choice"]
            time.sleep(min(POLL, 1))

    def work(self):
        s = self.state
        if s["waiting"]:  # stopped while waiting: ask again
            again = self.wait_for_decision(s["waiting"]["reason"])
            if again == "abort":
                return "aborted"
            self.enter("plan" if again == "replan" and s["maps"] else s["phase"])
        else:
            self.take_place()
            self.enter(s["phase"])
        while True:
            try:
                after = getattr(self, f"do_{s['phase']}")()
                if after is None:
                    return "merged"
            except Exception as e:
                if self.stopping:
                    time.sleep(3600)  # stop() ends the process
                if not isinstance(e, Blocked):
                    import traceback
                    (self.dir / "error.txt").write_text(traceback.format_exc())
                choice = self.wait_for_decision(str(e) if isinstance(e, Blocked) else f"{type(e).__name__}: {e}")
                if choice == "abort":
                    return "aborted"
                after = "plan" if choice == "replan" and s["maps"] else s["phase"]
            self.enter(after)

    def stop(self):
        with self.lock:
            self.stopping = True
            for name, p in list(self.children.items()):
                (end_group if name == "push" else kill_group)(p.pid)
            self.emit("stopped")
        os._exit(0)


def claude():
    """Every agent is started through rtk where it is installed, as the owner requires. rtk replaces itself with claude, under the same process id."""
    return ["rtk", "claude"] if shutil.which("rtk") else ["claude"]


def kill_group(pid):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


def end_group(pid, seconds=10):
    """Asks a process group to end, so that the pre-push hook can remove its temporary worktree, and kills what is left."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGTERM)
        end = time.time() + seconds
        while time.time() < end:
            time.sleep(0.05)
            os.killpg(pid, 0)
    kill_group(pid)


def kill_lost(state):
    """Ends agents that outlived a runner that was killed, before a new one uses the same worktree."""
    for a in state["agents"].values():
        if a["state"] == "running":
            cmd = sh("ps", "-o", "command=", "-p", str(a["pid"]), check=False).stdout
            if "--json-schema" in cmd and "stream-json" in cmd:
                kill_group(a["pid"])


def activity(message, tree):
    """The last tool call of a message as a short line."""
    for c in reversed(message.get("message", {}).get("content") or []):
        if c.get("type") == "tool_use":
            i = c.get("input") or {}
            what = i.get("command") or i.get("file_path") or i.get("pattern") or i.get("skill") or i.get("url") or i.get("query") or ""
            name = "Report" if c["name"] == "StructuredOutput" else c["name"]
            return one_line(f"{name} {str(what).replace(str(tree) + '/', '')}", 160)
    return ""


# ---------------------------------------------------------------- flows: whole phases, for hours

def resolve(targets, stories, needed=False):
    """Tickets named by targets such as phase-2 or KR-026; with needed, also all tickets they depend on."""
    out = []
    for x in targets:
        if m := re.fullmatch(r"(?:phase[- ]?)?(\d+)", x, re.I):
            found = [t for t in stories if re.match(rf"Phase {int(m[1])}\b", stories[t]["phase"])]
            if not found:
                raise RuntimeError(f"{x}: no story belongs to an issue with that milestone")
            out += found
        elif x.upper() in stories:
            out.append(x.upper())
        else:
            raise RuntimeError(f"{x}: neither a phase nor a story on origin/{BASE}")
    if needed:
        out += [d for t in list(out) for d in ancestors(t, stories) if d in stories]
    return [t for t in stories if t in set(out)]


def by_weight(tickets, stories):
    """The ticket that most others wait for comes first, so that the flow does not run dry."""
    above = {t: ancestors(t, stories) for t in stories}
    order = list(stories)
    return sorted(tickets, key=lambda t: (-sum(t in a for a in above.values()), order.index(t)))


def survey(scope, stories, done, merged, runs, build_ahead=False):
    """State of every ticket of a flow. runs holds the last run of each ticket, if it counts for this flow."""
    built, rows = done | merged if build_ahead else done, {}
    for t in scope:
        run = runs.get(t)
        missing = [d for d in stories[t]["deps"] if d not in built]
        left = owner_left(stories[t], done)
        if t in done:
            state, why = "done", ""
        elif run and run["state"] != "merged":
            state, why = run["state"], run["why"]
        elif t in merged:
            state, why = "manual", "merged; waits for a check by a person, who then closes the issue"
        elif missing:
            state, why = "blocked", "waits for " + ", ".join(d if d in scope else f"{d} (not in this flow)" for d in missing)
        elif left:
            state, why = "owner", "waits for " + ", ".join(left)
        else:
            state, why = "ready", ""
        rows[t] = {"state": state, "why": why, **{k: (run or {}).get(k, "") for k in ("stage", "url", "pr")}, "cost": (run or {}).get("cost", 0)}
    return rows


def forecast(scope, stories, done, merged):
    """Rounds of tickets if each one completes, and the tickets that no round reaches."""
    done, left, rounds = set(done), [t for t in scope if t not in done], []
    while ready := [t for t, row in survey(left, stories, done, merged - done, {}).items() if row["state"] == "ready"]:
        rounds.append(ready)
        done |= set(ready)
        left = [t for t in left if t not in done]
    return rounds, {t: row["why"] for t, row in survey(left, stories, done, merged - done, {}).items()}


def new_flow():
    return {"flow": "", "targets": [], "build_ahead": False, "url": "", "pid": 0, "started": None, "resumed": None, "ended": None,
            "outcome": None, "halted": False, "rows": {}, "launches": {}, "note": "", "told": [], "stall": "", "nudges": {}, "log": []}


def flow_step(s, e):
    """Applies one event of a flow; pure, like step()."""
    kind, t, log = e["type"], e["t"], None
    if kind == "flow.start":
        log = "Flow resumed" if s["started"] else "Flow started: " + ", ".join(e["targets"])
        s.update({k: e[k] for k in ("flow", "targets", "build_ahead", "url", "pid")})
        s.update(started=s["started"] or t, resumed=t, halted=False, launches={}, stall="")
    elif kind == "ticket":
        old = s["rows"].get(e["ticket"])
        moved = not old or (old["state"], old["stage"]) != (e["row"]["state"], e["row"]["stage"])
        s["rows"][e["ticket"]] = {**e["row"], "since": t if moved else old["since"]}
        if old and moved:
            log = f"{e['ticket']} {e['row']['state']}" + (f", {e['row']['stage']}" if e["row"]["state"] == "running" else "") + (f": {e['row']['why']}" if e["row"]["why"] else "")
    elif kind == "gone":  # the ticket left the phase on GitHub
        s["rows"].pop(e["ticket"], None)
        log = f"{e['ticket']} is no longer part of the flow"
    elif kind == "launch":
        s["launches"][e["ticket"]] = s["launches"].get(e["ticket"], 0) + 1
        log = f"{e['ticket']} launched" + (f", attempt {s['launches'][e['ticket']]}" if s["launches"][e["ticket"]] > 1 else "")
    elif kind == "note":
        s["note"] = log = e["text"]
    elif kind == "told":
        s["told"].append(e["phase"])
        log = f"Complete: {e['phase']}"
    elif kind == "stall":
        s["stall"] = e["key"]
    elif kind in ("nudge", "nudge.end"):
        log = nudge_step(s, e)
    elif kind == "stopped":
        s["halted"] = True
        log = "Flow stopped; 'flow start' without a target resumes it"
    elif kind == "done":
        s.update(outcome=e["outcome"], ended=t, note="")
        log = f"Flow ended: {e['outcome']}"
    else:
        raise ValueError(f"unknown event {kind}")
    if log:
        s["log"] = (s["log"] + [{"t": t, "kind": kind, "text": one_line(log, 400)}])[-1000:]
    return s


class Flow(Journal):
    page, tag = "flow.html", "FLOW"

    def __init__(self, name):
        super().__init__(HOME / "flows" / name, flow_step, new_flow())
        self.looked, self.steps = None, {}  # for the page only: when GitHub was read, and the progress of each ticket
        self.name, self.stories, self.github, self.scope = name, {}, None, []
        self.next_look, self.seen, self.cache = 0, set(), {}
        self.full = False

    def snapshot(self):
        with self.lock:
            s = json.loads(json.dumps(self.state))
            stories = self.stories
            scope = list(self.scope)
        for t in scope:
            if t in s["rows"]:
                s["rows"][t].update(title=stories[t]["title"], phase=stories[t]["phase"], issue=self.github["number"].get(t), steps=self.steps.get(t))
        return {**s, "order": PHASES, "looked": self.looked, "places": MAX_TICKETS, "repo": self.config["repo"]}

    def look(self):
        """Reads stories and issues again: when a run ended, and every few minutes, because people close issues too."""
        if time.time() < self.next_look:
            return
        try:
            stories, g = read_tickets()
            scope = resolve(self.config["targets"], stories, self.config["needed"])
        except (RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as e:
            self.emit("note", text=f"GitHub was not read: {one_line(e, 200)}")
            self.next_look = time.time() + POLL * 4
            return
        with self.lock:
            self.stories, self.github, self.scope, self.looked = stories, g, scope, time.time()
        if self.state["note"] and not self.full:
            self.emit("note", text="")
        self.next_look = time.time() + POLL * 20

    def load(self, run):
        """load(), read again only when the log has grown."""
        size = (HOME / "runs" / run / "events.jsonl").stat().st_size
        if self.cache.get(run, (None,))[0] != size:
            self.cache[run] = (size, load(run))
        return self.cache[run][1]

    def runs(self):
        out, last = {}, {re.match(r"KR-\d+", r)[0]: r for r in all_runs()}
        for t, run in last.items():
            try:
                s, live = self.load(run), alive(run)
            except (OSError, KeyError):
                continue
            self.steps[t] = progress(s)
            row = {"stage": s["phase"], "url": s["url"] if live else "", "pr": (s["pr"] or {}).get("url", ""), "cost": s["cost"], "why": ""}
            if s["outcome"] == "aborted" or (s["halted"] and not live):
                if (s["ended"] or (s["log"][-1]["t"] if s["log"] else 0)) < (self.state["resumed"] or 0):
                    continue  # given up before this start of the flow, which takes it up again
                row.update(state="aborted" if s["outcome"] else "stopped", why="'flow stop' and 'flow start' take it up again")
            elif s["outcome"]:
                row.update(state="merged")
                if run not in self.seen:
                    self.seen.add(run)
                    self.next_look = 0
            elif not live:
                row.update(state="crashed", why="its runner died")
            elif s["waiting"]:
                row.update(state="decision", why=one_line(s["waiting"]["reason"], 400))
            else:
                row.update(state="running", why=f"usage limit, continues about {time.strftime('%H:%M', time.localtime(s['paused']['until']))}" if s["paused"] else "")
            out[t] = row
        return out

    def tick(self):
        """One round: look, compare, launch, report. Returns True when all tickets are complete."""
        runs = self.runs()
        self.look()
        if not self.github:
            return False
        rows = survey(self.scope, self.stories, self.github["done"], self.github["merged"], runs, self.config["build_ahead"])
        tries = self.state["launches"]
        for t, row in rows.items():
            if row["state"] in ("ready", "crashed") and tries.get(t, 0) >= MAX_LAUNCHES:
                row.update(state="failed", why=f"did not keep running after {MAX_LAUNCHES} launches; see {HOME / 'runs' / t}")
        count = lambda state: sum(x["state"] == state for x in runs.values())
        free = MAX_TICKETS - count("running")
        full = not make_room()
        if full != self.full:
            self.full = full
            self.emit("note", text=no_room() if full else "")
            if full:
                self.nudge(f"DISK ALMOST FULL: {no_room()} | It goes on by itself | Page: {self.state['url']}")
        if full:
            free = 0
        if count("decision") < MAX_WAITING:
            queue = [t for t in self.scope if rows[t]["state"] == "crashed"] + by_weight([t for t in self.scope if rows[t]["state"] == "ready"], self.stories)
            for t in queue[:max(free, 0)]:
                self.emit("launch", ticket=t)
                try:
                    with try_lock(HOME / "start.lock", wait=True):
                        url = launch(t, self.stories, self.github, self.config["channel"], self.config["checks"], flow=True, no_browser=True)
                    rows[t].update(state="running", stage="setup", url=url, why="")
                except (RuntimeError, OSError) as e:
                    rows[t].update(why=one_line(e, 200))
        for t, row in rows.items():
            old = self.state["rows"].get(t)
            if not old or {k: v for k, v in old.items() if k != "since"} != row:
                self.emit("ticket", ticket=t, row=row)
        for t in set(self.state["rows"]) - set(rows):
            self.emit("gone", ticket=t)
        self.report(rows)
        return all(row["state"] == "done" for row in rows.values())

    def report(self, rows):
        phases = {}
        for t in rows:
            phases.setdefault(self.stories[t]["phase"] or "Tickets without a phase", []).append(t)
        for phase, tickets in phases.items():
            if phase not in self.state["told"] and all(rows[t]["state"] == "done" for t in tickets):
                self.emit("told", phase=phase)
                whole = resolve([m[1]], self.stories) if (m := re.match(r"Phase (\d+)", phase)) else []
                if set(whole) <= set(tickets):
                    self.nudge(f"PHASE COMPLETE: {phase}, {len(tickets)} tickets | A person must still do its exit check; it is at the top of doc/stories/phase-{m[1] if m else 'N'}.md")
        idle = {t: row for t, row in rows.items() if row["state"] != "done"}
        if not idle or any(row["state"] in ("running", "ready", "crashed", "decision") for row in idle.values()):
            return
        key = json.dumps(sorted((t, row["state"]) for t, row in idle.items()))
        if key != self.state["stall"]:
            self.emit("stall", key=key)
            names = {"manual": "need a manual check", "owner": "wait for an owner action", "aborted": "were aborted", "stopped": "were stopped",
                     "failed": "do not start", "blocked": "wait for other tickets"}
            parts = [f"{', '.join(f'{t} ({row['why'].removeprefix('waits for ')})' if s in ('owner', 'blocked') and n < 6 else t for n, (t, row) in enumerate(i for i in idle.items() if i[1]['state'] == s))} {text}"
                     for s, text in names.items() if any(row["state"] == s for row in idle.values())]
            self.nudge(f"NOTHING CAN START: {len(rows) - len(idle)} of {len(rows)} tickets are complete | {'; '.join(parts)} | "
                       f"The flow looks at GitHub every few minutes and goes on when an issue is closed | Page: {self.state['url']}")

    def work(self):
        self.seen = {r for r in all_runs() if self.load(r)["outcome"]} if all_runs() else set()
        while True:
            try:
                if self.tick():
                    return "finished"
            except Exception as e:  # a flow must outlive one bad round
                import traceback
                (self.dir / "error.txt").write_text(traceback.format_exc())
                text = f"A round failed: {type(e).__name__}: {one_line(e, 200)}"
                if self.state["note"] != text:
                    self.emit("note", text=text)
            time.sleep(min(POLL, 3))


def all_flows():
    root = HOME / "flows"
    return sorted((p.name for p in root.iterdir() if re.fullmatch(r"flow-\d+", p.name)), key=lambda n: int(n[5:])) if root.exists() else []


def flow_alive(name):
    if f := try_lock(HOME / "flows" / name / "lock"):
        f.close()
        return False
    return True


def flow_state(name):
    s = new_flow()
    for e in read_events(HOME / "flows" / name / "events.jsonl")[0]:
        flow_step(s, e)
    return s


def flow_url():
    """Address of the flow that is running, for the ticket pages."""
    with contextlib.suppress(OSError, IndexError):
        name = all_flows()[-1]
        return (HOME / "flows" / name / "ready").read_text() if flow_alive(name) else ""
    return ""


# ---------------------------------------------------------------- web page

def serve(owner):
    token = secrets.token_urlsafe(24)
    font = REPO / "site/fonts/figtree-latin.woff2"
    page = (HERE / owner.page).read_text()
    for mark, value in (("__CSS__", (HERE / "page.css").read_text()), ("__JS__", (HERE / "page.js").read_text()), ("__TOKEN__", token)):
        page = page.replace(mark, value)

    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def log_message(self, *args):
            pass

        def reply(self, code, body, kind="application/json"):
            body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                             "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        def local(self):  # refuses names that another site points at 127.0.0.1
            return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

        def do_GET(self):
            if not self.local():
                return self.reply(403, {"error": "host"})
            if self.path == "/":
                return self.reply(200, page, "text/html; charset=utf-8")
            if self.path == "/figtree.woff2" and font.exists():
                return self.reply(200, font.read_bytes(), "font/woff2")
            if self.path == "/api/state":
                return self.reply(200, {**owner.snapshot(), "now": round(time.time(), 1)})
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if not self.local() or not secrets.compare_digest(self.headers.get("X-Factory-Token", ""), token) or not 0 < size <= 10000:
                return self.reply(403, {"error": "Refused. Reload the page and try again."})
            try:
                data = json.loads(self.rfile.read(size))
                if self.path == "/api/decision" and isinstance(owner, Runner):
                    write_decision(owner.run, owner.state, data["choice"], str(data.get("note", "")))
                elif self.path == "/api/nudge":
                    text = one_line(data["text"], 500)
                    if not text:
                        raise ValueError("the nudge is empty")
                    owner.nudge(f"MESSAGE FROM THE OWNER'S PAGE: {text}")
                else:
                    return self.reply(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as e:
                return self.reply(400, {"error": str(e)})
            self.reply(200, {"ok": True})

    for port in range(FIRST_PORT, FIRST_PORT + 100):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    else:
        raise RuntimeError(f"no free port from {FIRST_PORT} to {FIRST_PORT + 99}")
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}/"


def others(run):
    out = []
    for r in all_runs():
        if r != run and alive(r):
            with contextlib.suppress(OSError, ValueError, KeyError):
                s = load(r)
                out.append({"ticket": s["ticket"], "url": s["url"], "phase": s["phase"], "waiting": bool(s["waiting"])})
    return out


def write_decision(run, state, choice, note):
    if choice not in ("retry", "replan", "abort"):
        raise ValueError("choose retry, replan or abort")
    if not state["waiting"]:
        raise ValueError("this run is not waiting for a decision")
    path = HOME / "runs" / run / "decision.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"wait": state["waiting"]["id"], "choice": choice, "note": note}))
    tmp.replace(path)


# ---------------------------------------------------------------- commands

def cmd_run(args):
    """Internal: the detached process of one run."""
    global TRIES
    TRIES, run = 8, args.run
    path = HOME / "runs" / run
    hold = hold_lock(path / "lock")
    r = Runner(run)
    finished = bool(r.state["outcome"])
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=r.stop if not finished else lambda: os._exit(0)).start())
    url = serve(r)
    if not finished:
        kill_lost(r.state)
        c = r.config
        r.emit("run.start", run=run, ticket=c["ticket"], title=c["title"], issue=c["issue"], branch=c["branch"], tree=str(r.tree), url=url, pid=os.getpid())
    (path / "ready").write_text(url)
    if not args.no_browser:
        webbrowser.open(url)
    if not finished:
        outcome = r.work()
        r.end_turn()
        r.free_place()
        manual = outcome == "merged" and r.manual_checks()
        r.board("Manual check" if manual else "Done" if outcome == "merged" else "Todo")
        r.board_queue.shutdown()
        r.emit("done", outcome=outcome)
        finished = True
        hold.close()  # frees the place for another ticket; the page stays up for a while
        news = f"{outcome.upper()}"
        if outcome == "merged":
            news += f" {r.state['pr']['url']}"
            if manual:
                news += f" | A PERSON MUST CHECK, then close issue #{r.state['issue']}: {one_line(manual, 600)}"
            if not c["flow"]:
                news += f" | Can start now: {', '.join(startable()) or 'none'}"
            if r.leftovers:
                news += f" | Not tidied: {'; '.join(r.leftovers)}"
        if manual or r.leftovers or not c["flow"]:  # a flow reports the rest itself
            r.nudge(news).result()
    else:
        hold.close()
    time.sleep(LINGER)


def hold_lock(path):
    for _ in range(30):  # a status command can hold the lock for a moment
        if hold := try_lock(path):
            return hold
        time.sleep(0.1)
    sys.exit(f"{path.parent.name} is running already")


def cmd_flow_run(args):
    """Internal: the detached process of one flow."""
    global TRIES
    TRIES = 8
    path = HOME / "flows" / args.name
    hold = hold_lock(path / "lock")
    f = Flow(args.name)
    ended = bool(f.state["outcome"])

    def stop():
        if not ended:
            f.emit("stopped")
        os._exit(0)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=stop).start())
    f.look()
    if not f.github:
        sys.exit(f.state["note"])
    url = serve(f)
    if not ended:
        f.emit("flow.start", flow=args.name, targets=f.config["targets"], build_ahead=f.config["build_ahead"], url=url, pid=os.getpid())
    (path / "ready").write_text(url)
    if not args.no_browser:
        webbrowser.open(url)
    if not ended:
        outcome = f.work()
        f.emit("done", outcome=outcome)
        ended = True
        cost = sum(row["cost"] for row in f.state["rows"].values())
        f.nudge(f"FINISHED: all {len(f.scope)} tickets are complete, ${cost:.2f} at API prices | Page: {url}").result()
    hold.close()
    time.sleep(LINGER)


def cmd_flow_plan(args):
    stories, g = read_tickets()
    scope = resolve(args.targets, stories, args.needed)
    rounds, stuck = forecast(scope, stories, g["done"], g["merged"])
    print(f"{len(scope)} tickets, {len(set(scope) & g['done'])} complete. Order if every ticket completes, at most {MAX_TICKETS} at once:")
    for n, tickets in enumerate(rounds, 1):
        print(f"{n:3}. {', '.join(by_weight(tickets, stories))}")
    if stuck:
        print("Out of reach:")
    for t, why in stuck.items():
        print(f"  {t}  {why}")
    people = [t for t in scope if t not in g["done"] and re.search(r"^\*\*Checked by:\*\*.*(person|manual|by hand)", stories[t]["text"], re.M | re.I)]
    if people:
        print(f"{len(people)} need a check by a person, and what depends on them waits for it:\n  {', '.join(people)}")


def cmd_flow_start(args):
    name = (all_flows() or [None])[-1]
    if name and flow_alive(name) and not flow_state(name)["outcome"]:
        sys.exit(f"{name} is running: {flow_state(name)['url']}")
    channel = find_channel()
    problems, checks = preflight(channel, args.no_nudge)
    if problems:
        sys.exit("Cannot start:\n" + "\n".join(f"- {p}" for p in problems))
    if args.targets:
        config = {"targets": args.targets, "needed": args.needed, "build_ahead": args.build_ahead}
        resolve(args.targets, read_tickets()[0])  # refuses a wrong name before anything starts
        name = f"flow-{int(name[5:]) + 1 if name else 1}"
    elif name and not flow_state(name)["outcome"]:
        config = json.loads((HOME / "flows" / name / "config.json").read_text())
    else:
        sys.exit("No flow to resume. Name phases or tickets, such as: flow start phase-2")
    path = HOME / "flows" / name
    path.mkdir(parents=True, exist_ok=True)
    repo = json.loads(sh("gh", "repo", "view", "--json", "url").stdout)["url"]
    (path / "config.json").write_text(json.dumps({**config, "channel": channel, "checks": checks, "repo": repo}, indent=1))
    print(f"{name}: {spawn(path, ['_flow', name], args.no_browser)}")


def last_flow():
    return (all_flows() or [None])[-1] or sys.exit("no flow")


def cmd_flow_status(args):
    name = last_flow()
    s = flow_state(name)
    rows, live = s["rows"], flow_alive(name)
    print(f"{name}  {', '.join(s['targets'])}  {s['outcome'] or ('running' if live else 'stopped')}  {sum(x['state'] == 'done' for x in rows.values())} of {len(rows)} complete  {s['url'] if live else ''}")
    for state in ("decision", "running", "ready", "crashed", "failed", "manual", "owner", "aborted", "stopped", "blocked"):
        for t, x in rows.items():
            if x["state"] == state:
                print(f"  {t}  {state}  {x['stage'] if state == 'running' else ''} {one_line(x['why'], 160)}")


def cmd_flow_stop(args):
    name = last_flow()
    if flow_alive(name):
        os.kill(flow_state(name)["pid"], signal.SIGTERM)
        print(f"{name}: stopped; it launches nothing more. 'flow start' resumes it")
    for r in all_runs():
        if alive(r) and not (s := load(r))["outcome"] and json.loads((HOME / "runs" / r / "config.json").read_text()).get("flow"):
            if args.all:
                os.kill(s["pid"], signal.SIGTERM)
            print(f"{r}: {'stopped' if args.all else 'goes on to its end; --all stops it too'}")


def cmd_flow_view(args):
    name = last_flow()
    if flow_alive(name):
        print(flow_state(name)["url"])
    elif flow_state(name)["outcome"]:
        print(spawn(HOME / "flows" / name, ["_flow", name], args.no_browser))
    else:
        sys.exit(f"{name} is stopped; 'flow start' resumes it")


def cmd_board(args):
    g = read_github()
    b = g["board"] or sys.exit("The repository has no open project with a field Status")
    have = {o["name"]: o for o in b["options"]}
    if missing := [c for c in COLUMNS if c not in have]:
        if args.add:
            # GitHub replaces the whole list; only options sent with their id keep the status of their tickets.
            order = [c for c in COLUMNS if c != "Done"] + [c for c in have if c not in COLUMNS] + ["Done"]
            options = [have.get(c) or dict(zip(("name", "color", "description"), (c, *COLUMNS[c]))) for c in order]
            text = ", ".join("{" + ", ".join(f"{k}: {v if k == 'color' else json.dumps(v)}" for k, v in o.items()) + "}" for o in options)
            graphql(f"mutation($field: ID!) {{ updateProjectV2Field(input: {{fieldId: $field, singleSelectOptions: [{text}]}}) {{ clientMutationId }} }}", field=b["field"])
            after = read_github()
            lost = [t for t, status in g["status"].items() if after["status"].get(t) != status]
            print(f"Added to {b['title']}: {', '.join(missing)}. " + (f"STATUS CHANGED for {', '.join(lost)}" if lost else f"The status of all {len(g['status'])} tickets is as before."))
            g = after
        else:
            print(f"{b['title']} lacks: {', '.join(missing)}. In Progress is used instead; 'board --add' adds them")
    for c in [o["name"] for o in g["board"]["options"]]:
        print(f"{sum(v == c for v in g['status'].values()):4}  {c}")


def startable():
    try:
        stories, g = read_tickets()
        busy = {load(r)["ticket"] for r in all_runs() if alive(r)}
        return [t for t in stories if t not in busy and not why_not(t, stories, g["done"], busy, merged=g["merged"])]
    except Exception as e:
        return [f"not known ({one_line(e, 100)})"]


def preflight(channel, no_nudge):
    """Returns (problems, required checks)."""
    out = [f"{t} is not installed" for t in ("claude", "gh", "git", "make", "ps") if not shutil.which(t)]
    if out:
        return out, []
    fetch()
    have = set(sh("git", "ls-tree", "-r", "--name-only", f"origin/{BASE}").stdout.split("\n"))
    if missing := [f for f in NEEDED_ON_BASE if f not in have]:
        out.append(f"origin/{BASE} lacks {', '.join(missing)}; merge the push gate and AGENTS.md first, because worktrees start from there")
    if sh("git", "config", "core.hooksPath", check=False).stdout.strip() != "dev/githooks":
        out.append("the git hooks are not installed; run 'make hooks'")
    info = json.loads(sh("gh", "api", f"repos/{{owner}}/{{repo}}/branches/{BASE}").stdout)
    checks = ((info.get("protection") or {}).get("required_status_checks") or {}).get("contexts") or []
    if not checks:
        out.append(f"GitHub requires no check on {BASE}, so nothing would prove a pull request before its merge")
    if channel["via"] == "none" and not no_nudge:
        out.append("not inside herdr or tmux, so nudges cannot reach the orchestrator; pass --no-nudge to use the page only")
    return out, checks


def cmd_start(args):
    tickets = list(dict.fromkeys(t.upper() for t in args.tickets))
    channel = find_channel()
    turn = try_lock(HOME / "start.lock", wait=True)  # two starts at once would both see the same free places
    problems, checks = preflight(channel, args.no_nudge)
    if problems:
        sys.exit("Cannot start:\n" + "\n".join(f"- {p}" for p in problems))
    stories, g = read_tickets()
    live = {s["ticket"]: s for r in all_runs() if alive(r) and not (s := load(r))["outcome"]}
    working = {t for t, s in live.items() if not s["waiting"]}
    problems = [f"{t}: is running already" for t in tickets if t in live]
    if len(working | set(tickets)) > MAX_TICKETS:
        problems.append(f"{len(working)} working and {len(tickets)} new tickets exceed the limit of {MAX_TICKETS}")
    if args.again and len(tickets) != 1:
        problems.append("--again takes one ticket")
    for t in tickets:
        problems += [f"{t}: {w}" for w in why_not(t, stories, g["done"], set(live) | set(tickets), args.owner_done, set() if args.again else g["merged"])]
    if problems:
        sys.exit("Nothing was started:\n" + "\n".join(f"- {p}" for p in problems))
    for t in tickets:
        print(f"{t}: {launch(t, stories, g, channel, checks, note=args.again, no_browser=args.no_browser)}")
    turn.close()


def launch(t, stories, g, channel, checks, flow=False, note="", no_browser=False):
    """Starts or resumes the run of a ticket and returns the address of its page."""
    run = latest_run(t)
    if run is None:
        run = t
    elif load(run)["outcome"]:  # an aborted run keeps its branch and files
        m = re.search(r"-r(\d+)$", run)
        run = f"{t}-r{int(m[1]) + 1 if m else 2}"
    path = HOME / "runs" / run
    path.mkdir(parents=True, exist_ok=True)
    old = json.loads((path / "config.json").read_text()) if (path / "config.json").exists() else {}
    board = {"project": g["board"]["project"], "field": g["board"]["field"], "item": g["item"][t],
             "options": {o["name"]: o["id"] for o in g["board"]["options"]}} if g["board"] and t in g["item"] else None
    config = {"ticket": t, "title": stories[t]["title"], "story": stories[t]["text"], "issue": g["number"].get(t), "branch": f"factory/{run}",
              "notes": [f"This ticket was merged before, and the check by a person failed: {note}"] * bool(note) + [
                  f"The owner deferred the trials {', '.join(stories[t]['deferred'])}, so they have no results. Do not wait for them and do not run them here. "
                  "Use the working defaults of the documents, keep a choice that a trial could overturn behind a small interface or a setting, and write it down "
                  "as an assumption that is not verified, with the number of the trial."] * bool(stories[t]["deferred"]),
              **old, "channel": channel, "checks": checks, "board": board, "flow": flow}
    (path / "config.json").write_text(json.dumps(config, indent=1))
    return spawn(path, ["_run", run], no_browser)


def set_status(board, status):
    option = board["options"].get(status) or board["options"].get("In Progress")
    if option:
        graphql("""mutation($project: ID!, $item: ID!, $field: ID!, $option: String!) { updateProjectV2ItemFieldValue(input: {
          projectId: $project, itemId: $item, fieldId: $field, value: {singleSelectOptionId: $option}}) { clientMutationId } }""",
                project=board["project"], item=board["item"], field=board["field"], option=option)


def spawn(path, command, no_browser):
    """Starts a detached process of this program and waits for its page."""
    (path / "ready").unlink(missing_ok=True)
    with open(path / "runner.log", "a") as log:
        p = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), *command, *(["--no-browser"] if no_browser else [])],
                             cwd=REPO, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    for _ in range(200):
        if (path / "ready").exists():
            return (path / "ready").read_text()
        if p.poll() is not None:
            break
        time.sleep(0.1)
    raise RuntimeError(f"{path.name} did not start; see {path / 'runner.log'}")


def cmd_tickets(args):
    stories, g = read_tickets()
    done = g["done"]
    busy = {load(r)["ticket"] for r in all_runs() if alive(r)}
    ready = [t for t in stories if t not in done and t not in busy and not why_not(t, stories, done, busy, True, g["merged"])]
    print(f"{len(done & set(stories))} of {len(stories)} stories complete, {len(busy)} running. Dependencies met:")
    for t in ready:
        print(f"{t}  {stories[t]['title']}" + (f"  [waits for {', '.join(owner_left(stories[t], done))}: {stories[t]['owner']}]" if owner_left(stories[t], done) else ""))


def cmd_status(args):
    for r in all_runs():
        s = load(r)
        live = alive(r)
        what = s["outcome"] or ("waiting: " + one_line(s["waiting"]["reason"], 160) if s["waiting"] else s["status"] or "working")
        print(f"{r}  {s['phase']}  {what}" + (f"  {s['url']}" if live else "" if s["outcome"] else "  (stopped; start it again to resume)"))


def need_run(ticket):
    return latest_run(ticket.upper()) or sys.exit(f"{ticket}: no run")


def cmd_decide(args):
    run = need_run(args.ticket)
    try:
        write_decision(run, load(run), args.choice, args.note)
    except ValueError as e:
        sys.exit(f"{run}: {e}")
    print(f"{run}: {args.choice}" + ("" if alive(run) else " (recorded; the runner is stopped, start the ticket to apply it)"))


def cmd_wake(args):
    HOME.mkdir(parents=True, exist_ok=True)
    (HOME / "wake").touch()
    print(f"Every ticket that waits at a usage limit tries again within {POLL:g} seconds")


def cmd_stop(args):
    run = need_run(args.ticket)
    if not alive(run):
        sys.exit(f"{run}: not running")
    os.kill(load(run)["pid"], signal.SIGTERM)
    end = time.time() + 20  # a push needs a moment to clean up
    while alive(run) and time.time() < end:
        time.sleep(0.1)
    if alive(run):
        sys.exit(f"{run}: still stopping")
    print(f"{run}: stopped. 'start {args.ticket.upper()}' resumes it")


def cmd_view(args):
    run = need_run(args.ticket)
    if alive(run):
        print(load(run)["url"])
    elif load(run)["outcome"]:
        print(spawn(HOME / "runs" / run, ["_run", run], args.no_browser))
    else:
        sys.exit(f"{run} is stopped before its end; 'start {args.ticket.upper()}' resumes it")


def main():
    ap = argparse.ArgumentParser(description="Dark factory: tickets in, merged pull requests out")
    sub = ap.add_subparsers(required=True)

    def add(name, fn, help, *names):
        p = sub.add_parser(name, help=help)
        p.set_defaults(fn=fn)
        for n in names:
            p.add_argument(n)
        return p
    add("tickets", cmd_tickets, "list the tickets whose dependencies are complete")
    p = add("start", cmd_start, "start or resume up to 5 independent tickets")
    p.add_argument("tickets", nargs="+")
    p.add_argument("--owner-done", action="store_true", help="the owner actions named in the stories are done")
    p.add_argument("--again", metavar="NOTE", default="", help="redo one merged ticket whose manual check failed; NOTE says what failed")
    p.add_argument("--no-nudge", action="store_true", help="run without herdr or tmux")
    p.add_argument("--no-browser", action="store_true")
    add("status", cmd_status, "one line per run")
    p = add("decide", cmd_decide, "answer a run that waits", "ticket")
    p.add_argument("choice", choices=["retry", "replan", "abort"])
    p.add_argument("--note", default="", help="guidance passed to the agents")
    add("wake", cmd_wake, "end the pause at a usage limit now, for example after credits were added")
    add("stop", cmd_stop, "stop a run; 'start' resumes it", "ticket")
    add("view", cmd_view, "show the page of a run, also after its end", "ticket").add_argument("--no-browser", action="store_true")
    add("board", cmd_board, "count the tickets in each status of the project board").add_argument("--add", action="store_true", help="add the columns that the factory uses")
    flow = sub.add_parser("flow", help="run whole phases").add_subparsers(required=True)

    def add_flow(name, fn, help, targets=None):
        p = flow.add_parser(name, help=help)
        p.set_defaults(fn=fn)
        if targets:
            p.add_argument("targets", nargs=targets, metavar="TARGET", help="a phase such as phase-2, or a ticket")
            p.add_argument("--needed", action="store_true", help="include the tickets of other phases that these depend on")
        return p
    add_flow("plan", cmd_flow_plan, "show the order and what would hold it up; starts nothing", "+")
    p = add_flow("start", cmd_flow_start, "start a flow, or resume the last one when no target is given", "*")
    p.add_argument("--build-ahead", action="store_true", help="start tickets on top of merged ones whose manual check is still open")
    p.add_argument("--no-nudge", action="store_true", help="run without herdr or tmux")
    p.add_argument("--no-browser", action="store_true")
    add_flow("status", cmd_flow_status, "one line per open ticket")
    add_flow("stop", cmd_flow_stop, "launch nothing more; running tickets go on").add_argument("--all", action="store_true", help="stop the running tickets too")
    add_flow("view", cmd_flow_view, "show the page of the last flow").add_argument("--no-browser", action="store_true")
    add("_flow", cmd_flow_run, argparse.SUPPRESS, "name").add_argument("--no-browser", action="store_true")
    add("_run", cmd_run, argparse.SUPPRESS, "run").add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    try:
        args.fn(args)
    except RuntimeError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
