#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Dark factory: takes tickets from doc/stories to merged pull requests.

Inputs:  tickets named on the command line; stories, issues and CI state of the repository;
         decisions from the command line or the web page.
Outputs: one web page per ticket on 127.0.0.1; one pull request per ticket; nudges to the
         orchestrator's pane. All state is the event log <home>/runs/<run>/events.jsonl, and
         the page is a pure function of it (see step()).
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

BASE = "develop"
MAX_TICKETS = 5
LADDER = ["haiku", "sonnet", "opus"]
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
NEEDED_ON_BASE = ["AGENTS.md", "CLAUDE.md", "Makefile", "dev/gates.sh", "dev/githooks/pre-push", ".github/workflows/ci.yml"]
# These switch the checks on or off, so a change to them must be named in the approved plan.
PROTECTED = ["dev/", ".github/", ".claude/", "Makefile", ".golangci.yml", "AGENTS.md", "CLAUDE.md"]
# Every ticket adds lines to these; both sides are kept when two tickets collide.
UNION_FILES = ["CHANGELOG.md", "doc/MEMORY.md"]
SUBJECT = re.compile(r"(feat|fix|docs|test|refactor|build|ci|chore): \S.{2,80}")

READ_TOOLS = ["--tools", "Read,Grep,Glob", "--permission-mode", "manual"]
WRITE_TOOLS = ["--tools", "Read,Grep,Glob,Edit,Write,Bash,Skill", "--permission-mode", "acceptEdits",
               "--allowedTools", "Bash(go *)", "Bash(gofmt *)", "Bash(make *)", "Bash(npm *)", "Bash(python3 *)", "Bash(mmdc *)",
               "--disallowedTools", "Bash(git commit *)", "Bash(git push *)", "Bash(git reset *)", "Bash(git checkout *)", "Bash(gh *)"]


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
                   criteria=arr(obj(criterion=STR, met_by=STR)), question=STR),
    "reviewer": obj(approved={"type": "boolean"}, summary=STR, findings=FINDINGS),
    "implementer": obj(summary=STR, tests_run=STR, problems=STR),
    "verifier": obj(approved={"type": "boolean"}, summary=STR, findings=FINDINGS),
}


class Blocked(Exception):
    """The run cannot go on without a decision from the orchestrator."""


class BadOutput(Exception):
    """An agent ended without a usable result. Counts as a rejection."""


class AgentError(Exception):
    """The claude process itself failed, for example at a usage limit."""


def sh(*cmd, cwd=REPO, check=True, timeout=300, env=None):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))[:200]} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-1500:]}")
    return p


def one_line(text, limit=300):
    text = re.sub(r"[\x00-\x20\x7f]+", " ", str(text)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------- state: a pure fold over events

def new_state():
    return {"run": "", "ticket": "", "title": "", "issue": None, "branch": "", "tree": "", "url": "", "pid": 0,
            "phase": "setup", "phases": {p: {"visits": 0, "seconds": 0, "since": None} for p in PHASES},
            "agents": {}, "ladder": {}, "maps": {}, "plan": None, "built": [], "findings": [], "verified": False,
            "verdicts": [], "notes": [], "pr": None, "waiting": None, "outcome": None, "status": "",
            "nudges": {}, "cost": 0.0, "started": None, "ended": None, "log": []}


def role_of(lane):
    return lane.split("-")[0]


def lanes(role):
    """Lanes with their own count of rejections. All implementers share one, because their work is judged as a whole."""
    return [f"{role}-{i}" for i in range(1, ROLES[role][1] + 1)] if role in ("explorer", "verifier") else [role]


def rung(state, lane):
    return state["ladder"].get(lane) or {"model": ROLES[role_of(lane)][0], "rejects": 0, "exhausted": False}


def step(s, e):
    """Applies one event. No clock, no input and no randomness: the same log gives the same page."""
    kind, t = e["type"], e["t"]
    log = None
    if kind == "run.start":
        s.update({k: e[k] for k in ("run", "ticket", "title", "issue", "branch", "tree", "url", "pid")})
        s["started"] = s["started"] or t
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
        log = f"{e['lane']} started on {e['model']}: {e['label']}"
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
        s.update(plan=e["plan"], built=[], verified=False)
        log = f"Plan with {len(e['plan']['tasks'])} tasks: {e['plan']['summary']}"
    elif kind == "verdict":
        r = s["ladder"][e["lane"]] = dict(rung(s, e["lane"]))
        moved = ""
        if e["approved"]:
            r["rejects"] = 0
        else:
            r["rejects"] += 1
            if r["rejects"] == 2:
                at = LADDER.index(r["model"])
                if at + 1 < len(LADDER):
                    r.update(model=LADDER[at + 1], rejects=0)
                    moved = f"; {e['lane']} moves up to {r['model']}"
                else:
                    r["exhausted"] = True
                    moved = f"; {e['lane']} is already on {r['model']}, a decision is needed"
        if role_of(e["lane"]) in ("planner", "implementer"):
            s["findings"] = [] if e["approved"] else e["findings"]
        if e["judge"] == "verify":
            s["verified"] = e["approved"]
        s["verdicts"].append({k: e[k] for k in ("t", "judge", "lane", "approved", "findings")})
        log = f"{e['judge']} {'approved' if e['approved'] else 'rejected'} {e['lane']}{moved}"
    elif kind == "conflict":
        s["findings"] = e["findings"]
        log = "Merge conflict with " + BASE
    elif kind == "commit":
        if e["by"] == "implementer":
            s["verified"], s["findings"] = False, []
        log = f"Commit {e['sha'][:9]}: {e['subject']}"
    elif kind == "pr":
        s["pr"] = {"number": e["number"], "url": e["url"]}
        log = f"Pull request #{e['number']}"
    elif kind == "nudge":
        s["nudges"][str(e["id"])] = {"id": e["id"], "t": t, "text": e["text"], "via": e["via"], "state": "waiting"}
    elif kind == "nudge.end":
        s["nudges"][str(e["id"])]["state"] = "delivered" if e["ok"] else "failed"
        log = f"Nudge {'delivered' if e['ok'] else 'not delivered'}: {e['detail']}"
    elif kind == "wait":
        s["waiting"] = {"id": e["id"], "reason": e["reason"], "since": t}
        log = f"Waiting for a decision: {e['reason']}"
    elif kind == "decision":
        s["waiting"] = None
        if e["note"]:
            s["notes"].append(e["note"])
        for r in s["ladder"].values():
            if r["exhausted"]:
                r.update(rejects=0, exhausted=False)
        if e["choice"] == "replan":
            s.update(plan=None, built=[], findings=[], verified=False)
        log = f"Decision: {e['choice']}" + (f" ({e['note']})" if e["note"] else "")
    elif kind == "stopped":
        p = s["phases"][s["phase"]]
        if p["since"] is not None:
            p["seconds"] += t - p["since"]
            p["since"] = None
        log = "Runner stopped; start the ticket again to resume"
    elif kind == "done":
        p = s["phases"][s["phase"]]
        if p["since"] is not None:
            p["seconds"] += t - p["since"]
            p["since"] = None
        s.update(outcome=e["outcome"], ended=t, status="", waiting=None)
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
        out[m[1]] = {"id": m[1], "title": m[2].strip(), "text": m[0].strip(), "deps": re.findall(r"KR-\d+", deps[1]),
                     "owner": "" if owner[1].strip() == "none" else owner[1].strip()}
    return out


def read_stories():
    """Reads the stories from the reviewed branch. Issue texts are not used: anyone can write one in a public repository."""
    names = sh("git", "ls-tree", "--name-only", f"origin/{BASE}", "doc/stories/").stdout.split()
    return parse_stories("\n".join(sh("git", "show", f"origin/{BASE}:{n}").stdout + "\n" for n in names if re.search(r"/phase-\d+\.md$", n)))


def read_github():
    """Returns (issue number by ticket, tickets and owner actions that are complete)."""
    issues = [json.loads(line) for line in sh(  # only people with write access can set the label
        "gh", "api", "--paginate", "repos/{owner}/{repo}/issues?state=all&labels=krypton&per_page=100",
        "--jq", ".[] | select(.pull_request == null) | {number, title, state_reason} | @json").stdout.splitlines()]
    prs = json.loads(sh("gh", "pr", "list", "--state", "merged", "--base", BASE, "--limit", "1000",
                        "--json", "headRefName,isCrossRepository").stdout)
    number, done = {}, set()
    for i in issues:
        if m := re.match(r"((?:KR|OA)-\d+) ", i["title"]):
            number[m[1]] = i["number"]
            if i["state_reason"] == "completed":
                done.add(m[1])
    for p in prs:
        if not p["isCrossRepository"] and (m := re.fullmatch(r"factory/(KR-\d+)(-r\d+)?", p["headRefName"])):
            done.add(m[1])
    return number, done


def ancestors(ticket, stories):
    seen, todo = set(), list(stories[ticket]["deps"])
    while todo:
        d = todo.pop()
        if d not in seen:
            seen.add(d)
            todo += stories[d]["deps"] if d in stories else []
    return seen


def owner_left(story, done):
    return [a for a in re.findall(r"OA-\d+", story["owner"]) if a not in done]


def why_not(ticket, stories, done, busy, owner_done=False):
    """Reasons that keep a ticket from starting; empty when it can start next to the tickets in busy."""
    if ticket not in stories:
        return [f"no story in doc/stories on origin/{BASE}"]
    out = []
    if ticket in done:
        out.append("already complete")
    if missing := [d for d in stories[ticket]["deps"] if d not in done]:
        out.append("depends on " + ", ".join(missing))
    for other in sorted(busy - {ticket}):
        if other in stories and (other in ancestors(ticket, stories) or ticket in ancestors(other, stories)):
            out.append(f"linked by a dependency to {other}, which is in this batch or running")
    if not owner_done and (left := owner_left(stories[ticket], done)):
        out.append(f"owner action {', '.join(left)} is open ({stories[ticket]['owner']}); pass --owner-done if it is not needed or done")
    return out


# ---------------------------------------------------------------- plan rules

def owns(files, path):
    return any(path == f or (f.endswith("/") and path.startswith(f)) or fnmatch.fnmatch(path, f) for f in files)


def finding(problem, task="", file="", fix=""):
    return {"task": task, "file": file, "problem": problem, "fix": fix}


def check_plan(plan):
    """Rules a plan must meet before a reviewer reads it."""
    out, tasks = [], plan["tasks"]
    ids = [t["id"] for t in tasks]
    most = ROLES["implementer"][1]
    if not 1 <= len(tasks) <= most:
        out.append(finding(f"The plan has {len(tasks)} tasks; it needs 1 to {most}."))
    if len(set(ids)) != len(ids) or not all(re.fullmatch(r"[a-z0-9-]{1,20}", i) for i in ids) or "repair" in ids:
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
        sh("git", "fetch", "-q", "origin")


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


# ---------------------------------------------------------------- the runner of one ticket

class Runner:
    def __init__(self, run):
        self.run, self.dir = run, HOME / "runs" / run
        self.config = json.loads((self.dir / "config.json").read_text())
        self.tree = HOME / "trees" / run
        self.lock = threading.RLock()
        self.state, self.children = new_state(), {}
        self.merge_turn, self.stopping, self.leftovers = None, False, []
        path = self.dir / "events.jsonl"
        events, good = read_events(path)
        for e in events:
            step(self.state, e)
        if path.exists():
            os.truncate(path, good)
        self.seq = len(events)
        self.log = open(path, "a")

    def emit(self, kind, **data):
        with self.lock:
            self.seq += 1
            e = {"seq": self.seq, "t": round(time.time(), 1), "type": kind, **data}
            step(self.state, e)
            self.log.write(json.dumps(e, ensure_ascii=False) + "\n")
            self.log.flush()
            return self.seq

    def git(self, *args, **kw):
        return sh("git", *args, cwd=self.tree, **kw)

    def head(self):
        return self.git("rev-parse", "HEAD").stdout.strip()

    # ---- agents

    def agent(self, role, lane, label, prompt, task=None):
        """Runs one headless claude process and returns its structured result."""
        model = rung(self.state, lane if role != "implementer" else "implementer")["model"]
        cmd = ["claude", "-p", "--model", model, "--output-format", "stream-json", "--verbose", "--no-session-persistence",
               "--strict-mcp-config", "--permission-prompts", "none", "--add-dir", str(self.dir),
               "--json-schema", json.dumps(SCHEMAS[role]), *(WRITE_TOOLS if role == "implementer" else READ_TOOLS)]
        # The pane and session variables would make the child report its state as the orchestrator's.
        drop = re.compile(r"HERDR_|TMUX|AI_AGENT$|CLAUDECODE$|CLAUDE_(PID|EFFORT)$|CLAUDE_CODE_(ENTRYPOINT|EXECPATH|SESSION|CHILD|MESSAGING|STARTER)")
        env = {k: v for k, v in os.environ.items() if not drop.match(k)}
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
        result, last = None, ""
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
        raise error(why)

    def steady(self, *args, **kw):
        """agent(), tried a second time when the process itself failed."""
        try:
            return self.agent(*args, **kw)
        except AgentError:
            time.sleep(min(POLL, 20))
        try:
            return self.agent(*args, **kw)
        except AgentError as e:
            raise Blocked(f"claude does not run: {e}") from e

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
                "notes": "\n".join(f"- {n}" for n in s["notes"]) or "None.",
                "plan": json.dumps(s["plan"], indent=1, ensure_ascii=False) if s["plan"] else "None.",
                "maps": json.dumps(s["maps"], indent=1, ensure_ascii=False),
                "findings": json.dumps(s["findings"], indent=1, ensure_ascii=False) if s["findings"] else "None."}
        values = {k: str(v) for k, v in {**base, **values}.items()}
        text = (HERE / "prompts" / "common.md").read_text() + "\n" + (HERE / "prompts" / f"{name}.md").read_text()
        return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m[1]], text)

    def judge(self, judge, lane, findings):
        self.emit("verdict", judge=judge, lane=lane, approved=not findings, findings=findings)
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
        if rung(s, "implementer")["exhausted"]:
            raise Blocked(f"The work was rejected twice in a row on the highest model. Last finding: {self.last_finding()}")
        tasks = s["plan"]["tasks"]
        found, ids = s["findings"], {t["id"] for t in tasks}
        if not found:
            rounds = waves(tasks, s["built"])
        elif all(f["task"] in ids for f in found):
            named = {f["task"] for f in found} | (ids - set(s["built"]))
            rounds = waves([{**t, "depends_on": [d for d in t["depends_on"] if d in named]} for t in tasks if t["id"] in named], [])
        else:  # a finding that belongs to no single task: one agent repairs the whole change
            rounds = [[{"id": "repair", "title": "Repair the change", "instructions": "Correct every finding below.",
                        "files": sorted({f for t in tasks for f in t["files"]} | {f["file"] for f in found if f["file"]})}]]
        problems = []

        def job(slot, t):
            mine = [f for f in found if f["task"] == t["id"] or t["id"] == "repair"]
            others = [f for o in tasks if o["id"] != t["id"] for f in o["files"]] if t["id"] != "repair" else []
            try:
                self.steady("implementer", f"implementer-{slot}", t["title"],
                            self.prompt("implementer", task=json.dumps(t, indent=1, ensure_ascii=False),
                                        others="\n".join(f"- {f}" for f in others) or "None.",
                                        findings=json.dumps(mine, indent=1, ensure_ascii=False) if mine else "None."), task=t["id"])
            except BadOutput as e:
                problems.append(finding(f"The implementer {e}.", t["id"] if t["id"] in ids else ""))
        for group in rounds:
            self.together([lambda i=i, t=t: job(i, t) for i, t in enumerate(group, 1)])
            if problems:
                self.judge("result check", "implementer", found + problems)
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

    def gate(self):
        log = self.dir / "gate.log"
        with open(log, "w") as f:
            p = subprocess.Popen(["make", "ci"], cwd=self.tree, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            self.children["gate"] = p
            try:
                code = p.wait(GATE_TIMEOUT)
            except subprocess.TimeoutExpired:
                code = 1
                f.write(f"\nstopped after {GATE_TIMEOUT // 60} minutes\n")
            finally:
                kill_group(p.pid)
                self.children.pop("gate", None)
        return code == 0, log.read_text(errors="replace")[-6000:]

    def do_gate(self):
        planned = [f for t in self.state["plan"]["tasks"] for f in t["files"]]
        changed = self.changed()
        problems = [] if changed else [finding("The branch has no change.")]
        problems += [finding(f"'{f}' controls the checks or the rules, and the approved plan does not name it. Restore it to its state on origin/{BASE}.", file=f)
                     for f in changed if owns(PROTECTED, f) and not owns(planned, f)]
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
            return self.back_to_work()
        self.emit("status", text="make ci passed")
        return "publish" if self.state["verified"] else "verify"

    def do_verify(self):
        planned = [f for t in self.state["plan"]["tasks"] for f in t["files"]]
        (self.dir / "diff.patch").write_text(self.git("diff", f"origin/{BASE}...HEAD").stdout)
        extra = [f for f in self.changed() if not owns(planned, f)]
        focus = {"verifier-1": "Plan and story: every acceptance criterion and every task of the plan is met by the change, and nothing else was added.",
                 "verifier-2": "Rules and tests: AGENTS.md is followed, tests fail without the change, no secret or personal data is added, documents agree with the code."}
        outs = self.together([lambda lane=lane: self.ask(
            "verifier", lane, focus[lane].split(":")[0],
            self.prompt("verifier", focus=focus[lane], diff=self.dir / "diff.patch", gate=self.dir / "gate.log",
                        extra="\n".join(f"- {f}" for f in extra) or "None."),
            lambda o: o["approved"] or o["findings"]) for lane in focus])
        ok = self.judge("verify", "implementer", [f for o in outs if not o["approved"] for f in o["findings"]])
        return "publish" if ok else "implement"

    def back_to_work(self):
        self.end_turn()
        return "implement"

    def end_turn(self):
        if self.merge_turn:
            self.merge_turn.close()
            self.merge_turn = None

    def do_publish(self):
        """One ticket at a time from here on, so that each is tested on top of the one merged before it."""
        s = self.state
        if not self.merge_turn:
            path = HOME / "merge.lock"
            self.merge_turn = try_lock(path)
            if not self.merge_turn:
                self.emit("status", text="Waiting for another ticket to finish its merge")
                self.merge_turn = try_lock(path, wait=True)
        fetch()
        if self.git("merge-base", "--is-ancestor", f"origin/{BASE}", "HEAD", check=False).returncode:
            return self.take_base()
        self.emit("status", text="Pushing; the pre-push gate runs")
        p = self.git("push", "-q", "-u", "origin", s["branch"], check=False, timeout=GATE_TIMEOUT)
        if p.returncode:
            out = (p.stdout + p.stderr).strip()
            if "pre-push: gate failed" not in out:
                raise Blocked(f"git push failed: {one_line(out[-600:], 600)}")
            self.judge("push gate", "implementer", [finding("The pre-push gate failed. End of its output:\n" + out[-6000:])])
            return self.back_to_work()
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
            return self.back_to_work()
        self.git("commit", "-q", "-m", f"Merge {BASE} into {self.state['branch']}")
        self.emit("commit", by="factory", sha=self.head(), subject=f"Merge {BASE}")
        return "gate"

    def pr_body(self):
        s, p = self.state, self.state["plan"]
        lines = [p["summary"].replace("@", "@\u200b"), "", f"Ticket: {s['ticket']} {s['title']}" + (f" (#{s['issue']})" if s["issue"] else ""), "", "| Criterion | Met by |", "|---|---|"]
        lines += [f"| {one_line(c['criterion'], 200)} | {one_line(c['met_by'], 200)} |".replace("@", "@\u200b") for c in p["criteria"]]
        return "\n".join(lines + ["", "`make ci` passed and two verifiers approved the change. The factory merges it when the required checks pass.", ""])

    def do_checks(self):
        s, n = self.state, str(self.state["pr"]["number"])
        sha, end = self.head(), time.time() + CHECKS_TIMEOUT
        required = self.config["checks"]
        shown = None
        while time.time() < end:
            pr = json.loads(sh("gh", "pr", "view", n, "--json", "state,headRefOid,statusCheckRollup").stdout)
            if pr["state"] == "MERGED":
                return self.finish(pr["headRefOid"])
            if pr["state"] == "CLOSED":
                raise Blocked(f"Pull request #{n} was closed without a merge")
            checks = [c for c in pr["statusCheckRollup"] or [] if c["__typename"] == "CheckRun"]
            if pr["headRefOid"] == sha and checks:
                ended = {c["name"]: c["conclusion"] for c in checks if c["status"] == "COMPLETED"}
                if "CANCELLED" in ended.values():
                    raise Blocked(f"A check of pull request #{n} was cancelled")
                if bad := [c for c in checks if c["conclusion"] in ("FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "ACTION_REQUIRED")]:
                    self.judge("CI", "implementer", [finding(f"The check '{c['name']}' failed on GitHub. End of its log:\n{self.ci_log(c)}") for c in bad])
                    return self.back_to_work()
                passed = {name for name, end_state in ended.items() if end_state == "SUCCESS"}
                if set(required) <= passed and all(c["status"] == "COMPLETED" for c in checks):
                    fetch()
                    if self.git("merge-base", "--is-ancestor", f"origin/{BASE}", "HEAD", check=False).returncode:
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
        m = re.search(r"/runs/(\d+)/job/(\d+)", check["detailsUrl"] or "")
        return sh("gh", "run", "view", "--job", m[2], "--log-failed", check=False).stdout[-5000:] if m else "no log"

    def finish(self, merged):
        self.end_turn()
        for tidy in (self.close_issue, lambda: self.delete_remote_branch(merged)):
            try:
                tidy()
            except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:  # the merge stands; report what is left
                self.leftovers.append(one_line(e, 200))
                self.emit("status", text=f"Not tidied: {self.leftovers[-1]}")
        sh("git", "worktree", "remove", "--force", str(self.tree), check=False)
        sh("git", "branch", "-D", self.state["branch"], check=False)
        return None

    def close_issue(self):
        n = self.state["issue"]
        if n and json.loads(sh("gh", "issue", "view", str(n), "--json", "state").stdout)["state"] == "OPEN":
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

    def nudge(self, text):
        text = one_line(f"[dark-factory {self.state['ticket']}] {text}", 1200)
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
        t = threading.Thread(target=deliver)
        t.start()
        return t

    def wait_for_decision(self, reason):
        self.end_turn()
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
                    return d["choice"]
            time.sleep(min(POLL, 1))

    def work(self):
        s = self.state
        if s["waiting"]:  # stopped while waiting: ask again
            again = self.wait_for_decision(s["waiting"]["reason"])
            if again == "abort":
                return "aborted"
            self.emit("phase", name="plan" if again == "replan" and s["maps"] else s["phase"])
        else:
            self.emit("phase", name=s["phase"])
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
            self.emit("phase", name=after)

    def stop(self):
        with self.lock:
            self.stopping = True
            for p in list(self.children.values()):
                kill_group(p.pid)
            self.emit("stopped")
        os._exit(0)


def kill_group(pid):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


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
            what = i.get("command") or i.get("file_path") or i.get("pattern") or i.get("skill") or ""
            name = "Report" if c["name"] == "StructuredOutput" else c["name"]
            return one_line(f"{name} {str(what).replace(str(tree) + '/', '')}", 160)
    return ""


# ---------------------------------------------------------------- web page

def serve(runner):
    token = secrets.token_urlsafe(24)
    font = REPO / "site/fonts/figtree-latin.woff2"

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
                return self.reply(200, (HERE / "ui.html").read_text().replace("__TOKEN__", token), "text/html; charset=utf-8")
            if self.path == "/figtree.woff2" and font.exists():
                return self.reply(200, font.read_bytes(), "font/woff2")
            if self.path == "/api/state":
                with runner.lock:
                    s = json.loads(json.dumps({k: v for k, v in runner.state.items() if k != "maps"}))
                s.update(now=round(time.time(), 1), order=PHASES, ladder_order=LADDER, limits={r: n for r, (_, n) in ROLES.items()},
                         rungs={r: [{"lane": lane, **rung(s, lane)} for lane in lanes(r)] for r in ROLES}, others=others(runner.run))
                return self.reply(200, s)
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if not self.local() or not secrets.compare_digest(self.headers.get("X-Factory-Token", ""), token) or not 0 < size <= 10000:
                return self.reply(403, {"error": "Refused. Reload the page and try again."})
            try:
                data = json.loads(self.rfile.read(size))
                if self.path == "/api/decision":
                    write_decision(runner.run, runner.state, data["choice"], str(data.get("note", "")))
                elif self.path == "/api/nudge":
                    text = one_line(data["text"], 500)
                    if not text:
                        raise ValueError("the nudge is empty")
                    runner.nudge(f"MESSAGE FROM THE OWNER'S PAGE: {text}")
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
    run = args.run
    path = HOME / "runs" / run
    for _ in range(30):  # a status command can hold the lock for a moment
        if hold := try_lock(path / "lock"):
            break
        time.sleep(0.1)
    else:
        sys.exit(f"{run} is running already")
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
        r.emit("done", outcome=outcome)
        finished = True
        hold.close()  # frees the place for another ticket; the page stays up for a while
        news = f"{outcome.upper()}"
        if outcome == "merged":
            news += f" {r.state['pr']['url']} | Can start now: {', '.join(startable()) or 'none'}"
            if r.leftovers:
                news += f" | Not tidied: {'; '.join(r.leftovers)}"
        r.nudge(news).join()
    else:
        hold.close()
    time.sleep(LINGER)


def startable():
    try:
        fetch()
        stories, (_, done) = read_stories(), read_github()
        busy = {load(r)["ticket"] for r in all_runs() if alive(r)}
        return [t for t in stories if t not in busy and not why_not(t, stories, done, busy)]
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
    stories, (number, done) = read_stories(), read_github()
    busy = {load(r)["ticket"] for r in all_runs() if alive(r) and not load(r)["outcome"]}
    problems = [f"{t}: is running already" for t in tickets if t in busy]
    if len(busy | set(tickets)) > MAX_TICKETS:
        problems.append(f"{len(busy)} running and {len(tickets)} new tickets exceed the limit of {MAX_TICKETS}")
    for t in tickets:
        problems += [f"{t}: {w}" for w in why_not(t, stories, done, busy | set(tickets), args.owner_done)]
    if problems:
        sys.exit("Nothing was started:\n" + "\n".join(f"- {p}" for p in problems))
    for t in tickets:
        run = latest_run(t)
        if run is None:
            run = t
        elif load(run)["outcome"]:  # an aborted run keeps its branch and files
            m = re.search(r"-r(\d+)$", run)
            run = f"{t}-r{int(m[1]) + 1 if m else 2}"
        path = HOME / "runs" / run
        path.mkdir(parents=True, exist_ok=True)
        old = json.loads((path / "config.json").read_text()) if (path / "config.json").exists() else {}
        config = {"ticket": t, "title": stories[t]["title"], "story": stories[t]["text"], "issue": number.get(t), "branch": f"factory/{run}",
                  **old, "channel": channel, "checks": checks}
        (path / "config.json").write_text(json.dumps(config, indent=1))
        print(f"{t}: {spawn(run, args.no_browser)}")
    turn.close()


def spawn(run, no_browser):
    path = HOME / "runs" / run
    (path / "ready").unlink(missing_ok=True)
    with open(path / "runner.log", "a") as log:
        p = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "_run", run, *(["--no-browser"] if no_browser else [])],
                             cwd=REPO, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    for _ in range(200):
        if (path / "ready").exists():
            return (path / "ready").read_text()
        if p.poll() is not None:
            break
        time.sleep(0.1)
    sys.exit(f"{run} did not start; see {path / 'runner.log'}")


def cmd_tickets(args):
    fetch()
    stories, (_, done) = read_stories(), read_github()
    busy = {load(r)["ticket"] for r in all_runs() if alive(r)}
    ready = [t for t in stories if t not in done and t not in busy and not why_not(t, stories, done, busy, owner_done=True)]
    print(f"{len(done & set(stories))} of {len(stories)} stories complete, {len(busy)} running. Dependencies met:")
    for t in ready:
        print(f"{t}  {stories[t]['title']}" + (f"  [owner: {stories[t]['owner']}]" if owner_left(stories[t], done) else ""))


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


def cmd_stop(args):
    run = need_run(args.ticket)
    if not alive(run):
        sys.exit(f"{run}: not running")
    os.kill(load(run)["pid"], signal.SIGTERM)
    print(f"{run}: stopped. 'start {args.ticket.upper()}' resumes it")


def cmd_view(args):
    run = need_run(args.ticket)
    if alive(run):
        print(load(run)["url"])
    elif load(run)["outcome"]:
        print(spawn(run, args.no_browser))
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
    p.add_argument("--no-nudge", action="store_true", help="run without herdr or tmux")
    p.add_argument("--no-browser", action="store_true")
    add("status", cmd_status, "one line per run")
    p = add("decide", cmd_decide, "answer a run that waits", "ticket")
    p.add_argument("choice", choices=["retry", "replan", "abort"])
    p.add_argument("--note", default="", help="guidance passed to the agents")
    add("stop", cmd_stop, "stop a run; 'start' resumes it", "ticket")
    add("view", cmd_view, "show the page of a run, also after its end", "ticket").add_argument("--no-browser", action="store_true")
    add("_run", cmd_run, argparse.SUPPRESS, "run").add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    try:
        args.fn(args)
    except RuntimeError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
