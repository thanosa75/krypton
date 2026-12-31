#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Tests of the factory. The end-to-end tests run the real engine, git and hooks against a local
repository; claude, rtk, gh and herdr are stand-ins, so nothing leaves the computer and nothing is paid.

Run: uv run .claude/skills/dark-factory/test_factory.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import factory as f  # noqa: E402

FAKE = r'''#!%(python)s
import fcntl, json, os, re, subprocess, sys, time
from pathlib import Path
W = Path(os.environ["FAKE_WORLD"]); me = Path(sys.argv[0]).name; a = sys.argv[1:]
def bump(name):
    with open(W / "count.lock", "a") as l:
        fcntl.flock(l, fcntl.LOCK_EX)
        p = W / ("n-" + name); n = int(p.read_text()) + 1 if p.exists() else 1; p.write_text(str(n)); return n
def note(line):
    with open(W / "calls.log", "a") as l: l.write(line + "\n")
if me == "herdr":
    with open(W / "nudges.log", "a") as l: l.write(json.dumps(a) + "\n")
elif me == "rtk":
    os.environ["VIA_RTK"] = "1"; os.execvp(a[0], a)
elif me == "claude":
    assert "VIA_RTK" in os.environ, "started without rtk"
    text = sys.stdin.read()
    role = re.search(r"## Your role: (?:plan )?(\w+)", text)[1]; ticket = re.search(r"takes ticket (KR-\d+)", text)[1]
    model = a[a.index("--model") + 1]; n = bump(f"{ticket}-{role}")
    note(f"{ticket} {role} {model}")
    if role == "verifier": note(f"{ticket} {'corrections' if 'verifier of corrections' in text else 'whole change'}")
    assert "HERDR_PANE_ID" not in os.environ and "CLAUDECODE" not in os.environ
    print(json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Read", "input": {"file_path": "AGENTS.md"}}]}}), flush=True)
    low = ticket.lower(); no = [{"task": "one", "file": f"doc/{low}.md", "problem": "too thin", "fix": "say more"}]
    if role == "explorer": out = {"summary": "mapped", "files": [], "constraints": [], "risks": []}
    elif role == "planner":
        out = {"summary": f"Plan for {ticket}", "commit_subject": f"docs: add the page of {low}", "question": "Which colour?" if ticket == "KR-002" and n == 1 else "",
               "tasks": [{"id": "one", "title": "Write the page", "files": [f"doc/{low}.md"], "instructions": "x", "depends_on": []},
                         {"id": "two", "title": "Write the changelog", "files": ["CHANGELOG.md"], "instructions": "x", "depends_on": ["one"]}],
               "manual_checks": ["Run it on a Mac, @someone"] if ticket == "KR-008" else [], "criteria": [{"criterion": "The page exists", "met_by": "make ci"}]}
        if ticket == "KR-002" and n > 1: assert "blue it is" in text
        assert ("deferred the trials KR-010" in text) == (ticket == "KR-004")
    elif role == "reviewer": out = {"approved": True, "summary": "sound", "findings": []}
    elif role == "implementer":
        task = json.loads(re.search(r"### Your task\n\n(.*?)\n\n### Findings", text, re.S)[1])["id"]
        if ticket == "KR-003" and n == 1: time.sleep(60)
        if task == "one" or task == "repair": Path(f"doc/{low}.md").write_text(f"{ticket} by {model}, run {n}\n")
        if task == "two": p = Path("CHANGELOG.md"); p.write_text(p.read_text() + f"- {ticket}\n")
        out = {"summary": f"wrote {task}", "tests_run": "", "problems": ""}
    elif role == "verifier":
        ok = ticket != "KR-001" or n > 4
        out = {"approved": ok, "summary": "checked", "findings": [] if ok else no}
    if ticket == "KR-004" and role == "explorer" and n <= 2:
        print(json.dumps({"type": "rate_limit_event", "rate_limit_info": {"status": "rejected", "resetsAt": time.time() + (3600 if n == 1 else 1)}}))
        print(json.dumps({"type": "result", "subtype": "success", "is_error": True, "result": "You've hit your limit"})); sys.exit(1)
    print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0.5, "structured_output": out}))
elif me == "gh":
    with open(W / "gh.lock", "a") as l:
        fcntl.flock(l, fcntl.LOCK_EX)
        wf = W / "world.json"; world = json.loads(wf.read_text()) if wf.exists() else {"closed": ["2", "6"], "status": {}}
        db = W / "prs.json"; prs = json.loads(db.read_text()) if db.exists() else []
        origin = W / "origin.git"; tip = lambda b: subprocess.run(["git", "-C", origin, "rev-parse", b], text=True, capture_output=True, check=True).stdout.strip()
        opt = lambda k: a[a.index(k) + 1]
        if a[:3] == ["api", "-X", "DELETE"]:
            if bump("delete") == 1: sys.exit("HTTP 502")
            branch = a[3].split("/git/refs/heads/")[1]; assert any(p["head"] == branch and p["state"] == "MERGED" for p in prs)
            subprocess.run(["git", "-C", origin, "update-ref", "-d", "refs/heads/" + branch], check=True)
        elif a[:2] == ["issue", "view"]: print(json.dumps({"state": "CLOSED" if a[2] in world["closed"] else "OPEN"}))
        elif a[:2] == ["issue", "close"]: assert opt("--reason") == "completed"; world["closed"].append(a[2]); note(f"closed issue {a[2]}")
        elif a[:2] == ["issue", "comment"]: note(f"comment on {a[2]}: {opt('--body')!r}")
        elif a[:2] == ["repo", "view"]: print(json.dumps({"url": "https://example.test"}))
        elif a[:2] == ["api", "graphql"]:
            q = next(x for x in a if x.startswith("query=")); v = dict(x.split("=", 1) for x in a[3:] if "=" in x)
            if "projectsV2(" in q:
                data = {"repository": {"projectsV2": {"nodes": [{"id": "P", "title": "Board", "closed": False, "field": {"id": "F", "options": [{"id": o, "name": o, "color": "GRAY", "description": ""} for o in ("Todo", "In Progress", "Needs decision", "Done")]}}]}}}
            elif "updateProjectV2ItemFieldValue" in q: world["status"][v["item"]] = v["option"]; note(f"board {v['item']} {v['option']}"); data = {}
            else:
                issue = lambda n: {"number": n, "title": f"KR-{n:03} Story", "state": "CLOSED" if str(n) in world["closed"] else "OPEN", "stateReason": None if str(n) not in world["closed"] else "NOT_PLANNED" if n == 2 else "COMPLETED"}
                nodes = [{**issue(n), "milestone": {"title": "Phase 1: Pages" if n in (1, 4, 7, 8, 9) else "Phase 0: Start"}, "blockedBy": {"nodes": [issue(8)] if n == 9 else []},
                          "projectItems": {"nodes": [{"id": f"I{n}", "project": {"id": "P"}, "fieldValueByName": {"name": world["status"].get(f"I{n}", "Todo")}}]}} for n in range(1, 11)]
                data = {"repository": {"issues": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": nodes}}}
            print(json.dumps({"data": data}))
        elif a[0] == "api": print(json.dumps({"protection": {"required_status_checks": {"contexts": ["lint", "test"]}}}))
        elif a[:2] == ["run", "view"]: print("the log of the failed job")
        elif a[:2] == ["pr", "list"] and opt("--state") == "merged":
            print(json.dumps([{"headRefName": p["head"], "isCrossRepository": False} for p in prs if p["state"] == "MERGED"]))
        elif a[:2] == ["pr", "list"]: print(json.dumps([{"number": p["n"], "url": f"https://example.test/{p['n']}"} for p in prs if p["head"] == opt("--head") and p["state"] == "OPEN"]))
        elif a[:2] == ["pr", "create"]:
            assert opt("--base") == "develop"; prs.append({"n": len(prs) + 1, "head": opt("--head"), "state": "OPEN", "body": Path(opt("--body-file")).read_text()})
        elif a[:2] == ["pr", "view"]:
            p = prs[int(a[2]) - 1]; sha = tip(p["head"])
            bad = "KR-002" in p["head"] and p.setdefault("failed", sha) == sha
            roll = [{"__typename": "CheckRun", "name": c, "status": "COMPLETED", "conclusion": "FAILURE" if bad and c == "test" else "SUCCESS", "detailsUrl": "https://x/runs/1/job/2"} for c in ("lint", "test")]
            print(json.dumps({"state": p["state"], "headRefOid": sha, "statusCheckRollup": roll}))
        elif a[:2] == ["pr", "merge"]:
            p = prs[int(a[2]) - 1]; assert opt("--match-head-commit") == tip(p["head"]) and p.get("failed") != tip(p["head"])
            subprocess.run(["git", "-C", origin, "merge-base", "--is-ancestor", "develop", p["head"]], check=True)
            subprocess.run(["git", "-C", origin, "update-ref", "refs/heads/develop", tip(p["head"])], check=True)
            p["state"] = "MERGED"; note(f"merged {p['head']}")
        else: sys.exit("unexpected gh " + " ".join(a))
        db.write_text(json.dumps(prs)); wf.write_text(json.dumps(world))
'''


def story(n, deps="none", owner="none"):
    return f"### KR-{n:03} Story {n}\n\n**As** a tester, **I want** a page.\n\n- Depends on: {deps}\n- Owner action needed: {owner}\n\n**Accepted when**\n1. The page exists.\n\n"


STORIES = ("# Phase 0\n\n" + story(1) + story(2) + story(3) + story(4, "KR-001, KR-010") + story(5, "KR-006", "OA-9: a machine") + story(6) + story(7, "KR-004") + story(8) + story(9))
TRIALS = "# Phase 3\n\n**Deferred** by the owner.\n\n" + story(10)


def events(*items):
    s = f.new_state()
    for t, (kind, data) in enumerate(items):
        f.step(s, {"seq": t, "t": t, "type": kind, **data})
    return s


def verdict(ok, lane="implementer", judge="verify"):
    return "verdict", {"judge": judge, "lane": lane, "approved": ok, "findings": [] if ok else [f.finding("no")]}


def plan(*tasks, subject="feat: add a thing"):
    return {"summary": "s", "commit_subject": subject, "question": "", "criteria": [],
            "tasks": [{"id": i, "title": i, "files": files, "instructions": "", "depends_on": deps} for i, files, deps in tasks]}


class Rules(unittest.TestCase):
    def test_two_rejections_in_a_row_move_up_one_model(self):
        seen = [f.rung(events(*[verdict(False)] * n), "implementer-repair") for n in range(9)]
        # opus corrects once, then sonnet has two tries again; the second rejection of work of opus needs a decision
        self.assertEqual([r["model"] for r in seen], ["haiku", "haiku", "sonnet", "sonnet", "opus", "sonnet", "sonnet", "opus", "sonnet"])
        self.assertEqual([r["exhausted"] for r in seen], [False] * 8 + [True])

    def test_failed_checks_do_not_move_implementers_to_opus(self):
        for judge in ("gate", "push gate", "CI"):
            seen = [f.rung(events(*[verdict(False, judge=judge)] * n), "implementer-repair") for n in range(7)]
            self.assertEqual([r["model"] for r in seen], ["haiku", "haiku"] + ["sonnet"] * 5)
            self.assertEqual([r["exhausted"] for r in seen], [False] * 6 + [True])
        s = events(*[verdict(False, judge="gate")] * 5, verdict(False), verdict(False, judge="gate"))
        self.assertEqual((f.rung(s, "implementer-repair")["exhausted"], f.rung(s, "implementer-repair")["model"]), (False, "sonnet"))
        f.step(s, {"t": 9, "seq": 9, "type": "verdict", **verdict(False)[1]})
        self.assertEqual(f.rung(s, "implementer-repair")["model"], "opus")  # the verifiers rejected work of sonnet twice

    def test_a_decision_gives_implementers_new_tries_on_sonnet(self):
        s = events(*[verdict(False)] * 8)
        f.step(s, {"t": 9, "type": "decision", "choice": "retry", "note": ""})
        r = f.rung(s, "implementer-repair")
        self.assertEqual((r["model"], r["exhausted"], r["top_fails"]), ("sonnet", False, 0))

    def test_an_approval_between_rejections_keeps_the_model(self):
        s = events(verdict(False), verdict(True), verdict(False))
        self.assertEqual(f.rung(s, "implementer-repair"), {"model": "haiku", "rejects": 1, "exhausted": False, "ci_fails": 0, "top_fails": 0})

    def test_planner_starts_on_the_highest_model_and_then_needs_a_decision(self):
        s = events(verdict(False, "planner"), verdict(False, "planner"))
        self.assertTrue(f.rung(s, "planner")["exhausted"])
        f.step(s, {"t": 9, "type": "decision", "choice": "retry", "note": "smaller"})
        self.assertEqual((f.rung(s, "planner")["exhausted"], s["notes"]), (False, ["smaller"]))

    def test_replan_hands_the_old_plan_and_its_findings_to_the_planner(self):
        old = plan(("a", ["x"], []))
        s = events(("plan", {"plan": old}), verdict(False, "planner"))
        found = s["findings"]
        self.assertTrue(found)
        f.step(s, {"t": 9, "type": "decision", "choice": "replan", "note": ""})
        self.assertEqual((s["plan"], s["findings"]), (old, found))

    def test_progress_names_the_phase_and_the_models_in_it(self):
        agent = lambda i, lane, model: ("agent.start", {"id": i, "lane": lane, "model": model, "label": "x", "pid": 1})
        s = events(("phase", {"name": "explore"}), agent("e", "explorer-1", "haiku"), ("agent.end", {"id": "e", "ok": True, "summary": ""}),
                   ("phase", {"name": "implement"}), agent("a", "implementer-1", "haiku"), ("agent.end", {"id": "a", "ok": True, "summary": ""}),
                   agent("b", "implementer-1", "opus"), agent("c", "implementer-2", "opus"))
        p = {x["name"]: (x["state"], x["models"]) for x in f.progress(s)}
        self.assertEqual(list(p), f.PHASES)
        self.assertEqual([p[k] for k in ("setup", "explore", "implement", "verify")], [("past", []), ("past", ["haiku"]), ("here", ["opus", "opus"]), ("next", [])])
        f.step(s, {"t": 9, "type": "paused", "until": 99, "reason": "limit"})
        self.assertEqual(f.progress(s)[f.PHASES.index("implement")]["state"], "paused")

    def test_findings_go_to_the_task_that_owns_the_file(self):
        p = plan(("a", ["x/"], []), ("b", ["y.go"], ["a"]))
        given = [f.finding("1", "a", "y.go:12"), f.finding("2", "", "/tree/x/z.go:3-9"), f.finding("3", "b", "new.md"), f.finding("4", "a", "new.md:4"),
                 f.finding("5", "a"), f.finding("6", "zzz", "other.md"), f.finding("7")]
        self.assertEqual([x["task"] for x in f.assign(given, p, "/tree")], ["b", "a", "b", "b", "a", "", ""])

    def test_only_the_rejected_task_moves_up(self):
        no = ("verdict", {"judge": "verify", "lane": "implementer", "approved": False, "findings": [f.finding("no", "a", "x")]})
        s = events(("plan", {"plan": plan(("a", ["x"], []), ("b", ["y"], []))}), no, no)
        self.assertEqual([f.rung(s, f"implementer-{i}")["model"] for i in ("a", "b", "repair")], ["sonnet", "haiku", "haiku"])

    def test_later_verifications_get_the_corrections_only(self):
        commit = lambda c: ("commit", {"by": "implementer", "sha": c * 40, "subject": "x"})
        p = ("plan", {"plan": plan(("a", ["x"], []))})
        s = events(p, commit("1"), verdict(False, judge="gate"), commit("2"))
        self.assertIsNone(s["checked"])  # nobody has read it yet
        s = events(p, commit("1"), verdict(False), commit("2"), verdict(False, judge="gate"), commit("3"))
        self.assertEqual((s["checked"], len(s["corrected"]), s["findings"]), ("1" * 40, 2, []))
        s = events(p, commit("1"), verdict(True), verdict(False, judge="CI"), commit("2"))
        self.assertEqual((s["checked"], len(s["corrected"]), s["verified"]), ("1" * 40, 1, False))
        s = events(p, commit("1"), verdict(False), p)
        self.assertEqual((s["checked"], s["corrected"]), (None, []))

    def test_corrections_run_together_and_the_repair_runs_last(self):
        order, state = [], events(("plan", {"plan": plan(("a", ["x"], []), ("b", ["y"], ["a"]), ("c", ["z"], ["b"]))}))
        state.update(built=["a", "b", "c"], findings=[f.finding("1", "a", "x"), f.finding("2", "c", "z"), f.finding("3")])
        class Stop(Exception):
            pass
        class Fake:
            def together(self, jobs):
                order.append([])
                for j in jobs:
                    j()
            def steady(self, role, lane, title, prompt, task):
                order[-1].append((task, prompt))
            def prompt(self, name, **v):
                return [x["problem"] for x in json.loads(v["findings"])]
            def git(self, *a):
                raise Stop
        fake = Fake()
        fake.state = state
        runner = next(c for c in vars(f).values() if isinstance(c, type) and hasattr(c, "do_implement"))
        with self.assertRaises(Stop):
            runner.do_implement(fake)
        self.assertEqual(order, [[("a", ["1"]), ("c", ["2"])], [("repair", ["3"])]])

    def test_task_ids_are_written_in_the_required_form(self):
        p = f.tidy_ids(plan(("T1", ["x"], []), ("Relay_List", ["y"], ["T1"])))
        self.assertEqual([(t["id"], t["depends_on"]) for t in p["tasks"]], [("t1", []), ("relay-list", ["t1"])])
        self.assertEqual(f.check_plan(p), [])
        self.assertTrue(f.check_plan(f.tidy_ids(plan(("A", ["x"], []), ("a", ["y"], [])))))  # two tasks with one id

    def test_a_protected_file_equal_to_the_base_is_no_change(self):
        with tempfile.TemporaryDirectory() as d:
            git = lambda *a, check=True: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *a], cwd=d, text=True, capture_output=True, check=check)

            def write(text, name="CLAUDE.md"):
                Path(d, name).write_text(text)
                git("add", "-A")
                git("commit", "-qm", text)
            git("init", "-q", "-b", "develop")
            Path(d, "dev").mkdir()
            Path(d, "dev/gate.env").write_text("COVER_MIN=80\n")
            write("old")
            git("branch", "ticket")
            write("new")  # another ticket was merged
            git("update-ref", "refs/remotes/origin/develop", "HEAD")
            git("checkout", "-q", "ticket")
            runner = next(c for c in vars(f).values() if isinstance(c, type) and hasattr(c, "do_gate"))
            r = runner.__new__(runner)
            seen = []
            r.state, r.tree, r.git = {"plan": plan(("a", ["x"], [])), "verified": False}, Path(d), git
            r.gate, r.emit, r.back_to_work = lambda: (True, ""), lambda *a, **k: None, lambda: "implement"
            r.judge = lambda judge, lane, findings: seen.append([x["file"] for x in findings])
            write("mine")
            self.assertEqual((r.do_gate(), seen), ("implement", [["CLAUDE.md"]]))
            write("new")
            self.assertEqual((r.do_gate(), len(seen)), ("verify", 1))
            write("facts", "AGENTS.md")  # the owner allows it without a word in the plan
            self.assertEqual((r.do_gate(), len(seen)), ("verify", 1))

    def test_same_log_gives_the_same_state(self):
        log = [("phase", {"name": "plan"}), verdict(False), ("phase", {"name": "review"}), ("done", {"outcome": "merged"})]
        self.assertEqual(json.dumps(events(*log)), json.dumps(events(*log)))
        self.assertEqual(events(*log)["phases"]["plan"], {"visits": 1, "seconds": 2, "since": None})

    def test_new_work_needs_a_new_verification(self):
        s = events(verdict(True))
        self.assertTrue(s["verified"])
        commit = {"sha": "a" * 40, "subject": "x"}
        self.assertTrue(f.step(s, {"t": 1, "type": "commit", "by": "factory", **commit})["verified"])
        self.assertFalse(f.step(s, {"t": 2, "type": "commit", "by": "implementer", **commit})["verified"])

    def test_plan_rules(self):
        self.assertEqual(f.check_plan(plan(("a", ["x/a.go"], []), ("b", ["x/b.go"], ["a"]))), [])
        bad = {"no task": plan(), "five tasks": plan(*[(f"t{i}", [f"f{i}"], []) for i in range(5)]),
               "shared file": plan(("a", ["x/"], []), ("b", ["x/b.go"], [])), "outside": plan(("a", ["../x"], [])), "absolute": plan(("a", ["/etc/x"], [])),
               "whole repository": plan(("a", ["**"], [])), "circle": plan(("a", ["x"], ["b"]), ("b", ["y"], ["a"])), "unknown": plan(("a", ["x"], ["z"])),
               "no files": plan(("a", [], [])), "subject": plan(("a", ["x"], []), subject="Add a thing"), "reserved id": plan(("repair", ["x"], []))}
        for name, p in bad.items():
            with self.subTest(name):
                self.assertTrue(f.check_plan(p))

    def test_waves(self):
        tasks = plan(("a", ["x"], []), ("b", ["y"], ["a"]), ("c", ["z"], []))["tasks"]
        self.assertEqual([[t["id"] for t in w] for w in f.waves(tasks, [])], [["a", "c"], ["b"]])
        self.assertEqual([[t["id"] for t in w] for w in f.waves(tasks, ["a"])], [["b", "c"]])

    def test_only_independent_tickets_start(self):
        s, done = f.without_deferred([f.parse(STORIES), f.parse(TRIALS)]), {"KR-006"}
        self.assertEqual(f.why_not("KR-001", s, done, {"KR-002", "KR-003"}), [])
        self.assertIn("depends on KR-001", f.why_not("KR-004", s, done, set()))
        self.assertTrue(any("linked" in w for w in f.why_not("KR-001", s, done, {"KR-007"})))  # through KR-004
        self.assertTrue(f.why_not("KR-006", s, done, set()))
        self.assertTrue(f.why_not("KR-099", s, done, set()))
        self.assertTrue(any("OA-9" in w for w in f.why_not("KR-005", s, done, set())))
        self.assertEqual(f.why_not("KR-005", s, done | {"OA-9"}, set()), [])

    def test_deferred_stories_hold_nothing(self):
        s = f.without_deferred([f.parse(STORIES), f.parse(TRIALS)])
        self.assertNotIn("KR-010", s)
        self.assertEqual((s["KR-004"]["deps"], s["KR-004"]["deferred"], s["KR-001"]["deferred"]), (["KR-001"], ["KR-010"], []))

    def test_survey_of_a_flow(self):
        s = f.without_deferred([f.parse(STORIES), f.parse(TRIALS)])
        scope, run = list(s), {"stage": "plan", "url": "u", "pr": "", "cost": 1, "why": ""}
        rows = f.survey(scope, s, {"KR-006"}, {"KR-001"}, {"KR-002": {**run, "state": "decision"}, "KR-001": {**run, "state": "merged"}})
        self.assertEqual({t: r["state"] for t, r in rows.items()}, {"KR-001": "manual", "KR-002": "decision", "KR-003": "ready", "KR-004": "blocked", "KR-005": "owner",
                                                                 "KR-006": "done", "KR-007": "blocked", "KR-008": "ready", "KR-009": "ready"})
        self.assertEqual(f.survey(scope, s, {"KR-006"}, {"KR-001"}, {}, build_ahead=True)["KR-004"]["state"], "ready")
        self.assertEqual(f.by_weight(["KR-003", "KR-004", "KR-001"], s), ["KR-001", "KR-004", "KR-003"])
        rounds, stuck = f.forecast(["KR-001", "KR-004", "KR-005", "KR-007"], s, {"KR-006"}, set())
        self.assertEqual((rounds, stuck), ([["KR-001"], ["KR-004"], ["KR-007"]], {"KR-005": "waits for OA-9"}))

    def test_every_phase_has_a_status_on_the_board(self):
        self.assertEqual(set(f.BOARD), set(f.PHASES))
        self.assertLessEqual(set(f.BOARD.values()) | {"Todo", "Needs decision", "Manual check", "Done"}, set(f.COLUMNS))
        sent, old = [], f.graphql
        f.graphql = lambda q, **v: sent.append(v["option"])
        try:
            for status in ("Verifying", "Done"):
                f.set_status({"project": "P", "field": "F", "item": "I", "options": {"In Progress": "a", "Done": "b"}}, status)
        finally:
            f.graphql = old
        self.assertEqual(sent, ["a", "b"])

    def test_all_agents_reach_the_web_and_implementers_curl(self):
        for tools in (f.READ_TOOLS, f.WRITE_TOOLS):
            self.assertIn("--chrome", tools)
            present, allowed = tools[tools.index("--tools") + 1].split(","), tools[tools.index("--allowedTools") + 1:]
            for t in ("WebFetch", "WebSearch"):
                self.assertIn(t, present)
                self.assertIn(t, allowed)
            self.assertIn("ToolSearch", present, "the Chrome tools are loaded with it")
            self.assertIn("mcp__claude-in-chrome__*", allowed)
            for source in f.GO_SOURCE:
                self.assertIn(source, allowed)
        no = f.WRITE_TOOLS.index("--disallowedTools")
        for command in ("curl", "rtk curl", "golangci-lint", "sh dev/golangci-lint.sh", "rtk bypass go", "rtk git -C * status"):
            self.assertIn(f"Bash({command} *)", f.WRITE_TOOLS[:no])
        for command in ("git push", "git * push", "rtk git * commit", "gh"):
            self.assertIn(f"Bash({command} *)", f.WRITE_TOOLS[no:])
        self.assertNotIn("Bash", f.READ_TOOLS[f.READ_TOOLS.index("--tools") + 1].split(","))

    def test_checks_of_a_branch_behind_the_base_are_not_awaited(self):
        runner = next(c for c in vars(f).values() if isinstance(c, type) and hasattr(c, "do_checks"))
        r = runner.__new__(runner)
        r.state, r.config = {"pr": {"number": 1}}, {"checks": ["lint"]}
        r.head, r.behind, r.finish = lambda: "a", lambda: True, lambda sha: f"finished {sha}"
        pr = {"state": "OPEN", "headRefOid": "a", "statusCheckRollup": []}
        old = f.online
        f.online = lambda *a: subprocess.CompletedProcess(a, 0, json.dumps(pr), "")
        try:
            self.assertEqual(r.do_checks(), "publish")
            pr["state"] = "MERGED"  # the base holds the merge itself then
            self.assertEqual(r.do_checks(), "finished a")
        finally:
            f.online = old

    def test_a_failed_check_is_corrected_with_its_log(self):
        r = f.Runner.__new__(f.Runner)
        r.state, r.config, r.head, r.behind, r.emit, judged = {"pr": {"number": 1}}, {"checks": ["test"]}, lambda: "a", lambda: False, lambda *a, **k: 0, []
        r.judge = lambda *a: judged.append(a[2][0]["problem"])
        check = lambda name, status, end: {"__typename": "CheckRun", "name": name, "status": status, "conclusion": end, "detailsUrl": "https://x/runs/1/job/2"}
        rolls = [[check("test", "COMPLETED", "FAILURE"), check("lint", last, end)] for last, end in (("IN_PROGRESS", ""), ("COMPLETED", "CANCELLED"))]
        online = lambda *a: subprocess.CompletedProcess(a, 0, json.dumps({"state": "OPEN", "headRefOid": "a", "statusCheckRollup": rolls.pop(0)}), "")
        logs = ["", "test\tRun make\t2026-12-29T22:13:47.1Z --- FAIL: TestX\n"]

        def sh(*a, **kw):
            self.assertEqual(rolls, [], "GitHub gives no log while another check runs")
            return subprocess.CompletedProcess(a, 0, logs.pop(0) if logs else "", "")

        with unittest.mock.patch.multiple(f, online=online, sh=sh, POLL=0):
            self.assertEqual(r.do_checks(), "implement")
            self.assertTrue(judged[0].endswith("log:\n--- FAIL: TestX"), judged)
            with self.assertRaises(f.Blocked):
                r.ci_log(check("test", "COMPLETED", "FAILURE"))

    def test_a_ticket_keeps_its_turn_until_it_is_merged_or_needs_a_decision(self):
        class Fake(f.Runner):
            def __init__(self):
                self.state, self.merge_turn, self.tree, self.said, self.behind_base = {"ticket": "KR-001", "branch": "b", "pr": {"number": 1}}, None, home, [], 1

            def emit(self, kind, **e):
                self.said.append(e.get("text", kind))

            def git(self, *a, **kw):
                return subprocess.CompletedProcess(a, self.behind_base if a[0] == "merge-base" else 0, "AGENTS.md\n" if "--diff-filter=U" in a else "", "")

            def long(self, *a):
                return False, "pre-push: gate failed"

            def judge(self, *a):
                pass

        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.object(f, "HOME", Path(d)), unittest.mock.patch.object(f, "fetch"):
            home = Path(d)
            t, free = Fake(), lambda: bool((lock := f.try_lock(home / "merge.lock")) and (lock.close() or True))
            self.assertEqual((t.do_publish(), free()), ("implement", False), "a conflict")
            self.assertEqual((home / "merge.lock").read_text(), "KR-001")
            t.behind_base = 0
            self.assertEqual((t.do_publish(), free()), ("implement", False), "a failed gate")
            self.assertEqual(sum("turn to merge" in x for x in t.said), 1)
            t.end_turn()
            self.assertTrue(free())

    def test_agents_start_through_rtk_where_it_is_installed(self):
        old = f.shutil.which
        try:
            f.shutil.which = lambda name: f"/bin/{name}"
            self.assertEqual(f.claude(), ["rtk", "claude"])
            f.shutil.which = lambda name: None if name == "rtk" else f"/bin/{name}"
            self.assertEqual(f.claude(), ["claude"])
        finally:
            f.shutil.which = old

    def test_herdr_comes_before_tmux(self):
        tmux = {"TMUX": "/tmp/t,1,0", "TMUX_PANE": "%3"}
        self.assertEqual(f.find_channel({**tmux, "HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1"})["via"], "herdr")
        self.assertEqual(f.find_channel(tmux), {"via": "tmux", "pane": "%3", "bin": "tmux"})
        self.assertEqual(f.find_channel({})["via"], "none")

    def test_tmux_gets_the_text_and_then_enter(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d, "tmux")
            fake.write_text(f'#!/bin/sh\n[ "$1" = capture-pane ] && cat {d}/screen && exit\nprintf "%s|" "$@" >>{d}/log; echo >>{d}/log\n')
            fake.chmod(0o755)
            Path(d, "screen").write_text("Red or blue?\n1. Red\nEnter to select, Esc to cancel\n")
            self.assertEqual(f.send_nudge({"via": "tmux", "pane": "%3", "bin": str(fake)}, "say"), (False, "the pane shows a question"))
            self.assertFalse(Path(d, "log").exists(), "nothing may be typed into a question")
            Path(d, "screen").write_text("> \n")
            self.assertTrue(f.send_nudge({"via": "tmux", "pane": "%3", "bin": str(fake)}, "say; hello;")[0])
            self.assertEqual(Path(d, "log").read_text(), "send-keys|-t|%3|-l|--|say; hello|\nsend-keys|-t|%3|Enter|\n")

    def test_cut_off_last_line_is_ignored(self):
        with tempfile.NamedTemporaryFile() as t:
            t.write(b'{"a": 1}\n{"a": ')
            t.flush()
            self.assertEqual(f.read_events(Path(t.name)), ([{"a": 1}], 9))


class DiskSpace(unittest.TestCase):
    def test_only_unused_cache_files_are_deleted_and_only_when_space_is_low(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.dict(os.environ, {"GOCACHE": d}), unittest.mock.patch.object(f, "HOME", Path(d) / "home"):
            sub, old = Path(d) / "ab", time.time() - f.CACHE_AGE - 60
            sub.mkdir()
            (Path(d) / "home").mkdir()
            unused, program, used, foreign = sub / f"{'a' * 64}-d", sub / f"{'b' * 64}-d", sub / f"{'c' * 64}-a", sub / "notes.txt"
            program.mkdir()
            (program / "tool").write_text("x")
            for p in (unused, used, foreign):
                p.write_text("x")
            for p in (unused, program, foreign):
                os.utime(p, (old, old))
            with unittest.mock.patch.object(f, "ROOM", 0):
                self.assertTrue(f.make_room())
            self.assertTrue(unused.exists(), "enough space: nothing is deleted")
            with unittest.mock.patch.object(f, "ROOM", 1e30):
                self.assertFalse(f.make_room())
            self.assertEqual([p.exists() for p in (unused, program, used, foreign)], [False, False, True, True])


class RemoteBranch(unittest.TestCase):
    def delete(self, branch, tip):
        r, calls = f.Runner.__new__(f.Runner), []
        r.state, r.emit = {"branch": branch}, lambda *a, **k: None
        old, f.sh = f.sh, lambda *cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, tip, "")
        try:
            r.delete_remote_branch("a" * 40)
        finally:
            f.sh = old
        return [c for c in calls if "DELETE" in c]

    def test_only_the_merged_factory_branch_is_deleted(self):
        self.assertEqual(len(self.delete("factory/KR-001-r2", "a" * 40 + "\tx")), 1)
        self.assertEqual(self.delete("factory/KR-001", ""), [])  # already gone
        for branch, tip in (("develop", "a" * 40), ("main", "a" * 40), ("factory/KR-001", "b" * 40)):
            with self.subTest(branch), self.assertRaises(ValueError):
                self.delete(branch, tip)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.w = Path(tempfile.mkdtemp(prefix="factory-test-"))
        repo, bin = self.w / "repo", self.w / "bin"
        bin.mkdir()
        for name in ("claude", "gh", "herdr", "rtk"):
            (bin / name).write_text(FAKE % {"python": sys.executable})
            (bin / name).chmod(0o755)
        for path, text in {"AGENTS.md": "rules\n", "CLAUDE.md": "@AGENTS.md\n", "CHANGELOG.md": "# Changelog\n\n", "doc/stories/phase-0.md": STORIES, "doc/stories/phase-3.md": TRIALS,
                           "Makefile": "ci:\n\t@ls doc/*.md 2>/dev/null; echo checked\nfmt:\n\t@true\n", "dev/gate.env": "COVER_MIN=80\n",
                           "dev/gates.sh": "echo 'gate: passed'\n", ".github/workflows/ci.yml": "name: CI\n"}.items():
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text(text)
        shutil.copytree(HERE.parents[2] / "dev/githooks", repo / "dev/githooks")
        (repo / "dev/githooks/pre-commit").write_text("#!/bin/sh\n")
        self.repo = repo
        for args in (["init", "-q", "-b", "develop"], ["config", "user.name", "Test"], ["config", "user.email", "test@example.test"],
                     ["add", "-A"], ["commit", "-qm", "docs: start"], ["clone", "-q", "--bare", str(repo), str(self.w / "origin.git")],
                     ["remote", "add", "origin", str(self.w / "origin.git")], ["fetch", "-q"], ["config", "core.hooksPath", "dev/githooks"]):
            subprocess.run(["git", *args], cwd=repo, check=True)
        port = str(20000 + os.getpid() % 20000)
        self.env = {**os.environ, "PATH": f"{bin}:{os.environ['PATH']}", "FAKE_WORLD": str(self.w), "FACTORY_REPO": str(repo), "FACTORY_HOME": str(self.w / "home"),
                    "FACTORY_POLL": "0.2", "FACTORY_LINGER": "4", "FACTORY_ROOM": "0", "FACTORY_PORT": port, "HERDR_ENV": "1", "HERDR_PANE_ID": "w1:p1", "HERDR_BIN_PATH": str(bin / "herdr"), "CLAUDECODE": "1"}

    def tearDown(self):
        self.cli("flow", "stop", "--all")
        for t in ("KR-001", "KR-002", "KR-003"):
            self.cli("stop", t)
        time.sleep(0.3)
        shutil.rmtree(self.w, ignore_errors=True)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(HERE / "factory.py"), *args], env=self.env, text=True, capture_output=True, timeout=60)

    def state(self, run):
        s = f.new_state()
        for e in f.read_events(self.w / "home/runs" / run / "events.jsonl")[0]:
            f.step(s, e)
        return s

    def until(self, what, seconds=40):
        end = time.time() + seconds
        while time.time() < end:
            if got := what():
                return got
            time.sleep(0.1)
        self.fail("timed out; " + "\n".join(p.read_text() for p in self.w.glob("home/runs/*/error.txt")) + self.cli("status").stdout)

    def test_two_tickets_from_start_to_merge(self):
        r = self.cli("start", "KR-001", "KR-004", "--no-browser")
        self.assertIn("KR-004: depends on KR-001", r.stderr)
        self.assertFalse((self.w / "home/runs").exists(), "a refused batch must start nothing")
        r = self.cli("start", "KR-001", "KR-002", "--no-browser")
        self.assertEqual(r.returncode, 0, r.stderr)
        urls = [line.split(": ", 1)[1] for line in r.stdout.splitlines()]
        self.assertEqual(len(set(urls)), 2, "each ticket has its own port")

        self.until(lambda: self.state("KR-002")["waiting"])
        self.assertEqual(self.state("KR-002")["waiting"]["reason"], "The planner asks: Which colour?")
        page = urllib.request.urlopen(urls[1]).read().decode()
        self.assertNotIn("__TOKEN__", page)
        for headers in ({}, {"X-Factory-Token": page.split('TOKEN = "')[1].split('"')[0], "Host": "evil.test"}):
            with self.assertRaises(urllib.error.HTTPError) as refused:
                urllib.request.urlopen(urllib.request.Request(urls[1] + "api/decision", b'{"choice": "abort"}', headers))
            refused.exception.close()
        self.assertEqual(self.cli("decide", "KR-002", "retry", "--note", "blue it is").returncode, 0)

        self.until(lambda: self.state("KR-001")["outcome"] and self.state("KR-002")["outcome"])
        one, two = self.state("KR-001"), self.state("KR-002")
        self.assertEqual((one["outcome"], two["outcome"]), ("merged", "merged"))
        self.assertEqual(one["ladder"]["implementer-one"]["model"], "sonnet")  # its verifiers rejected twice
        self.assertNotIn("implementer-two", {k for k, r in one["ladder"].items() if r["model"] != "haiku"})  # nobody rejected its work
        self.assertIn(("CI", False), [(v["judge"], v["approved"]) for v in two["verdicts"]])

        turns = []  # nobody else gets the turn between a ticket's first turn and its merge, although a check of KR-002 failed on GitHub
        for run in ("KR-001", "KR-002"):
            log = f.read_events(self.w / "home/runs" / run / "events.jsonl")[0]
            starts = [e["t"] for e in log if "turn to merge" in e.get("text", "")]
            self.assertEqual(len(starts), 1)
            turns.append((starts[0], next(e["t"] for e in log if e.get("text") == "All checks passed; merging")))
        self.assertLess(min(turns)[1], max(turns)[0])

        show = lambda path: subprocess.run(["git", "show", f"develop:{path}"], cwd=self.w / "origin.git", text=True, capture_output=True).stdout
        self.assertIn("KR-001 by sonnet", show("doc/kr-001.md"))
        self.assertIn("KR-002", show("doc/kr-002.md"))
        self.assertEqual(sorted(show("CHANGELOG.md").splitlines()[2:]), ["- KR-001", "- KR-002"])  # both sides of the conflict
        self.assertEqual(list((self.w / "home/trees").iterdir()), [])
        calls = (self.w / "calls.log").read_text()
        self.assertIn("closed issue 1\n", calls)
        self.assertEqual((calls.count("KR-001 whole change"), calls.count("KR-002 whole change")), (2, 2))  # once, by two verifiers
        self.assertGreaterEqual(calls.count("KR-001 corrections"), 4)
        self.assertGreaterEqual(calls.count("KR-002 corrections"), 2)  # after the check that failed on GitHub
        self.assertNotIn("closed issue 2", calls)  # it was closed already
        heads = subprocess.run(["git", "branch", "--format=%(refname:short)"], cwd=self.w / "origin.git", text=True, capture_output=True).stdout
        self.assertEqual(heads.split(), ["develop"])
        for expected in ("KR-001 explorer haiku", "KR-001 planner opus", "KR-001 reviewer opus", "KR-001 implementer haiku", "KR-001 verifier sonnet"):
            self.assertIn(expected, calls)
        nudges = self.until(lambda: (n := (self.w / "nudges.log").read_text()).count("MERGED") == 2 and n)
        self.assertIn("DECISION NEEDED", nudges)
        self.assertTrue(all(json.loads(line)[:3] == ["agent", "prompt", "w1:p1"] for line in nudges.splitlines()))
        self.assertIn("already complete", self.cli("start", "KR-001").stderr)

    def flow(self):
        s = f.new_flow()
        for e in f.read_events(self.w / "home/flows/flow-1/events.jsonl")[0]:
            f.flow_step(s, e)
        return s

    def test_a_full_disk_starts_nothing_until_there_is_room(self):
        self.env.update(FACTORY_ROOM="1e15", GOCACHE=str(self.w / "gocache"))
        self.assertEqual(self.cli("flow", "start", "phase-1", "--no-browser").returncode, 0)
        self.until(lambda: "DISK ALMOST FULL" in ((self.w / "nudges.log").read_text() if (self.w / "nudges.log").exists() else ""))
        self.until(lambda: self.flow()["rows"])
        self.assertIn("Less than", self.flow()["note"])
        self.assertEqual(self.flow()["launches"], {})
        self.assertEqual(self.cli("start", "KR-001", "--no-browser").returncode, 0)  # a single ticket waits too
        self.until(lambda: any("Less than" in x["text"] for x in self.state("KR-001")["log"]))
        self.assertEqual(self.state("KR-001")["agents"], {})
        self.cli("flow", "stop", "--all")
        self.assertEqual(self.cli("stop", "KR-001").returncode, 0)  # not part of the flow
        self.env["FACTORY_ROOM"] = "0"
        self.assertEqual(self.cli("flow", "start", "--no-browser").returncode, 0)
        self.until(lambda: self.state("KR-001")["agents"])

    def test_a_flow_runs_a_phase_to_its_end(self):
        self.assertIn("KR-001, KR-008", self.cli("flow", "plan", "phase-1").stdout)
        self.assertIn("neither a phase", self.cli("flow", "start", "KR-010").stderr)
        r = self.cli("flow", "start", "phase-1", "--no-browser")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("is running", self.cli("flow", "start", "phase-1", "--no-browser").stderr)
        page = urllib.request.urlopen(r.stdout.split(": ", 1)[1].strip()).read().decode()
        self.assertNotRegex(page, "__(TOKEN|CSS|JS)__")
        self.until(lambda: self.flow()["rows"].get("KR-004", {}).get("state") == "running")
        self.assertEqual(self.cli("flow", "stop").returncode, 0)  # the running tickets go on
        self.until(lambda: "stopped" in self.cli("flow", "status").stdout.splitlines()[0])
        self.assertEqual(self.cli("flow", "start", "--no-browser").returncode, 0)

        paused = lambda: any(e["type"] == "paused" and e["until"] > time.time() + 60 for e in f.read_events(self.w / "home/runs/KR-004/events.jsonl")[0])
        self.until(paused)
        self.assertEqual(self.cli("wake").returncode, 0)  # that limit would last an hour

        s = self.until(lambda: (x := self.flow())["stall"] and x)
        self.assertEqual({t: r["state"] for t, r in s["rows"].items()}, {"KR-001": "done", "KR-004": "done", "KR-007": "done", "KR-008": "manual", "KR-009": "blocked"})
        nudges = self.until(lambda: (n := (self.w / "nudges.log").read_text()).count("NOTHING CAN START") and n)
        self.assertEqual(nudges.count("MERGED"), 1, nudges)
        calls = (self.w / "calls.log").read_text()
        self.assertIn("comment on 8:", calls)
        self.assertNotIn("Mac, @someone", calls)
        self.assertNotIn("closed issue 8", calls)
        self.assertLess(calls.index("board I1 In Progress"), calls.index("board I1 Done"))
        self.assertTrue(any(e["type"] == "paused" for e in f.read_events(self.w / "home/runs/KR-004/events.jsonl")[0]))

        self.assertEqual(subprocess.run([str(self.w / "bin/gh"), "issue", "close", "8", "--reason", "completed"], env=self.env).returncode, 0)
        s = self.until(lambda: (x := self.flow())["outcome"] and x)
        self.assertEqual({r["state"] for r in s["rows"].values()}, {"done"})
        nudges = self.until(lambda: "FINISHED" in (n := (self.w / "nudges.log").read_text()) and n)
        self.assertIn("PHASE COMPLETE: Phase 1: Pages, 5 tickets", nudges)

    def test_stop_ends_a_push_and_its_gate(self):
        gates = self.w / "repo/dev/gates.sh"
        gates.write_text(f"echo $$ >{self.w}/gate.pid\npwd >{self.w}/gate.dir\n[ -e {self.w}/go ] || sleep 60\necho 'gate: passed'\n")
        (self.w / "go").touch()
        for args in (["commit", "-qam", "test: slow gate"], ["push", "-q", "origin", "develop"]):
            subprocess.run(["git", *args], cwd=self.repo, check=True)
        (self.w / "go").unlink()
        (self.w / "gate.dir").unlink()
        self.assertEqual(self.cli("start", "KR-001", "--no-browser").returncode, 0)
        self.until(lambda: (self.w / "gate.dir").exists() and (self.w / "gate.dir").read_text())
        pid, tree = int((self.w / "gate.pid").read_text()), Path((self.w / "gate.dir").read_text().strip())
        self.assertTrue(tree.exists())
        self.assertIn("stopped", self.cli("stop", "KR-001").stdout)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse(tree.exists(), "the hook removes its worktree")
        (self.w / "go").touch()
        self.assertEqual(self.cli("start", "KR-001", "--no-browser").returncode, 0)
        self.until(lambda: self.state("KR-001")["outcome"] == "merged")

    def test_stop_and_resume(self):
        hook = self.w / "origin.git/hooks/pre-receive"  # the server refuses the first push for a reason of its own
        hook.write_text(f'#!/bin/sh\n[ -e {self.w}/refused ] && exit 0\ntouch {self.w}/refused\necho "fatal error in commit_refs_rules"\nexit 1\n')
        hook.chmod(0o755)
        self.assertEqual(self.cli("start", "KR-003", "--no-browser").returncode, 0)
        self.until(lambda: any(a["role"] == "implementer" for a in self.state("KR-003")["agents"].values()))
        self.assertIn("is running already", self.cli("start", "KR-003", "--no-browser").stderr)
        self.assertEqual(self.cli("stop", "KR-003").returncode, 0)
        self.until(lambda: "stopped" in self.cli("status").stdout)
        self.assertEqual(self.cli("start", "KR-003", "--no-browser").returncode, 0)
        s = self.until(lambda: (x := self.state("KR-003"))["outcome"] and x)
        self.assertEqual((s["outcome"], sum(a["role"] == "planner" for a in s["agents"].values())), ("merged", 1))
        self.assertEqual([a["state"] for a in s["agents"].values() if a["role"] == "implementer"], ["lost", "done", "done"])
        self.assertTrue((self.w / "refused").exists())


if __name__ == "__main__":
    unittest.main()
