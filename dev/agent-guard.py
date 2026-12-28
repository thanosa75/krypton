#!/usr/bin/env python3
"""Claude Code PreToolUse hook: refuse Bash commands that bypass the git hooks."""
import json
import re
import sys

cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
bypass = [
    r"\bgit\b[^;&|]*\b(push|commit|merge)\b[^;&|]*--no-verify",
    r"\bgit\b[^;&|]*\bcommit\b[^;&|\"']*\s-[a-zA-Z]*n[a-zA-Z]*\b",
    r"\bgit\b[^;&|]*core\.hooksPath[ =]+(?!dev/githooks(\s|$))[^\s;&|]",
    r"\bgit\b[^;&|]*--unset\S*\s+core\.hooksPath",
]
if any(re.search(p, cmd) for p in bypass):
    print("Blocked: this bypasses the repository's git hooks. Fix the failing gate instead.", file=sys.stderr)
    sys.exit(2)
