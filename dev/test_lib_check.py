#!/usr/bin/env python3
"""Tests dev/lib-check.sh on small temporary modules, so that the check itself is proven.

Each case builds example.com/lib in a temporary directory. Fake dependencies are nested
modules under lib/fake/, wired with replace, so nothing is downloaded. A forbidden case
must fail and name the offending path in stderr; the allowed case must pass on every target.
Run: python3 dev/test_lib_check.py
"""
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "dev", "lib-check.sh")
TSNET = {"tsnet/tsnet.go": "package tsnet\n"}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class Lib:
    """The module example.com/lib under tmp, with the packages peer and replica."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.dir = os.path.join(tmp, "lib")
        self.requires = []
        self.replaces = []
        self.file("peer/peer.go", "package peer\n")
        self.file("replica/replica.go", "package replica\n")

    def file(self, rel, text):
        write(os.path.join(self.dir, rel), text)

    def fake(self, module, version, files):
        """A dependency: a nested module with its own go.mod, required and replaced."""
        rel = "fake/%d" % len(self.requires)
        write(os.path.join(self.dir, rel, "go.mod"), "module %s\n\ngo 1.21\n" % module)
        for name, text in files.items():
            write(os.path.join(self.dir, rel, name), text)
        self.requires.append("\t%s %s" % (module, version))
        self.replaces.append("replace %s => ./%s" % (module, rel))

    def run(self):
        text = "module example.com/lib\n\ngo 1.21\n"
        if self.requires:
            text += "\nrequire (\n" + "\n".join(self.requires) + "\n)\n\n"
            text += "\n".join(self.replaces) + "\n"
        write(os.path.join(self.dir, "go.mod"), text)
        env = dict(os.environ, GOWORK="off", GOPROXY="off", GOFLAGS="-mod=mod")
        return subprocess.run(["sh", SCRIPT, "lib"], cwd=self.tmp, env=env,
                              capture_output=True, text=True)


class LibCheckTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def lib(self):
        return Lib(self.tmp)

    def assertFails(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stderr, result.stdout + result.stderr)

    def test_passes_when_only_peer_imports_tailscale(self):
        lib = self.lib()
        lib.fake("tailscale.com", "v0.0.0", TSNET)
        lib.file("peer/peer.go", 'package peer\n\nimport _ "tailscale.com/tsnet"\n')
        lib.file("replica/replica.go", 'package replica\n\nimport _ "example.com/lib/peer"\n')
        result = lib.run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lib: windows/arm64 without C", result.stdout)

    def test_fails_when_replica_imports_tailscale(self):
        lib = self.lib()
        lib.fake("tailscale.com", "v0.0.0", TSNET)
        lib.file("replica/replica.go", 'package replica\n\nimport _ "tailscale.com/tsnet"\n')
        self.assertFails(lib.run(), "example.com/lib/replica imports tailscale.com/tsnet")

    def test_fails_when_only_a_test_of_replica_imports_tailscale(self):
        lib = self.lib()
        lib.fake("tailscale.com", "v0.0.0", TSNET)
        lib.file("replica/replica_test.go", 'package replica\n\nimport _ "tailscale.com/tsnet"\n')
        self.assertFails(lib.run(), "example.com/lib/replica imports tailscale.com/tsnet")

    def test_fails_when_only_a_windows_file_of_replica_imports_tailscale(self):
        lib = self.lib()
        lib.fake("tailscale.com", "v0.0.0", TSNET)
        lib.file("replica/x_windows.go", 'package replica\n\nimport _ "tailscale.com/tsnet"\n')
        self.assertFails(lib.run(), "example.com/lib/replica imports tailscale.com/tsnet")

    def test_fails_when_peer_imports_wails(self):
        lib = self.lib()
        lib.fake("github.com/wailsapp/wails/v3", "v3.0.0", {"wails.go": "package wails\n"})
        lib.file("peer/peer.go", 'package peer\n\nimport _ "github.com/wailsapp/wails/v3"\n')
        self.assertFails(lib.run(), "depends on github.com/wailsapp/wails/v3")

    def test_fails_when_peer_imports_esync(self):
        lib = self.lib()
        lib.fake("github.com/thanosa75/esync", "v0.0.0", {"esync.go": "package esync\n"})
        lib.file("peer/peer.go", 'package peer\n\nimport _ "github.com/thanosa75/esync"\n')
        self.assertFails(lib.run(), "depends on github.com/thanosa75/esync")

    def test_fails_when_peer_imports_database_sql(self):
        lib = self.lib()
        lib.file("peer/peer.go", 'package peer\n\nimport _ "database/sql"\n')
        self.assertFails(lib.run(), "depends on database/sql")

    def test_fails_when_a_dependency_of_peer_imports_database_sql(self):
        lib = self.lib()
        lib.fake("example.com/dep", "v0.0.0",
                 {"dep.go": 'package dep\n\nimport _ "database/sql"\n'})
        lib.file("peer/peer.go", 'package peer\n\nimport _ "example.com/dep"\n')
        self.assertFails(lib.run(), "depends on database/sql")

    def test_fails_when_a_windows_file_of_peer_does_not_compile(self):
        lib = self.lib()
        lib.file("peer/win_windows.go", 'package peer\n\nvar broken int = "not an int"\n')
        result = lib.run()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("win_windows.go", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
