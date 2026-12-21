"""The fix/undo scripts and the command line."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hardencheck import checks as C, fixes, gather
from hardencheck.cli import main
from tests.snap import hardened


def weak():
    """A PC with something to fix in nearly every check, including names that need quoting."""
    s = hardened()
    s["reg"].update({C.R["llmnr"]: None, C.R["lmcompat"]: 2, C.R["wdigest"]: 1, C.R["hide_ext"]: 1, C.R["sblog"]: None,
                     C.R["cmdline"]: None, C.R["wsh"]: None, C.R["runasppl"]: None, C.R["rdp_deny"]: 0,
                     C.R["smartscreen"]: "Off", C.R["startopts"]: " TESTSIGNING"})
    s["ps"]["mppref"].update(pua=0, asr=[], cfa=0, excl_path=["C:\\"])
    s["ps"]["smbc"].update(signing=False, guest=True)
    s["ps"]["services"][0].update(status="Running", start="Automatic")
    s["ps"]["wlan"].append({"name": "Joe's \"Free\" WiFi", "auth": "open", "mode": "auto"})
    s["ps"]["adapters"][0]["netbios"] = 0
    s["ps"]["users"][0]["enabled"] = True
    return s


APP = r"C:\Users\Public\AppData\tool.exe"
# Names a local user, a nearby hotspot or malware can choose. Each tries to leave its literal and run Invoke-Pwned.
HOSTILE = ["cafe$(Invoke-Pwned)", "cafe`\"; Invoke-Pwned; \"", "a\u2019; Invoke-Pwned; \u2019", "b\u2018; Invoke-Pwned; \u201b",
           "c\nInvoke-Pwned\n", "d\rInvoke-Pwned", "e\u202e; Invoke-Pwned", "f'; Invoke-Pwned; '"]


def hostile():
    s = weak()
    s["ps"]["wlan"] += [{"name": n, "auth": "open", "mode": "auto"} for n in HOSTILE]
    s["ps"]["mppref"]["excl_path"] = ["C:\\Users\\Public\\" + n for n in HOSTILE]
    s["ps"]["fwrules"] += [{"id": n, "rule": f"v2.10|Action=Allow|Active=TRUE|Dir=In|App={APP}|Name=x|"} for n in HOSTILE]
    s["reg"][C.R["smartscreen"]] = HOSTILE[2]
    s["reg"][C.R["smartscreen_policy"]] = 0
    s["ps"]["fw"][0].update(enabled="False", inbound=HOSTILE[5])
    return s


def powershell(code):
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True,
                          text=True, encoding="utf-8")


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Scripts(unittest.TestCase):
    def test_safe_level_leaves_caution_fixes_out(self):
        results = C.evaluate(weak())
        safe, caution = fixes.chosen(results, "safe"), fixes.chosen(results, "caution")
        self.assertTrue(all(c.fix.risk == "safe" for c in safe))
        self.assertGreater(len(caution), len(safe))
        apply, _ = fixes.scripts(results, "safe")
        self.assertNotIn("bcdedit", apply)
        self.assertNotIn("Disable-LocalUser", apply)

    def test_shape(self):
        apply, undo = fixes.scripts(C.evaluate(weak()), "caution")
        for text in (apply, undo):
            self.assertTrue(text.startswith("# harden-check"))
            self.assertIn("#Requires -RunAsAdministrator", text)
        steps = [l for l in apply.splitlines() if l.startswith("Step ")]
        undos = [l for l in undo.splitlines() if l.startswith("Step ")]
        self.assertEqual(len(steps), len(fixes.chosen(C.evaluate(weak()), "caution")))
        self.assertEqual(undos, list(reversed(steps)))                   # undo runs in reverse order
        self.assertIn("Restart Windows", apply)

    def test_written_files(self):
        d = Path(tempfile.mkdtemp())
        try:
            a, u, n = fixes.write(C.evaluate(weak()), d / "harden.ps1", "caution")
            self.assertEqual(u.name, "harden-undo.ps1")
            raw = a.read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
        finally:
            shutil.rmtree(d)

    @unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
    def test_powershell_parses_both_scripts(self):
        d = Path(tempfile.mkdtemp())
        try:
            a, u, _ = fixes.write(C.evaluate(weak()), d / "harden.ps1", "caution")
            # paths go inside the command as literals: extra -Command arguments would be run as commands
            files = ", ".join("'" + str(f).replace("'", "''") + "'" for f in (a, u))
            code = (f"foreach ($f in @({files})) {{ $e = $null; [Management.Automation.Language.Parser]::ParseFile($f, "
                    "[ref]$null, [ref]$e) | Out-Null; foreach ($x in $e) { \"$f`:$($x.Extent.StartLineNumber): $($x.Message)\" } }; "
                    "'parsed'")
            p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True, text=True)
            self.assertEqual(p.stdout.strip(), "parsed")
        finally:
            shutil.rmtree(d)


class HostileNames(unittest.TestCase):
    def test_every_quote_powershell_ends_a_string_on_is_doubled(self):
        self.assertEqual(C.q("a'b\u2018c\u2019d\u201ae\u201bf"), "'a''b\u2018\u2018c\u2019\u2019d\u201a\u201ae\u201b\u201bf'")

    def test_line_breaks_and_bidi_controls_become_char_codes(self):
        self.assertEqual(C.q("a\nb\u202e"), "('' + 'a' + [char]0x000a + 'b' + [char]0x202e)")

    def test_lone_surrogate_is_written_as_a_char_code(self):
        s = weak()
        s["ps"]["wlan"].append({"name": "cafe\udc00", "auth": "open", "mode": "auto"})
        d = Path(tempfile.mkdtemp())
        try:
            a, _, _ = fixes.write(C.evaluate(s), d / "harden.ps1", "caution")
            self.assertIn("'name=cafe' + [char]0xdc00", a.read_text(encoding="utf-8-sig"))
        finally:
            shutil.rmtree(d)

    def test_names_stay_inside_the_comment_listing(self):
        results = C.evaluate(hostile())
        for text in fixes.scripts(results, "caution"):
            self.assertNotIn("\r", text)
            self.assertNotIn("\u202e", text)
            self.assertEqual(sum(l.startswith("#   [") for l in text.splitlines()), len(fixes.chosen(results, "caution")))

    @unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
    def test_powershell_reads_each_literal_back_as_the_name(self):
        values = HOSTILE + ["", "plain", "\u0645\u0642\u0647\u0649", "\x1b]0;title\x07", "x\u2028y\x85z", "lone\ud800"]
        literals = ", ".join(C.q(C.q(v)) for v in values)
        # tokens only: string literals and [char] codes, put together in Python; nothing is evaluated
        p = powershell(f"[Console]::OutputEncoding = [Text.Encoding]::UTF8; $i = 0; foreach ($s in @({literals})) {{ "
                       "$t = $null; $e = $null; [Management.Automation.Language.Parser]::ParseInput($s, [ref]$t, [ref]$e) | Out-Null; "
                       "foreach ($x in $t) { @{ i = $i; kind = \"$($x.Kind)\"; text = $x.Text; value = \"$($x.Value)\" } | "
                       "ConvertTo-Json -Compress }; $i++ }")
        tokens = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        self.assertLessEqual({x["kind"] for x in tokens}, {"LParen", "RParen", "Plus", "StringLiteral", "LBracket",
                                                            "Identifier", "RBracket", "Number", "EndOfInput"}, p.stderr)
        self.assertEqual({x["text"] for x in tokens if x["kind"] == "Identifier"} - {"char"}, set())
        decoded = [""] * len(values)
        for x in tokens:
            if x["kind"] == "StringLiteral":
                decoded[x["i"]] += x["value"]
            elif x["kind"] == "Number":
                decoded[x["i"]] += chr(int(x["text"], 16))
        self.assertEqual(decoded, values)

    @unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
    def test_no_name_becomes_a_command(self):
        d = Path(tempfile.mkdtemp())
        try:
            a, u, _ = fixes.write(C.evaluate(hostile()), d / "harden.ps1", "caution")
            files = ", ".join(C.q(str(f)) for f in (a, u))
            p = powershell(f"foreach ($f in @({files})) {{ $e = $null; "
                           "$ast = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e); "
                           "\"errors $(@($e).Count)\"; $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | "
                           "ForEach-Object { $_.GetCommandName() } }")
            lines = p.stdout.split()
            self.assertEqual(lines.count("errors"), 2, p.stdout + p.stderr)
            self.assertEqual(lines.count("0"), 2)
            self.assertNotIn("Invoke-Pwned", lines)
        finally:
            shutil.rmtree(d)


class Cli(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir)

    def save(self, snap):
        p = self.dir / "snap.json"
        p.write_text(json.dumps(snap), encoding="utf-8")
        return str(p)

    def test_clean_pc(self):
        code, out, _ = cli("--snapshot", self.save(hardened()), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("Grade A+", out)
        self.assertIn("Windows 11 Pro 24H2 (26100.2314)", out)

    def test_weak_pc(self):
        code, out, _ = cli("--snapshot", self.save(weak()), "--no-color", "--fix", str(self.dir / "h.ps1"))
        self.assertEqual(code, 1)
        self.assertIn("HIGH     WDigest plain-text passwords", out)
        self.assertIn("Grade F", out)                     # WDigest + NTLMv1 + test signing ...
        self.assertTrue((self.dir / "h.ps1").exists() and (self.dir / "h-undo.ps1").exists())

    def test_json(self):
        code, out, _ = cli("--snapshot", self.save(weak()), "--json")
        data = json.loads(out)
        out.encode("ascii")
        self.assertEqual(data["grade"], "F")
        wd = next(c for c in data["checks"] if c["id"] == "wdigest")
        self.assertEqual(wd["fix"]["risk"], "safe")

    def test_errors(self):
        self.assertEqual(cli("--snapshot", str(self.dir / "missing.json"))[0], 2)
        bad = self.dir / "bad.json"
        bad.write_text("{", encoding="utf-8")
        self.assertEqual(cli("--snapshot", str(bad))[0], 2)

    def test_something_else_than_a_snapshot_exits_2(self):
        for text in ("{}", "[]", json.dumps({**hardened(), "reg": []})):
            with self.subTest(text[:20]):
                bad = self.dir / "bad.json"
                bad.write_text(text, encoding="utf-8")
                code, _, err = cli("--snapshot", str(bad))
                self.assertEqual(code, 2)
                self.assertIn("not a harden-check snapshot", err)

    def test_powershell_that_hangs_is_a_scan_error(self):
        with mock.patch.object(gather.subprocess, "run", side_effect=subprocess.TimeoutExpired("powershell", 180)):
            with self.assertRaisesRegex(RuntimeError, "did not finish"):
                gather.run_powershell("")

    def test_names_cannot_steer_the_terminal(self):
        s = hardened()
        s["ps"]["wlan"].append({"name": "Free\x1b]0;owned\x07\x1b[2J\u202eiFiW", "auth": "open", "mode": "auto"})
        s["ps"]["shares"].append({"name": "x\rGrade A+", "path": "D:\\\x1b[8mhidden", "type": 0})
        out = cli("--snapshot", self.save(s), "--no-color", "--all")[1]
        for raw in ("\x1b", "\x07", "\u202e", "\r"):
            self.assertNotIn(raw, out)
        self.assertIn("Free\\x1b]0;owned", out)


@unittest.skipUnless(sys.platform == "win32", "reads a live Windows PC")
class Live(unittest.TestCase):
    def test_this_pc(self):
        from hardencheck import gather
        snap = gather.snapshot()
        self.assertGreater(snap["build"], 10000)
        self.assertIn("fw", snap["ps"])
        results = C.evaluate(snap)
        self.assertEqual([c.detail for c in results if "crashed" in c.detail], [])
        self.assertNotEqual(results[0].status, "unknown")          # the firewall is readable without admin
        json.dumps(snap)


@unittest.skipUnless(os.environ.get("HARDEN_CHECK_ROUNDTRIP") == "1",
                     "changes system settings: only on a throwaway CI machine (HARDEN_CHECK_ROUNDTRIP=1)")
class RoundTrip(unittest.TestCase):
    """Apply every safe fix on a real Windows, check each one took, undo, check everything is back."""

    def run_ps1(self, path):
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(p.stdout)
        self.assertNotIn("  fail  ", p.stdout, p.stdout + p.stderr)

    def test_apply_then_undo(self):
        from hardencheck import gather
        d = Path(tempfile.mkdtemp())
        before = gather.snapshot()
        self.assertTrue(before["elevated"])
        results = C.evaluate(before)
        todo = {c.id for c in fixes.chosen(results, "safe") if not c.fix.reboot}
        print("safe fixes on this runner:", sorted(todo))
        a, u, _ = fixes.write(results, d / "harden.ps1", "safe")
        self.run_ps1(a)
        after = {c.id: c for c in C.evaluate(gather.snapshot())}
        self.assertEqual({i: after[i].detail for i in todo if after[i].status == "fail"}, {})
        self.run_ps1(u)
        restored = gather.snapshot()
        changed = {k: (v, restored["reg"].get(k)) for k, v in before["reg"].items() if restored["reg"].get(k) != v}
        self.assertEqual(changed, {})
        for snap in (before, restored):                                     # Add/Remove-MpPreference reorder the list
            if isinstance(snap["ps"].get("mppref"), dict):
                snap["ps"]["mppref"]["asr"] = sorted(snap["ps"]["mppref"]["asr"], key=lambda r: r["id"])
        for section in ("mppref", "services", "fw", "smbs", "smbc", "wlan"):
            self.assertEqual(restored["ps"].get(section), before["ps"].get(section), section)
