"""Terminal output and script comments escape by Unicode category, not by a list (TT-3).

Synthetic inputs only: snapshots built in memory from tests/snap.py with hostile Wi-Fi, share and exclusion names,
and snapshot files with hostile names in a temporary folder. Nothing is changed on this PC: the generated scripts
are only parsed by PowerShell, never run. Each test fails before this change, which escaped a fixed list: tag
characters (U+E0000-E007F), zero-width characters and U+00AD reached the terminal and the script comments raw,
and the error naming a snapshot file was not escaped at all."""

import base64
import json
import os
import shutil
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

from hardencheck import checks as C, fixes
from hardencheck.checks import printable as clean
from tests.test_scripts import cli, hardened, powershell, weak

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\rFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\tb\nc")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


# names that also try to leave their PowerShell literal and run Invoke-Pwned
NEW = ["g\U000e0041\U000e0042'; Invoke-Pwned; '", "h\u200b\ufeff\"; Invoke-Pwned; \"", "i\xad\u2066$(Invoke-Pwned)",
       "j\U0001d173`; Invoke-Pwned", "k" + LONE + "'; Invoke-Pwned; '"]


def snapshot():
    s = weak()
    s["ps"]["wlan"] += [{"name": n, "auth": "open", "mode": "auto"} for n in NEW + [raw for raw, _ in HOSTILE]]
    s["ps"]["mppref"]["excl_path"] = ["C:\\Users\\Public\\" + n for n in NEW]
    return s


class Terminal(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def test_report_escapes_every_name(self):
        p = self.dir / "snap.json"
        p.write_text(json.dumps(snapshot()), encoding="utf-8")
        code, out, err = cli("--snapshot", str(p), "--no-color", "--all")
        self.assertEqual(raw_unsafe(out + err), [])
        for _, shown in HOSTILE:
            self.assertIn(shown, out)

    def test_error_naming_a_hostile_snapshot_file_is_escaped(self):
        tried = 0
        for name in ["bidi\u202eabc.json", "tag\U000e0041.json", "zw\u200b.json", "line\u2028.json",
                     "c1\x9b2J.json", "lone\udc80.json", "esc\x1b[2J.json"]:
            p = self.dir / name
            try:
                p.write_text("{}", encoding="utf-8")
            except (OSError, UnicodeError):
                continue                     # this file system does not accept the name
            tried += 1
            with self.subTest(name=ascii(name)):
                code, out, err = cli("--snapshot", str(p))
                self.assertEqual(code, 2)
                self.assertIn("not a harden-check snapshot", err)
                self.assertEqual(raw_unsafe(err), [])
                self.assertIn(clean(name), err)
        self.assertGreaterEqual(tried, 4)


class ScriptComments(unittest.TestCase):
    def test_names_in_the_comment_listing_are_escaped_and_no_name_becomes_a_command(self):
        results = C.evaluate(snapshot())
        for text in fixes.scripts(results, "caution"):
            comments = [line for line in text.splitlines() if line.startswith("#")]
            self.assertEqual(raw_unsafe("\n".join(comments)), [])
            self.assertEqual(sum(line.startswith("#   [") for line in comments), len(fixes.chosen(results, "caution")))
            # the code lines too: every hidden character of a name is a [char] code there (L4), none is raw
            self.assertEqual(raw_unsafe("\n".join(line for line in text.splitlines() if not line.startswith("#"))), [])
        if sys.platform != "win32" or not shutil.which("powershell"):
            return                                       # the parse below needs Windows PowerShell
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        a, u, _ = fixes.write(results, d / "harden.ps1", "caution")
        files = ", ".join(C.q(str(f)) for f in (a, u))
        # parsed only, never run: the command names in each script, and its parse errors
        p = powershell(f"foreach ($f in @({files})) {{ $e = $null; "
                       "$ast = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e); "
                       "\"errors $(@($e).Count)\"; $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | "
                       "ForEach-Object { $_.GetCommandName() } }")
        words = p.stdout.split()
        self.assertEqual(words.count("errors"), 2, p.stdout + p.stderr)
        self.assertEqual([words[i + 1] for i, w in enumerate(words) if w == "errors"], ["0", "0"])
        self.assertNotIn("Invoke-Pwned", words)


class ScriptLiterals(unittest.TestCase):
    """q() writes every character printable() escapes as [char] codes (review L4): before, tag, zero-width, U+00AD,
    other format and unassigned characters stayed raw inside the quoted literal, invisible to a reviewer."""

    NAMES = [raw for raw, _ in HOSTILE] + NEW + ["soft\xadhy", "mongol\u180e arab\u0600\u06dd", "anno\ufff9x\ufffb",
                                                "wj\u2060", "\ud83d\ude00 a pair as two units", ""] + ORDINARY

    def test_hidden_characters_become_char_codes(self):
        self.assertEqual(C.q("soft\xadhy"), "('' + 'soft' + [char]0x00ad + 'hy')")
        self.assertEqual(C.q("x\U000e0041"), "('' + 'x' + [char]0xdb40 + [char]0xdc41)")    # UTF-16, as PowerShell
        self.assertEqual(C.q("a\u2065\u0378b"), "('' + 'a' + [char]0x2065 + [char]0x0378 + 'b')")
        self.assertEqual(C.q("\U0001f600 \u0645 \ue000"), "'\U0001f600 \u0645 \ue000'")     # visible: stays as it is
        for name in self.NAMES:
            with self.subTest(name=ascii(name)):
                self.assertEqual(raw_unsafe(C.q(name), ""), [])

    def test_every_code_point_printable_escapes_is_a_char_code(self):
        bad = [f"U+{n:04X}" for n in range(0x110000) if unicodedata.category(chr(n)) in UNSAFE
               and raw_unsafe(C.q("a" + chr(n)), "")]
        self.assertEqual(bad, [])

    @unittest.skipUnless(sys.platform == "win32" and shutil.which("powershell"), "needs Windows PowerShell")
    def test_powershell_reads_each_literal_back_byte_for_byte(self):
        # tokens only: string literals and [char] casts of numbers, put together in Python; nothing is evaluated
        literals = ", ".join(C.q(C.q(v)) for v in self.NAMES)
        p = powershell(f"[Console]::OutputEncoding = [Text.Encoding]::UTF8; $i = 0; foreach ($s in @({literals})) {{ "
                       "$t = $null; $e = $null; [Management.Automation.Language.Parser]::ParseInput($s, [ref]$t, [ref]$e) | Out-Null; "
                       "if (@($e).Count) { \"parse error in $i\" }; "
                       "foreach ($x in $t) { @{ i = $i; kind = \"$($x.Kind)\"; text = $x.Text; "
                       "value = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(\"$($x.Value)\")) } | "
                       "ConvertTo-Json -Compress }; $i++ }")
        self.assertNotIn("parse error", p.stdout)
        tokens = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        self.assertLessEqual({x["kind"] for x in tokens}, {"LParen", "RParen", "Plus", "StringLiteral", "LBracket",
                                                            "Identifier", "RBracket", "Number", "EndOfInput"}, p.stderr)
        self.assertEqual({x["text"] for x in tokens if x["kind"] == "Identifier"}, {"char"})
        decoded = [b""] * len(self.NAMES)                # UTF-16LE, PowerShell's own form of the string
        for x in tokens:
            if x["kind"] == "StringLiteral":
                decoded[x["i"]] += base64.b64decode(x["value"])
            elif x["kind"] == "Number":
                decoded[x["i"]] += int(x["text"], 16).to_bytes(2, "little")
        self.assertEqual(decoded, [v.encode("utf-16-le", "surrogatepass") for v in self.NAMES])


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "snap.json"
            p.write_text(json.dumps(hardened()), encoding="utf-8")
            with mock.patch("hardencheck.checks.evaluate", side_effect=RuntimeError("boom " + bad)):
                code, _, err = cli("--snapshot", str(p), "--no-color")
        self.assertEqual(code, 2)                    # the tool's own error code: 1 means findings
        self.assertTrue(err.startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err)
        self.assertEqual(raw_unsafe(err), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from hardencheck.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
