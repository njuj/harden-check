# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as "a high or critical check failed". It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text read from the PC (Wi-Fi, share, rule and service names, values) in the report and in the comments of the
  generated scripts is escaped for the terminal by Unicode category, not by a list of ranges: every control (Cc),
  format (Cf: bidi marks, zero-width and tag characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone
  surrogate (Cs) and code point unassigned in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or
  `\UNNNNNNNN`. Before, among others, tag characters, zero-width characters, U+00AD and unassigned code points
  reached the terminal raw. Private-use characters stay as they are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.
- Tag characters (U+E0000-E007F), zero-width characters, U+00AD, other format characters and unassigned code
  points in a name stayed raw inside the quoted literals of `harden.ps1` and `harden-undo.ps1`: not an
  injection, but invisible to someone reading the script before running it as administrator. Every character
  the terminal output escapes is now written as a `[char]` code (above U+FFFF as its UTF-16 pair), and the
  string is still exactly the name on the PC.

## 0.3.0

### Security
- Names read from the PC could run as code in `harden.ps1` and `harden-undo.ps1`, which you run as
  administrator. PowerShell ends a single-quoted string on any of four quote characters (' and U+2018 to
  U+201B), and only ' was doubled; Wi-Fi names went into double quotes, where `$(...)` runs; a line break in
  a name ended the `#` comment that lists the fixes and put the rest of the name on a line of its own. With
  hostile Wi-Fi names, Defender exclusions, firewall rule names, a registry string and a firewall profile
  value, 8 of 9 payloads parsed as commands. Every value now goes in as a single-quoted literal with all four
  quote characters doubled; control characters, Unicode line breaks and bidi controls are written as
  `[char]` codes; the comment listing escapes them.
- A firewall rule named `*` (any rule name is a wildcard pattern to `-Name`) made the fix disable every
  rule on the PC (608 of 608 on the test machine) and the undo enable every rule, including the ones that
  were off. Wildcard characters in rule names are now escaped.
- A Wi-Fi name holding a `"` had the quote removed, so the fix changed a different profile, or none.
  Windows PowerShell 5.1 can't pass netsh an argument that holds a quote or ends in a backslash intact, so
  those names are now left to you, with the place to click.
- When a step ran two native commands (two Wi-Fi profiles, two boot options), a failure in the first was
  reported as `ok`. Each netsh and bcdedit call now checks its own exit code.
- A lone UTF-16 surrogate in a name (registry strings and paths can hold one) made `--fix` stop with a
  `UnicodeEncodeError`; it is now written as a `[char]` code like the characters above.
- Names in the report (Wi-Fi, shares, exclusions, programs, the Windows product name) are printed with
  control and bidi characters escaped: an escape sequence in a Wi-Fi name could retitle the terminal, clear
  the screen or hide a line, and U+202E reversed it.

### Detection
- A registry value the scan was not allowed to read decided checks either way: WDigest, UAC, Remote
  Desktop, boot options and the driver blocklist passed; LLMNR, NTLM, file extensions and seven more failed.
  Any check that needs such a value is now "not read", and no fix is written for it.
- Defender settings missing from what Defender reported were read as a pass (real-time protection, cloud
  protection) or a failure (PUA blocking, network protection); SMBv1 passed when the server side could not
  be read. These are now "not read".
- Defender exclusions are "not read" whenever the scan is not elevated: a standard user gets a message in
  place of the list, and a translated message would have been listed as an exclusion.
- All 51 checks give the same verdict, severity and grade as 0.1.0 on 1,657 snapshots (every broken setting
  from the tests, every pair of them, and a live scan); the two differences are the Wi-Fi name with a quote
  above and a non-elevated snapshot whose exclusions are now "not read".

### Known limitations
- The undo removes a registry value the fix added, but not a key the fix had to create (an empty policy
  key stays).
- Registry values are written back as DWORD or string. Every value the fixes touch was one of those on the
  test PC (23 DWORD, 6 string, 9 absent); a value stored with another type comes back with its number or
  text in one of these two types.
- Not undone, as before: Defender signature updates and process-creation auditing (it only adds log
  entries). A service that was "Automatic (Delayed Start)" is set back to Automatic; whether Windows keeps
  the delay was not checked.
- With the WLAN service stopped, netsh lists no profiles and the Wi-Fi check says there are none.
- Error messages the scripts print while running (PowerShell's own) are not escaped.
- Only run on English Windows. The scan reads enum names, SIDs and registry values rather than translated
  text, but no other language was tried.

### Output
- `--snapshot` with a file that is not a snapshot, and a PowerShell scan that does not finish in 180 s,
  exit with code 2 and a message instead of a traceback (exit code 1, which means a high or critical
  failure).
- JSON is unchanged; checks that could not be read have `"status": "unknown"`, as before.
