#!/usr/bin/env python3
"""Find passwords, keys and tokens in files, staged changes and git history."""
import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 2_000_000
BASELINE = ".leakguard-baseline.json"
IGNORE_MARK = "leakguard:ignore"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
RULES = [
    ("aws-access-key", "AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b")),
    ("github-token", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b")),
    ("slack-token", "Slack token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{20,})")),
    ("google-api-key", "Google API key", re.compile(r"\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])")),
    ("stripe-key", "Stripe live key", re.compile(r"\b([sr]k_live_[A-Za-z0-9]{20,})\b")),
    ("private-key", "Private key", re.compile(r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----)")),
    ("url-password", "Password in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s/@'\"]{6,})@", re.I)),
]
ASSIGNMENT = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[\"']?\s*(?:=|:|=>)\s*[\"']([^\"'\s]{12,200})[\"']", re.I)
PLACEHOLDER = re.compile(r"example|placeholder|change.?me|your[_-]|dummy|xxxx|\*{3}|^\$|\$\{|\{\{|<.+>|%\(|process\.env", re.I)


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    rule: str
    name: str
    path: str
    line: int
    secret: str
    commit: str = ""

    @property
    def fingerprint(self):
        """Stable when lines move, and does not reveal the secret."""
        return hashlib.sha256(f"{self.rule}\0{self.path}\0{self.secret}".encode()).hexdigest()

    @property
    def masked(self):
        if self.rule == "private-key":
            return "private key block"
        return f"{self.secret[:4]}... ({len(self.secret)} characters)"


def entropy(text):
    """Shannon entropy per character. Random strings score higher than words."""
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in Counter(text).values())


def scan_line(text, path, number, commit=""):
    if IGNORE_MARK in text:
        return []
    found, spans = [], []
    for rule, name, pattern in RULES:
        for match in pattern.finditer(text):
            if rule == "url-password" and PLACEHOLDER.search(match[1]):
                continue
            found.append(Finding(rule, name, path, number, match[1], commit))
            spans.append(match.span(1))
    for match in ASSIGNMENT.finditer(text):
        start, end = match.span(1)
        overlaps = any(start < b and end > a for a, b in spans)
        if not overlaps and not PLACEHOLDER.search(match[1]) and entropy(match[1]) >= 3.3:
            found.append(Finding("generic-secret", "Possible secret", path, number, match[1], commit))
    return found


def git(root, *args):
    command = ["git", "-c", "core.quotepath=off", "-C", str(root), *args]
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        raise ScanError(result.stderr.decode(errors="replace").strip() or "git failed")
    return result.stdout


def list_files(root):
    """Prefer git's file list so ignored files are skipped."""
    try:
        names = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\0")
        return sorted({os.fsdecode(n) for n in names if n})
    except (ScanError, FileNotFoundError):
        files = []
        for folder, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            files += [os.path.relpath(os.path.join(folder, n), root) for n in names]
        return sorted(files)


def scan_files(root):
    findings = []
    for name in list_files(root):
        path = Path(root, name)
        if path.name == BASELINE or path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            print(f"Skipped {name}: {error}", file=sys.stderr)
            continue
        if b"\0" in data[:8000]:
            continue
        for number, line in enumerate(data.decode(errors="replace").splitlines(), 1):
            findings += scan_line(line, name, number)
    return findings


HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def scan_diff(text):
    """Scan added lines in a git diff. Hunk sizes stop file content passing as a header."""
    findings, commit, path = [], "", ""
    old = new = number = 0
    for line in text.split("\n"):
        if old > 0 or new > 0:
            if line.startswith("+"):
                if Path(path).name != BASELINE:
                    findings += scan_line(line[1:], path, number, commit)
                number += 1
                new -= 1
            elif line.startswith("-"):
                old -= 1
            elif line.startswith(" "):
                number += 1
                old -= 1
                new -= 1
            continue
        if line.startswith("\0"):
            commit = line[1:]
        elif line.startswith("+++ "):
            path = line[4:].rstrip("\t").removeprefix("b/")
        elif match := HUNK.match(line):
            old, number, new = int(match[1] or 1), int(match[2]), int(match[3] or 1)
    return findings


DIFF = ["--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "-U0"]


def scan_history(root):
    return scan_diff(git(root, "log", "--all", "-p", *DIFF, "--format=%x00%H").decode(errors="replace"))


def scan_staged(root):
    return scan_diff(git(root, "diff", "--cached", *DIFF).decode(errors="replace"))


def to_sarif(findings):
    names = {f.rule: f.name for f in findings}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "leakguard", "rules": [
                {"id": rule, "shortDescription": {"text": name}} for rule, name in sorted(names.items())]}},
            "results": [{
                "ruleId": f.rule,
                "level": "error",
                "message": {"text": f"{f.name}: {f.masked}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path.replace(os.sep, "/")}, "region": {"startLine": f.line}}}],
                "partialFingerprints": {"leakguard/v1": f.fingerprint},
            } for f in findings],
        }],
    }


def printable(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default=".", help="folder to scan")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="scan every commit")
    mode.add_argument("--staged", action="store_true", help="scan only staged changes")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--write-baseline", action="store_true", help="accept current findings and hide them next time")
    args = parser.parse_args(argv)
    root = Path(args.path)
    try:
        if not root.is_dir():
            raise ScanError(f"{root} is not a folder")
        scan = scan_history if args.history else scan_staged if args.staged else scan_files
        found = {}
        for item in scan(root):
            found.setdefault((item.fingerprint, item.commit), item)
        findings = list(found.values())
        baseline = root / BASELINE
        known = set(json.loads(baseline.read_text())) if baseline.exists() else set()
    except (ScanError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    if args.write_baseline:
        baseline.write_text(json.dumps(sorted(known | {f.fingerprint for f in findings}), indent=2) + "\n")
        print(f"Saved {len(findings)} finding(s) to {baseline}")
        return 0
    findings = [f for f in findings if f.fingerprint not in known]
    if args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    elif args.format == "json":
        print(json.dumps([{"rule": f.rule, "name": f.name, "path": f.path, "line": f.line, "commit": f.commit,
                           "secret": f.masked, "fingerprint": f.fingerprint} for f in findings], indent=2))
    else:
        for f in findings:
            where = f" in commit {f.commit[:10]}" if f.commit else ""
            print(f"{printable(f.path)}:{f.line}{where}\n  {f.name}: {printable(f.masked)}")
        print(f"\n{len(findings)} possible secret(s) found")
        if findings:
            print("Revoke or change real secrets first. Deleting the line does not remove them from git history.")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
