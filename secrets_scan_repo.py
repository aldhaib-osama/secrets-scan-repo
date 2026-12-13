"""Offline scan of a directory for likely committed secrets.

Walks a tree (or one file), skips version-control and binary noise, and
reports lines that look like credentials: AWS access key ids, private key
blocks, Slack tokens, and password or token assignments with high-entropy
values. It never sends anything anywhere; it reads files you point it at.

This is an educational first pass, not a replacement for a real secret
scanner, and not proof that a repository is clean.
"""
import argparse
import json
import math
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist",
             "build", ".mypy_cache", ".pytest_cache"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz",
                   ".tar", ".pyc", ".woff", ".woff2", ".ico", ".so", ".dll",
                   ".exe", ".mp4", ".mp3"}
MAX_BYTES = 1_000_000

PLACEHOLDER = re.compile(
    r"(?i)(example|placeholder|dummy|changeme|change_me|your[_-]|redacted|"
    r"sample|xxxx|todo|to fill|verify|<|\$\(|\{\{)")

PATTERNS = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private-key-block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
]

ASSIGNMENT = re.compile(
    r"""(?i)(password|passwd|secret|token|api[_-]?key)"""
    r"""(?:[_-]?access[_-]?key|[_-]?key)?\s*[:=]\s*["']([^"'\s]{8,})["']""")

MIN_ENTROPY = 3.0


def shannon_entropy(value):
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = {}
    for character in value:
        counts[character] = counts.get(character, 0) + 1
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def looks_like_placeholder(value):
    return bool(PLACEHOLDER.search(value)) or len(set(value)) < 4


def mask(value):
    """Show enough to locate the value without printing the secret."""
    if len(value) <= 6:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:]


def scan_line(line, path, line_number):
    findings = []
    for name, pattern in PATTERNS:
        match = pattern.search(line)
        if match:
            findings.append({
                "type": name,
                "file": path,
                "line": line_number,
                "preview": mask(match.group(0)),
            })
    assignment = ASSIGNMENT.search(line)
    if assignment:
        value = assignment.group(2)
        if not looks_like_placeholder(value) and shannon_entropy(value) >= MIN_ENTROPY:
            findings.append({
                "type": "high-entropy-assignment",
                "file": path,
                "line": line_number,
                "preview": "%s = %s" % (assignment.group(1).lower(), mask(value)),
            })
    return findings


def iter_files(root):
    """Yield file paths under root, skipping noise."""
    if os.path.isfile(root):
        yield root
        return
    for directory, subdirectories, filenames in os.walk(root):
        subdirectories[:] = [d for d in subdirectories if d not in SKIP_DIRS]
        for filename in sorted(filenames):
            if os.path.splitext(filename)[1].lower() in SKIP_EXTENSIONS:
                continue
            yield os.path.join(directory, filename)


def scan(root):
    findings = []
    scanned = 0
    for path in iter_files(root):
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, encoding="utf-8", errors="ignore") as handle:
                scanned += 1
                for number, line in enumerate(handle, start=1):
                    findings.extend(scan_line(line, path, number))
        except OSError:
            continue
    return {"files_scanned": scanned, "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="directory or file to scan")
    args = parser.parse_args(argv)
    if not os.path.exists(args.path):
        sys.stderr.write("error: %s does not exist\n" % args.path)
        return 2
    report = scan(args.path)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
