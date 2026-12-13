# secrets-scan-repo

Offline first pass over a directory for likely committed secrets.

Point it at a folder (or one file). It walks the tree, skips `.git`, dependency and build directories, ignores binary file types, and reports lines that look like credentials: AWS access key ids, private key blocks, Slack tokens, and password or token assignments whose values look random rather than written by a human.

## What it is

- An offline educational scanner. It reads files and prints findings as JSON.
- A reason to think about secrets before they reach a commit, instead of after.

## What it is NOT

- Not a replacement for a real secret scanner (gitleaks, trufflehog, GitHub secret scanning). Those maintain hundreds of provider patterns; this has four plus one entropy heuristic.
- Not proof a repository is clean. A clean run means nothing matched, not that nothing is there.
- It never uploads anything; it only reads local files.

## Usage

```
python secrets_scan_repo.py sample-tree
```

`sample-tree/` is fictional: one file with deliberately bad values, one clean file. Exit code is 1 when anything is found, 0 when nothing matches, so it can run in a pre-commit hook or a CI step.

## Output

```json
{
  "files_scanned": 2,
  "findings": [
    {"type": "high-entropy-assignment", "file": "sample-tree/app.env",
     "line": 3, "preview": "api_key = Zx8!***4$"}
  ]
}
```

Findings are masked on purpose: the point is to tell you where the secret is, not to print it into a log or a CI transcript.

## Why it matters

Removing a secret in a later commit does not remove it from history, and a rotated key still tells an attacker where your systems are. Scanning before the commit is the cheap moment; everything after it is cleanup.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
