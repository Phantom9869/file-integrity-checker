# File Integrity Checker

A Python CLI that detects unauthorized changes to files in a folder. It
builds a baseline of cryptographic hashes (SHA-256 by default, or SHA-512
or BLAKE2b) plus size and permission metadata, then compares the folder
against that baseline.

## Requirements

Python 3.9 or newer. There are no third-party runtime dependencies.

```bash
python3 -m pip install -e .
```

That installs the `fim` command. You can also run the script directly:

```bash
python3 file_integrity.py <command> ...
```

## Usage

Create a baseline, then check the same folder later:

```bash
fim create ./watched --baseline baseline.json
fim check  ./watched --baseline baseline.json
```

`check` prints a report and exits with a status you can use in scripts:

| Exit code | Meaning                                      |
|-----------|----------------------------------------------|
| 0         | No changes                                   |
| 1         | New files only (WARNING)                     |
| 2         | Modified or missing files (CRITICAL)         |
| 3         | Usage error, missing folder, or bad baseline |

Continuous monitoring:

```bash
fim watch ./watched --baseline baseline.json --interval 30
```

A second `create` to the same baseline path is refused unless you pass
`--force`, so an existing baseline is not overwritten by accident.

Hashes in the baseline are compared without regard to case, so a digest
written in upper case still matches. A baseline whose hash is not a hex
digest of the right length for its algorithm is rejected as a bad baseline.

Useful options (all commands accept `--baseline` / `-b` and `--exclude`):

- `-a, --algorithm` — `sha256` (default), `sha512`, or `blake2b` (create only)
- `--force` — overwrite an existing baseline (create only)
- `-e, --exclude` — glob patterns to skip, for example `*.log` `.git/*`
- `-t, --threads` — concurrent hashers (default: 8)
- `-o, --output` — write the check report as JSON
- `--show-ok` — also list unchanged files in the check report
- `-i, --interval` — seconds between watch polls (default: 30)

## What it flags

- **MODIFIED** — content hash changed, or permissions changed (for example `chmod`), or a tracked regular file was replaced by a symlink, a directory, or a non-regular file such as a FIFO
- **MISSING** — a file in the baseline is gone
- **NEW** — a regular file appeared that is not in the baseline
- **UNVERIFIED** — a file in the baseline is still there but could not be read (permission denied on it or on a folder above it), so it cannot be confirmed unchanged or missing

Symlinks are not followed or hashed, so a link cannot pull files from
outside the watched folder into the baseline. The baseline is written
atomically so a crash mid-write cannot leave a truncated file.

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13.
