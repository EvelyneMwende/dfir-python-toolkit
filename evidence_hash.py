#!/usr/bin/env python3
"""Record the hashes of an evidence folder, then prove later that nothing changed.

  python evidence_hash.py create EVIDENCE_FOLDER manifest.csv
  python evidence_hash.py verify EVIDENCE_FOLDER manifest.csv

Files are only ever opened for reading. Exit code: 0 clean, 1 differences or
unreadable files, 2 usage error.
"""
import argparse
import csv
import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ["path", "size", "modified_utc", "sha256", "md5"]


def hash_file(path):
    """Return (sha256, md5), reading in blocks so large images fit in memory."""
    sha256, md5 = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as handle:
        while block := handle.read(1024 * 1024):
            sha256.update(block)
            md5.update(block)
    return sha256.hexdigest(), md5.hexdigest()


def scan(folder):
    """Return ({relative path: record}, [errors]). Symbolic links are reported, not followed."""
    records, errors = {}, []

    def walk_error(error):
        errors.append(f"{error.filename}: {error.strerror}")

    for root, folders, names in os.walk(folder, onerror=walk_error):
        for name in sorted(folders + names):
            path = Path(root) / name
            relative = path.relative_to(folder).as_posix()
            if path.is_symlink():
                errors.append(f"{relative}: symbolic link, not hashed")
                continue
            if name in folders:
                continue
            try:
                info = path.stat()
                sha256, md5 = hash_file(path)
            except OSError as error:
                errors.append(f"{relative}: {error.strerror}")
                continue
            modified = datetime.fromtimestamp(info.st_mtime, timezone.utc)
            records[relative] = {
                "path": relative, "size": str(info.st_size),
                "modified_utc": modified.isoformat(timespec="seconds"),
                "sha256": sha256, "md5": md5,
            }
    return records, errors


def compare(old, new):
    """Return sorted lists of changed, missing and added paths, judged by SHA-256."""
    changed = sorted(p for p in old.keys() & new.keys() if old[p]["sha256"] != new[p]["sha256"])
    return changed, sorted(old.keys() - new.keys()), sorted(new.keys() - old.keys())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["create", "verify"])
    parser.add_argument("folder", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)
    if not args.folder.is_dir():
        parser.error(f"not a folder: {args.folder}")

    if args.action == "create":
        if args.folder.resolve() in args.manifest.resolve().parents:
            parser.error("save the manifest outside the evidence folder")
        if args.manifest.exists():
            parser.error(f"{args.manifest} already exists and will not be overwritten")
        records, errors = scan(args.folder)
        with open(args.manifest, "x", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, FIELDS)
            writer.writeheader()
            writer.writerows(records[path] for path in sorted(records))
        print(f"Hashed {len(records)} files into {args.manifest}")
        print(f"Manifest SHA-256 (keep this in your notes): {hash_file(args.manifest)[0]}")
        failed = False
    else:
        if not args.manifest.is_file():
            parser.error(f"manifest not found: {args.manifest}")
        with open(args.manifest, newline="", encoding="utf-8") as handle:
            old = {row["path"]: row for row in csv.DictReader(handle)}
        records, errors = scan(args.folder)
        changed, missing, added = compare(old, records)
        for label, paths in (("CHANGED", changed), ("MISSING", missing), ("ADDED", added)):
            for path in paths:
                print(f"{label:8} {path}")
        failed = bool(changed or missing or added)
        print(f"Checked {len(old)} recorded files: {'differences found' if failed else 'no differences'}")

    for error in errors:
        print(f"WARNING  {error}", file=sys.stderr)
    return 1 if failed or errors else 0


if __name__ == "__main__":
    sys.exit(main())
