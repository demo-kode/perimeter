#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Export only Perimeter router package inputs to a fresh SDK directory."""

import argparse
import shutil
from pathlib import Path


ROOT = Path(__file__).absolute().parent.parent
INPUTS = (
    "Makefile", "configure-local.sh",
    "files/perimeter.init", "files/perimeter.config", "files/collect.sh",
    "files/dns-watch.sh", "files/inbound.sh", "files/watch.sh",
    "files/acl.json", "files/inbound-acl.json", "files/menu.json",
    "files/perimeter.js",
    "src/go.mod", "src/health.go", "src/main_linux.go", "src/monitor.go",
    "src/review.go", "src/session.go", "src/watch.go",
)


def reject_links(path):
    for part in (path, *path.parents):
        if part.is_symlink() or getattr(part, "is_junction", lambda: False)():
            raise ValueError(f"Linked path refused: {part}")


def export(destination):
    reject_links(destination)
    sources = {}
    for name in INPUTS:
        source = ROOT / name
        reject_links(source)
        if not source.is_file() or source.stat().st_nlink != 1:
            raise ValueError(f"Missing, linked or invalid package input: {name}")
        sources[name] = source.read_bytes()

    destination.mkdir()
    try:
        for name, data in sources.items():
            output = destination / name
            output.parent.mkdir(exist_ok=True)
            with output.open("xb") as stream:
                stream.write(data)
    except OSError:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory under an existing parent")
    args = parser.parse_args()
    try:
        export(args.destination.absolute())
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Exported {len(INPUTS)} package files to {args.destination}")


if __name__ == "__main__":
    main()
