"""CLI for ops-nginx-caddy-check."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import lint_file


def build_parser():
    p = argparse.ArgumentParser(
        prog="ops-nginx-caddy-check", description="Lint reverse-proxy configs."
    )
    p.add_argument("paths", nargs="+", type=Path)
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on-findings", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        all_findings = []
        for path in args.paths:
            targets = sorted(path.rglob("*.conf")) if path.is_dir() else [path]
            for target in targets:
                for finding in lint_file(target):
                    all_findings.append({"path": str(target), **finding.to_dict()})
        if args.format == "json":
            print(json.dumps(all_findings, indent=2))
        else:
            for item in all_findings:
                print(
                    f"{item['path']}:{item['line']}: {item['severity']} "
                    f"{item['rule']}: {item['message']}"
                )
            print(f"findings: {len(all_findings)}")
        return 1 if args.fail_on_findings and all_findings else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
