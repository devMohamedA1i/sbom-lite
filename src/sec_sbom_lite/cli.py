"""CLI for sec-sbom-lite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import sbom_from_paths


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-sbom-lite", description="Generate minimal CycloneDX SBOMs."
    )
    p.add_argument("paths", nargs="+", type=Path)
    p.add_argument("--output", "-o", type=Path)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        sbom = sbom_from_paths(args.paths)
        text = json.dumps(sbom, indent=2)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(f"wrote {len(sbom['components'])} components to {args.output}")
        else:
            print(text)
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
