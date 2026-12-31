"""Run the CXP interactive three-act security gate demo from a local clone."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from cxp_gate.demo import run_demo
except ImportError:
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT / "packages" / "python"))
    from cxp_gate.demo import run_demo


def main() -> None:
    parser = argparse.ArgumentParser(prog="cxp demo")
    parser.add_argument("--fast", action="store_true")
    parser.add_argument("--json", dest="json_output", action="store_true")
    parser.add_argument("--no-color", dest="no_color", action="store_true")
    parser.add_argument("--pq", choices=["compliance", "cnsa20"], default="compliance")
    args = parser.parse_args()
    run_demo(
        fast=args.fast,
        json_output=args.json_output,
        no_color=args.no_color,
        pq=args.pq,
    )


if __name__ == "__main__":
    main()
