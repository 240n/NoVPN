"""Measure a compiled observer without installing it."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))
from observer_check import run

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    print(json.dumps(run(args.binary, args.seconds), indent=2))
