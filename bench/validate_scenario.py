"""Check one folder independently of its sibling scenarios."""

import argparse
import json
from pathlib import Path

import yaml

from bench.review import inspect_case


def main() -> None:
    """Report schema and file errors without generating reviewed labels."""
    parser = argparse.ArgumentParser(prog="validate-scenario", description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    try:
        result = inspect_case(args.folder)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(f"{args.folder}: {exc}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
