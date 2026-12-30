"""Print inventory JSON to standard output."""

import argparse
from pathlib import Path

from breachmap.inventory import collect


def main() -> None:
    """Inventory a local checkout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    print(collect(args.root).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
