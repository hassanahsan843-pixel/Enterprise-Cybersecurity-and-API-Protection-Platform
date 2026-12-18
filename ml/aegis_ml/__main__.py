"""python -m aegis_ml dataset [--seed N] [--scale X]"""

import argparse
from pathlib import Path

from aegis_ml import dataset


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegis_ml")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("dataset", help="generate traffic and build a dataset from it")
    build.add_argument("--seed", type=int, default=7)
    build.add_argument("--scale", type=float, default=1.0)
    build.add_argument("--out", type=Path, default=Path("/data"))
    args = parser.parse_args()
    folder = dataset.build(args.seed, args.scale, args.out)
    print(f"dataset {folder.name}: {folder / 'REPORT.md'}")


main()
