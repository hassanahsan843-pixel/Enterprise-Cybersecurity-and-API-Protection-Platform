"""python -m aegis_ml dataset [--seed N] [--scale X]
python -m aegis_ml train --dataset FOLDER [--seed N]"""

import argparse
import os
from pathlib import Path

from aegis_ml import dataset


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegis_ml")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("dataset", help="generate traffic and build a dataset from it")
    build.add_argument("--seed", type=int, default=7)
    build.add_argument("--scale", type=float, default=1.0)
    build.add_argument("--out", type=Path, default=Path("/data"))
    learn = commands.add_parser("train", help="train, evaluate and export every model on a dataset")
    learn.add_argument("--dataset", type=Path, required=True)
    learn.add_argument("--seed", type=int, default=7)
    learn.add_argument("--out", type=Path, default=Path("/models"))
    args = parser.parse_args()
    if args.command == "dataset":
        folder = dataset.build(args.seed, args.scale, args.out)
        print(f"dataset {folder.name}: {folder / 'REPORT.md'}")
    else:
        from aegis_ml import train  # loads the heavy libraries only when needed

        out = train.main(args.dataset, args.out, args.seed, os.environ.get("AEGIS_COMMIT", "unknown"))
        print(f"models {out.name}: {out / 'EVALUATION.md'}")


main()
