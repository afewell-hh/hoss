import argparse
import os
import sys

from . import __version__, config, build as build_mod
from .errors import HossfabError, OK, USAGE


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hossfab", description="HOSS appliance ISO builder")
    ap.add_argument("--version", action="version", version=f"hossfab {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="write a redacted skeleton hossfab.yaml")
    p.add_argument("--dir", default=".")
    p = sub.add_parser("validate", help="local-only validation of hossfab.yaml")
    p.add_argument("-f", "--file", default="hossfab.yaml")
    p = sub.add_parser("build", help="build the offline appliance ISO + manifest")
    p.add_argument("-f", "--file", default="hossfab.yaml")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return USAGE if e.code not in (0, None) else OK
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    try:
        if args.cmd == "init":
            print(f"wrote {config.init_skeleton(args.dir)}")
        elif args.cmd == "validate":
            config.check(args.file, sys.stdout)
            print(f"{args.file}: valid")
        else:
            build_mod.build(args.file, sys.stdout, repo)
    except HossfabError as e:
        print(f"hossfab: {e.message}", file=sys.stderr)
        return e.code
    return OK
