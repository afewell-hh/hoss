import argparse
import os
import sys

from . import bundle, inventory, render
from .errors import AppsError


def main(argv=None):
    p = argparse.ArgumentParser(prog="hossapps", description="HOSS appliance operational-suite packaging (#84)")
    p.add_argument("-i", "--inventory", default=inventory.DEFAULT_INVENTORY)
    p.add_argument("--cache", default=os.path.join(os.getcwd(), ".hossapps-cache"))
    p.add_argument("--offline", action="store_true", help="never fetch; absent charts/images are an error")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="validate the inventory")
    sub.add_parser("render", help="render all charts and check them against the inventory")
    b = sub.add_parser("bundle", help="assemble the offline bundle")
    b.add_argument("out")
    b.add_argument("--no-images", action="store_true", help="charts+manifests only (render-level checks; NOT an installable bundle)")
    a = p.parse_args(argv)
    try:
        inv = inventory.load(a.inventory)
        if a.cmd == "validate":
            print(f"inventory OK: {len(inv['services'])} services, {len(inv['images'])} images")
        elif a.cmd == "render":
            for s in inv["services"]:
                render.render(s, inv, a.cache, a.offline)
                print(f"render OK: {s['name']} chart {s['chart']['version']}")
        else:
            meta = bundle.build(inv, a.out, a.cache, a.offline, not a.no_images)
            print(f"bundle written: {a.out} (images_included={meta['images_included']})")
    except AppsError as e:
        print(f"hossapps: ERROR: {e}", file=sys.stderr)
        return 2
    return 0
