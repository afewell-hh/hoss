import copy
import os
import shutil
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.dirname(HERE)
sys.path.insert(0, APPS)

from hossapps import inventory  # noqa: E402

CACHE = os.environ.get("HOSSAPPS_CACHE", os.path.join(APPS, ".hossapps-test-cache"))


def inv_doc():
    with open(inventory.DEFAULT_INVENTORY) as f:
        return yaml.safe_load(f)


def mutated(fn):
    d = copy.deepcopy(inv_doc())
    fn(d)
    return d


def have(tool):
    return shutil.which(tool) is not None


def slurp(path):
    with open(path) as f:
        return f.read()
