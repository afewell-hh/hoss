#!/usr/bin/env python3
"""Frontend image ENTRYPOINT (#83 step 4). Run as `python3 -E -s /opt/hoss/hoss_front_entry.py` with NO arguments; the broker is PID 1."""
import sys

import hoss_broker

if __name__ == "__main__":
    sys.exit(hoss_broker.main_front(sys.argv))
