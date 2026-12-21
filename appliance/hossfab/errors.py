"""Exit codes follow docs/appliance/installer-contract.md §5 (PR #93 @ 2ed4569)."""
OK = 0
USAGE = 2          # would overwrite / bad args
INVALID = 3        # invalid config
SECRET = 4         # secret detected in config
ARTIFACT = 5       # artifact missing / digest mismatch
SCAN = 6           # post-build scan found a secret / could not unpack
ASSEMBLY = 7       # assembly failure (incl. missing host tool)


class HossfabError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message
