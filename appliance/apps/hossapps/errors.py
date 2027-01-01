class AppsError(Exception):
    """User-facing failure. The message names the service and the missing/invalid item; never a secret."""

    def __init__(self, service, message):
        self.service = service
        super().__init__(f"[{service}] {message}")
