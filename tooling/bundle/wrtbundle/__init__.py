"""Per-router bundle builder (docs/plans/bundle.md). Standard library only."""

FORMAT_VERSION = 1


class BundleError(Exception):
    """A user-facing error. The message names fields and paths, never values."""
