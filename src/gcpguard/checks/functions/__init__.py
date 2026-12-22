"""Rules that need more than one field. Each file registers its functions by name."""

from importlib import import_module

_MODULES = (
    "balancing",
    "data",
    "gke",
    "governance",
    "lifecycle",
    "network",
    "platforms",
    "serverless",
    "supply",
)


def load() -> None:
    for name in _MODULES:
        import_module(f"{__name__}.{name}")
