"""Read YAML files that people write, and remember the line of everything for error messages."""

import re
from pathlib import Path
from typing import Any

import yaml

from gcpguard.safetext import clean


class FileMistake(ValueError):
    """Something in a rules or exceptions file that its author has to correct."""


class Entry(dict[str, Any]):
    line: int = 0
    lines: dict[str, int]


class _Loader(yaml.SafeLoader):
    """Plain YAML, except that only true and false are truth values.

    Old YAML also reads on, off, yes and no that way, and "on" is a word in our rules.
    """


_BOOL = "tag:yaml.org,2002:bool"
_Loader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag != _BOOL]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_Loader.add_implicit_resolver(_BOOL, re.compile(r"^(?:true|True|false|False)$"), list("tTfF"))


def _mapping(loader: _Loader, node: yaml.MappingNode) -> Entry:
    entry = Entry({str(k): v for k, v in loader.construct_mapping(node, deep=True).items()})
    entry.line = node.start_mark.line + 1
    entry.lines = {str(key.value): key.start_mark.line + 1 for key, _ in node.value}
    return entry


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def mistake(path: Path, line: int, text: str) -> FileMistake:
    return FileMistake(f"{path}, line {line}: {text}")


def read_entries(path: Path, key: str) -> list[Entry]:
    """The list under one key. A missing file is an empty list."""
    if not path.exists():
        return []
    try:
        # The loader only builds plain values: it is a SafeLoader that also counts lines.
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    except yaml.MarkedYAMLError as error:
        line = error.problem_mark.line + 1 if error.problem_mark else 1
        raise mistake(path, line, f"this is not valid YAML: {error.problem}") from None
    except yaml.YAMLError as error:
        raise mistake(path, 1, f"this is not valid YAML: {clean(str(error))}") from None
    except UnicodeDecodeError:
        raise mistake(path, 1, "the file is not UTF-8 text") from None
    if data is None or (isinstance(data, Entry) and key in data and data[key] is None):
        return []
    found = data.get(key) if isinstance(data, Entry) else None
    if not isinstance(found, list) or not all(isinstance(item, Entry) for item in found):
        raise mistake(path, 1, f"the file must contain a list called {key}")
    return found


def only_keys(path: Path, entry: Entry, allowed: set[str]) -> None:
    for key in entry:
        if key not in allowed:
            raise mistake(
                path,
                entry.lines[key],
                f"{key} is not known here. Possible: {', '.join(sorted(allowed))}",
            )
