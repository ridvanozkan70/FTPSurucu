from __future__ import annotations

import unicodedata


def normalize(path: str) -> str:
    if path is None or path == "":
        return "/"
    parts: list[str] = []
    for part in str(path).replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    if not parts:
        return "/"
    return "/" + "/".join(parts)


def split(path: str) -> tuple[str, str]:
    path = normalize(path)
    if path == "/":
        return "/", ""
    parent, _, name = path.rpartition("/")
    return (parent or "/"), name


def join(path: str, name: str) -> str:
    path = normalize(path)
    if path == "/":
        return "/" + name
    return path + "/" + name


def names_equal(left: str, right: str) -> bool:
    return unicodedata.normalize("NFC", left) == unicodedata.normalize("NFC", right)


def is_within(path: str, parent: str) -> bool:
    path = normalize(path)
    parent = normalize(parent)
    if parent == "/":
        return path != "/"
    return path == parent or path.startswith(parent + "/")
