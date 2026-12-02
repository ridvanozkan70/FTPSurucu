from __future__ import annotations

import fcntl
import json
import os
import uuid
from pathlib import Path

from ftpsurucu.paths import normalize


def data_dir() -> Path:
    override = os.environ.get("FTPSURUCU_DIR")
    if override:
        return Path(override)
    return Path.home() / "Library" / "Application Support" / "FtpSurucu"


def mount_root() -> Path:
    override = os.environ.get("FTPSURUCU_MOUNT_ROOT")
    if override:
        return Path(override)
    return Path.home() / "FTP"


def log_dir() -> Path:
    override = os.environ.get("FTPSURUCU_LOG_DIR")
    if override:
        return Path(override)
    return Path.home() / "Library" / "Logs" / "FtpSurucu"


def config_path() -> Path:
    return data_dir() / "connections.json"


def load_store() -> dict:
    path = config_path()
    if not path.exists():
        return {"version": 1, "connections": []}
    with path.open("r", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_SH)
        raw = handle.read()
    if not raw.strip():
        return {"version": 1, "connections": []}
    data = json.loads(raw)
    data.setdefault("version", 1)
    data.setdefault("connections", [])
    return data


def save_store(data: dict) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(".lock")
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(path)


def connections() -> list[dict]:
    return list(load_store()["connections"])


def find_connection(name_or_id: str) -> dict:
    needle = name_or_id.casefold()
    for record in connections():
        if record["id"] == name_or_id or record["name"].casefold() == needle:
            return record
    raise KeyError(name_or_id)


def upsert(record: dict) -> dict:
    data = load_store()
    items = data["connections"]
    for index, current in enumerate(items):
        if current["id"] == record["id"]:
            items[index] = record
            break
    else:
        items.append(record)
    save_store(data)
    return record


def delete_connection(name_or_id: str) -> dict:
    found = find_connection(name_or_id)
    data = load_store()
    data["connections"] = [item for item in data["connections"] if item["id"] != found["id"]]
    save_store(data)
    return found


def make_connection(
    name: str,
    host: str,
    username: str,
    port: int = 21,
    remote_path: str = "/",
    tls: str = "off",
    tls_insecure: bool = False,
    encoding: str = "utf-8",
) -> dict:
    record = {
        "id": str(uuid.uuid4()),
        "name": (name or "").strip(),
        "host": (host or "").strip(),
        "port": int(port),
        "username": (username or "").strip(),
        "remote_path": normalize(remote_path or "/"),
        "tls": tls or "off",
        "tls_insecure": bool(tls_insecure),
        "encoding": (encoding or "utf-8").strip() or "utf-8",
    }
    validate(record)
    if any(item["name"].casefold() == record["name"].casefold() for item in connections()):
        raise ValueError(f"Bu ad zaten var: {record['name']}")
    return record


def validate(record: dict) -> None:
    name = record.get("name", "")
    if not name or name in {".", ".."} or "/" in name or "\x00" in name:
        raise ValueError("Bağlantı adı boş olamaz ve / içeremez")
    host = record.get("host", "")
    if not host or any(char in host for char in " /\t"):
        raise ValueError("Sunucu adresi geçersiz")
    port = int(record.get("port", 0))
    if port < 1 or port > 65535:
        raise ValueError("Port 1 ile 65535 arasında olmalı")
    if not record.get("username"):
        raise ValueError("Kullanıcı adı gerekli")
    if record.get("tls") not in {"off", "explicit", "implicit"}:
        raise ValueError("Şifreleme off, explicit veya implicit olabilir")
    try:
        "ç".encode(record.get("encoding") or "utf-8")
    except LookupError as exc:
        raise ValueError("Karakter kodlaması tanınmıyor") from exc
