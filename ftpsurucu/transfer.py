from __future__ import annotations

from ftpsurucu.config import find_connection, make_connection, upsert, validate
from ftpsurucu.paths import normalize
from ftpsurucu.keychain import PasswordNotFound, get_password, set_password


def export_text(*, include_passwords: bool = False) -> str:
    from ftpsurucu.config import connections

    lines = [
        "# Her boş satır yeni bir FTP başlatır.",
        "# Tek satır biçimi: ad;sunucu;port;kullanici;sifre;yol",
        "",
    ]
    if include_passwords:
        lines.insert(1, "# Bu metin şifreleri açık biçimde içerebilir.")
    blocks: list[str] = []
    for record in connections():
        fields = [
            f"ad={record['name']}",
            f"sunucu={record['host']}",
            f"port={record['port']}",
            f"kullanici={record['username']}",
            f"yol={record.get('remote_path') or '/'}",
            f"tls={record.get('tls') or 'off'}",
            f"tls_insecure={str(bool(record.get('tls_insecure'))).lower()}",
            f"encoding={record.get('encoding') or 'utf-8'}",
        ]
        if include_passwords:
            try:
                fields.insert(4, f"sifre={get_password(record['id'])}")
            except PasswordNotFound:
                pass
        blocks.append("\n".join(fields))
    if not blocks:
        blocks.append("\n".join(["ad=", "sunucu=", "port=21", "kullanici=", "sifre=", "yol=/", "tls=off"]))
    return "\n".join(lines) + "\n\n".join(blocks) + "\n"


def import_text(text: str) -> dict:
    records, problems = parse_records(text)
    if not records and problems:
        raise ValueError("\n".join(problems))
    if not records:
        raise ValueError("İçe aktarılacak FTP satırı yok.")
    added = 0
    updated = 0
    for record, password in records:
        _, was_update = save_fields(record, password)
        if was_update:
            updated += 1
        else:
            added += 1
    message = f"{added} yeni kayıt, {updated} güncelleme."
    if problems:
        message += " Atlananlar: " + " ".join(problems)
    return {"ok": True, "added": added, "updated": updated, "message": message}


def parse_records(text: str) -> tuple[list[tuple[dict, str | None]], list[str]]:
    records: list[tuple[dict, str | None]] = []
    problems: list[str] = []
    block: list[str] = []

    def flush() -> None:
        if not block:
            return
        try:
            parsed = _from_pairs(block)
            if parsed is not None:
                records.append(parsed)
        except ValueError as exc:
            problems.append(str(exc))
        block.clear()

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            flush()
            continue
        if "=" not in line and ";" in line:
            flush()
            try:
                parsed = _from_semicolon(line)
                if parsed is not None:
                    records.append(parsed)
            except ValueError as exc:
                problems.append(str(exc))
            continue
        block.append(line)
    flush()
    return records, problems


def save_fields(fields: dict, password: str | None) -> tuple[dict, bool]:
    name = (fields.get("name") or "").strip()
    record_id = (fields.get("id") or "").strip()
    existing = None
    if record_id:
        try:
            existing = find_connection(record_id)
        except KeyError:
            existing = None
    if existing is None:
        existing = _existing_name(name)
    elif (other := _existing_name(name)) and other["id"] != existing["id"]:
        raise ValueError(f"Bu ad zaten var: {name}")
    if existing:
        record = dict(existing)
        record.update(
            {
                "name": name,
                "host": (fields.get("host") or "").strip(),
                "port": int(fields.get("port") or 21),
                "username": (fields.get("username") or "").strip(),
                "remote_path": normalize(fields.get("remote_path") or "/"),
                "tls": _tls(fields.get("tls") or "off"),
                "tls_insecure": bool(fields.get("tls_insecure")),
                "encoding": fields.get("encoding") or existing.get("encoding") or "utf-8",
            }
        )
        validate(record)
        if password is not None:
            set_password(record["id"], password)
        upsert(record)
        return record, True
    record = make_connection(
        name=name,
        host=fields.get("host") or "",
        username=fields.get("username") or "",
        port=int(fields.get("port") or 21),
        remote_path=fields.get("remote_path") or "/",
        tls=_tls(fields.get("tls") or "off"),
        tls_insecure=bool(fields.get("tls_insecure")),
        encoding=fields.get("encoding") or "utf-8",
    )
    set_password(record["id"], password if password is not None else "")
    upsert(record)
    return record, False


def explain_ftp_error(exc: Exception, host: str, port: int) -> str:
    text = str(exc).lower()
    if "readline" in text or "bağlantısı koptu" in text:
        return f"{host}:{port} cevap vermedi. Bağlantı koptu."
    if any(word in text for word in ("timed out", "timeout", "no route", "unreachable", "nodename", "name or service")):
        return f"{host}:{port} cevap vermedi. Cihaz açık mı, adres ve port doğru mu, aynı ağda mısın?"
    if "refused" in text or "errno 61" in text:
        return f"{host}:{port} bağlantıyı reddetti. Bu adreste FTP servisi kapalı olabilir."
    if "girişi başarısız" in text or "530" in text:
        return f"Sunucuya ulaşıldı, kullanıcı veya şifre kabul edilmedi. {exc}"
    return str(exc)


def _existing_name(name: str) -> dict | None:
    try:
        found = find_connection(name)
    except KeyError:
        return None
    if found["name"].casefold() == name.casefold():
        return found
    return None


def _from_pairs(lines: list[str]) -> tuple[dict, str | None] | None:
    values: dict[str, str] = {}
    for line in lines:
        key, _, value = line.partition("=")
        values[_key(key.strip())] = value.strip()
    if not any(values.get(key) for key in ("name", "host", "username")):
        return None
    return _record(values), values.get("password")


def _from_semicolon(line: str) -> tuple[dict, str] | None:
    parts = [part.strip() for part in line.split(";")]
    if len(parts) < 4:
        raise ValueError("Tek satırlı kayıtta eksik alan var.")
    if len(parts) >= 5 and parts[2].isdigit():
        name, host, port, username, password = parts[:5]
        remote = parts[5] if len(parts) > 5 and parts[5] else "/"
        tls = parts[6] if len(parts) > 6 and parts[6] else "off"
    else:
        name, host, username, password = parts[:4]
        port = "21"
        remote = parts[4] if len(parts) > 4 and parts[4] else "/"
        tls = "off"
    if not name and not host and not username:
        return None
    return _record(
        {
            "name": name,
            "host": host,
            "port": port,
            "username": username,
            "remote_path": remote,
            "tls": tls,
        }
    ), password


def _record(values: dict[str, str]) -> dict:
    return {
        "name": values.get("name", ""),
        "host": values.get("host", ""),
        "port": int(values.get("port") or 21),
        "username": values.get("username", ""),
        "remote_path": values.get("remote_path") or "/",
        "tls": _tls(values.get("tls") or "off"),
        "tls_insecure": values.get("tls_insecure", "").lower() in {"1", "evet", "true", "yes"},
        "encoding": values.get("encoding", ""),
    }


def _key(name: str) -> str:
    table = {
        "ad": "name",
        "name": "name",
        "sunucu": "host",
        "host": "host",
        "port": "port",
        "kullanici": "username",
        "kullanıcı": "username",
        "user": "username",
        "username": "username",
        "sifre": "password",
        "şifre": "password",
        "password": "password",
        "yol": "remote_path",
        "path": "remote_path",
        "klasor": "remote_path",
        "klasör": "remote_path",
        "tls": "tls",
        "sifreleme": "tls",
        "şifreleme": "tls",
    }
    return table.get(name.casefold(), name.casefold())


def _tls(value: str) -> str:
    text = value.strip().casefold()
    if text in {"", "off", "yok", "ftp", "duz", "düz"}:
        return "off"
    if text in {"explicit", "ftps", "acik", "açık"}:
        return "explicit"
    if text in {"implicit", "990"}:
        return "implicit"
    return value.strip() or "off"
