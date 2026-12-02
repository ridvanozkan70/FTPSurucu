from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from ftpsurucu import __version__
from ftpsurucu.config import (
    connections,
    delete_connection,
    find_connection,
    log_dir,
    make_connection,
    mount_root,
    upsert,
)
from ftpsurucu.backend import BackendError
from ftpsurucu.keychain import KeychainError, PasswordNotFound, delete_password, get_password, migrate_password, set_password
from ftpsurucu.service import (
    ROOT,
    connection_status,
    mount_connection,
    preflight,
    reveal,
    serve_payload,
    setup_logging,
    unmount_connection,
)
from ftpsurucu.transfer import explain_ftp_error, export_text, import_text, save_fields


def main(argv: list[str] | None = None) -> int:
    setup_logging()
    parser = argparse.ArgumentParser(
        prog="ftp-surucu",
        description="FTP sunucularını Finder'da yazılabilir klasör olarak bağlar.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""örnekler:
  ftp-surucu ekle --ad NAS --sunucu 192.168.1.20 --kullanici ridvan --bagla
  ftp-surucu liste
  ftp-surucu bagla NAS
  ftp-surucu bagla --hepsi
  ftp-surucu kopar NAS
  ftp-surucu panel
""",
    )
    parser.add_argument("--surum", action="version", version=f"ftp-surucu {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("ekle", aliases=["add"], help="yeni FTP bağlantısı kaydet")
    add.add_argument("--ad", "--name", dest="name", required=True)
    add.add_argument("--sunucu", "--host", dest="host", required=True)
    add.add_argument("--port", type=int, default=21)
    add.add_argument("--kullanici", "--user", dest="username", required=True)
    add.add_argument("--sifre", "--password", dest="password")
    add.add_argument("--yol", "--path", dest="remote_path", default="/")
    add.add_argument("--tls", action="store_true", help="açık FTPS (AUTH TLS)")
    add.add_argument("--tls-implicit", action="store_true", help="kapalı FTPS, genelde port 990")
    add.add_argument("--tls-guvensiz", action="store_true", help="kendinden imzalı sertifikayı kabul et")
    add.add_argument("--kodlama", default="utf-8")
    add.add_argument("--bagla", action="store_true", help="kaydettikten sonra Finder'a bağla")
    add.set_defaults(func=cmd_add)

    listing = commands.add_parser("liste", aliases=["list"], help="bağlantıları göster")
    listing.set_defaults(func=cmd_list)

    status = commands.add_parser("durum", aliases=["status"], help="bağlı diskleri göster")
    status.set_defaults(func=cmd_status)

    mount = commands.add_parser("bagla", aliases=["mount"], help="Finder'da klasör olarak aç")
    mount.add_argument("ad", nargs="?")
    mount.add_argument("--hepsi", "--all", action="store_true")
    mount.add_argument("--sessiz", action="store_true", help="Finder penceresi açma")
    mount.set_defaults(func=cmd_mount)

    unmount = commands.add_parser("kopar", aliases=["unmount"], help="diski ayır")
    unmount.add_argument("ad", nargs="?")
    unmount.add_argument("--hepsi", "--all", action="store_true")
    unmount.set_defaults(func=cmd_unmount)

    remove = commands.add_parser("sil", aliases=["remove"], help="bağlantıyı sil")
    remove.add_argument("ad")
    remove.set_defaults(func=cmd_remove)

    test = commands.add_parser("dene", aliases=["test"], help="FTP'ye girip kök klasörü say")
    test.add_argument("ad")
    test.set_defaults(func=cmd_test)

    password = commands.add_parser("sifre", aliases=["password"], help="kayıtlı şifreyi değiştir")
    password.add_argument("ad")
    password.add_argument("--sifre", dest="password")
    password.set_defaults(func=cmd_password)

    open_cmd = commands.add_parser("ac", aliases=["open"], help="bağlı klasörü Finder'da aç")
    open_cmd.add_argument("ad")
    open_cmd.set_defaults(func=cmd_open)

    panel = commands.add_parser("panel", aliases=["ui"], help="bağlantı penceresini aç")
    panel.set_defaults(func=cmd_panel)

    startup = commands.add_parser("acilis", aliases=["login"], help="oturum açılınca diskleri bağla")
    startup.set_defaults(func=lambda _args: cmd_startup(True))
    shutdown = commands.add_parser("acilis-kapat", help="oturum açılışındaki bağlamayı kaldır")
    shutdown.set_defaults(func=lambda _args: cmd_startup(False))

    serve = commands.add_parser("serve", help=argparse.SUPPRESS)
    serve.set_defaults(func=cmd_serve)

    check = commands.add_parser("selftest", help="yerel denemeyi çalıştır")
    check.add_argument("--mount", action="store_true")
    check.set_defaults(func=cmd_selftest)

    machine = commands.add_parser("json", help=argparse.SUPPRESS)
    machine.add_argument("action")
    machine.set_defaults(func=cmd_json)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nDurduruldu.")
        return 130
    except KeyError as exc:
        print(f"Bağlantı yok: {exc}", file=sys.stderr)
        return 1
    except (ValueError, KeychainError, RuntimeError, BackendError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


def cmd_add(args) -> int:
    tls = "implicit" if args.tls_implicit else "explicit" if args.tls else "off"
    record = make_connection(
        name=args.name,
        host=args.host,
        username=args.username,
        port=args.port,
        remote_path=args.remote_path,
        tls=tls,
        tls_insecure=args.tls_guvensiz,
        encoding=args.kodlama,
    )
    password = _password(args.password)
    if args.bagla:
        print(preflight(record, password, attempts=1))
    set_password(record["id"], password)
    upsert(record)
    print(f"Kaydedildi: {record['name']}")
    if args.bagla:
        point = mount_connection(record, password, open_finder=True)
        print(f"Bağlandı: {point}")
    return 0


def cmd_list(_args) -> int:
    items = connections()
    if not items:
        print("Kayıtlı FTP yok. FTP Sürücü uygulamasını aç ya da şunu çalıştır:")
        print("ftp-surucu ekle --ad Ad --sunucu sunucu --kullanici kullanici")
        return 0
    for record in items:
        status = connection_status(record)
        mark = "bağlı" if status["mounted"] else "kapalı"
        where = status["mount_point"] or str(mount_root() / record["name"])
        print(f"{status['name']}\t{mark}\t{status['username']}@{status['host']}:{status['port']}\t{where}")
        if status["error"]:
            print(f"  hata: {status['error']}")
    return 0


def cmd_status(_args) -> int:
    print(f"Klasör kökü: {mount_root()}")
    print(f"Günlük: {log_dir() / 'ftp-surucu.log'}")
    return cmd_list(_args)


def cmd_mount(args) -> int:
    records = _selected(args.ad, args.hepsi)
    failed = 0
    for record in records:
        try:
            password = get_password(record["id"])
            point = mount_connection(record, password, open_finder=not args.sessiz)
            print(f"Bağlandı: {record['name']} → {point}")
        except (KeychainError, RuntimeError, BackendError) as exc:
            failed += 1
            print(f"{record['name']}: {exc}", file=sys.stderr)
            if not args.hepsi:
                return 1
    return 1 if failed else 0


def cmd_unmount(args) -> int:
    records = _selected(args.ad, args.hepsi)
    for record in records:
        unmount_connection(record)
        print(f"Ayrıldı: {record['name']}")
    return 0


def cmd_remove(args) -> int:
    record = find_connection(args.ad)
    if connection_status(record)["mounted"]:
        unmount_connection(record)
    delete_password(record["id"])
    delete_connection(record["id"])
    print(f"Silindi: {record['name']}")
    return 0


def cmd_test(args) -> int:
    record = find_connection(args.ad)
    summary = preflight(record, get_password(record["id"]), attempts=1)
    print(f"{record['name']}: kök klasörde {summary}.")
    return 0


def cmd_password(args) -> int:
    record = find_connection(args.ad)
    set_password(record["id"], _password(args.password))
    print(f"Şifre güncellendi: {record['name']}")
    return 0


def cmd_open(args) -> int:
    record = find_connection(args.ad)
    status = connection_status(record)
    if not status["mounted"]:
        raise RuntimeError(f"{record['name']} bağlı değil. Önce: ftp-surucu bagla {record['name']}")
    reveal(Path(status["mount_point"]))
    print(status["mount_point"])
    return 0


def cmd_panel(_args) -> int:
    from ftpsurucu.panel import run_panel

    return run_panel()


def cmd_serve(_args) -> int:
    raw = sys.stdin.buffer.read()
    if not raw.strip():
        print("Bağlantı bilgisi gelmedi.", file=sys.stderr)
        return 2
    try:
        payload = json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        print("Bağlantı bilgisi okunamadı.", file=sys.stderr)
        return 2
    return serve_payload(payload)


def cmd_startup(enable: bool) -> int:
    plist = Path.home() / "Library" / "LaunchAgents" / "com.ftpsurucu.bagla.plist"
    domain = f"gui/{__import__('os').getuid()}"
    if not enable:
        __import__("subprocess").run(["/bin/launchctl", "bootout", domain, str(plist)], capture_output=True)
        if plist.exists():
            plist.unlink()
        print("Açılışta bağlama kapatıldı.")
        return 0
    launcher = ROOT / "ftp-surucu"
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.ftpsurucu.bagla</string>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
    <string>{launcher}</string>
    <string>bagla</string>
    <string>--hepsi</string>
    <string>--sessiz</string>
  </array>
</dict>
</plist>
""".format(launcher=escape(str(launcher))),
        encoding="utf-8",
    )
    import subprocess

    subprocess.run(["/bin/launchctl", "bootout", domain, str(plist)], capture_output=True)
    result = subprocess.run(["/bin/launchctl", "bootstrap", domain, str(plist)], capture_output=True, text=True)
    if result.returncode != 0:
        print("Açılış dosyası yazıldı. Oturumu yeniden açınca diskler bağlanır.")
        if result.stderr.strip():
            print(result.stderr.strip())
        return 0
    print("Açılışta kayıtlı FTP diskleri bağlanacak.")
    return 0


def cmd_json(args) -> int:
    try:
        raw = sys.stdin.buffer.read()
        body = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        if not isinstance(body, dict):
            raise ValueError("istek gövdesi nesne olmalı")
        result = _json_action(args.action, body)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _json_action(action: str, body: dict) -> dict:
    if action == "liste":
        return {"connections": [connection_status(record) for record in connections()]}
    if action == "anahtarlik-guncelle":
        failed = []
        for record in connections():
            try:
                migrate_password(record["id"])
            except KeychainError:
                failed.append(record["name"])
        return {"failed": failed}
    if action == "dene":
        draft = _draft(body)
        try:
            summary = preflight(draft, body.get("password") or "", attempts=1)
        except Exception as exc:
            detail = explain_ftp_error(exc, draft["host"], int(draft["port"]))
            raise RuntimeError(f"{detail} Denenen kullanıcı: {draft['username']}") from exc
        return {"ok": True, "message": f"Bağlantı tamam. {draft['username']} ile girildi, kök klasörde {summary}."}
    if action == "oku":
        record = find_connection(str(body.get("id") or body.get("name") or ""))
        try:
            password = get_password(record["id"])
        except PasswordNotFound:
            password = ""
        return {
            "ok": True,
            "connection": {
                "id": record["id"],
                "name": record["name"],
                "host": record["host"],
                "port": record["port"],
                "username": record["username"],
                "password": password,
                "remote_path": record.get("remote_path") or "/",
                "tls": record.get("tls") or "off",
                "tls_insecure": bool(record.get("tls_insecure")),
            },
        }
    if action == "disa":
        return {"ok": True, "text": export_text(include_passwords=body.get("include_passwords") is True)}
    if action == "ice":
        return import_text(body.get("text") or "")
    if action == "ekle":
        record, updated = save_fields(
            {
                "id": body.get("id") or "",
                "name": body.get("name", ""),
                "host": body.get("host", ""),
                "username": body.get("username", ""),
                "port": int(body.get("port") or 21),
                "remote_path": body.get("remote_path") or "/",
                "tls": body.get("tls") or "off",
                "tls_insecure": bool(body.get("tls_insecure")),
                "encoding": body.get("encoding") or "utf-8",
            },
            body.get("password") or "",
        )
        point = ""
        warning = ""
        if body.get("mount"):
            try:
                point = str(mount_connection(record, body.get("password") or "", open_finder=True))
            except Exception as exc:
                warning = explain_ftp_error(exc, record["host"], int(record["port"]))
        message = "Güncellendi." if updated else "Kaydedildi."
        if point:
            message = f"{message} Finder'da açıldı: {point}"
        elif warning:
            message = f"{message} Bağlanamadı: {warning}"
        return {"ok": not warning, "saved": True, "id": record["id"], "mount_point": point, "warning": warning, "message": message}
    record = find_connection(str(body.get("id") or body.get("name") or ""))
    if action == "bagla":
        try:
            point = mount_connection(record, get_password(record["id"]), open_finder=not body.get("silent"))
        except Exception as exc:
            raise RuntimeError(explain_ftp_error(exc, record["host"], int(record["port"]))) from exc
        return {"ok": True, "mount_point": str(point), "message": f"Bağlandı: {point}"}
    if action == "kopar":
        unmount_connection(record)
        return {"ok": True, "message": f"Ayrıldı: {record['name']}"}
    if action == "ac":
        status = connection_status(record)
        if not status["mounted"]:
            raise RuntimeError("Önce diski bağla")
        reveal(Path(status["mount_point"]))
        return {"ok": True, "mount_point": status["mount_point"], "message": status["mount_point"]}
    if action == "sil":
        if connection_status(record)["mounted"]:
            unmount_connection(record)
        delete_password(record["id"])
        delete_connection(record["id"])
        return {"ok": True, "message": f"Silindi: {record['name']}"}
    if action == "sifre":
        set_password(record["id"], body.get("password") or "")
        return {"ok": True, "message": "Şifre güncellendi."}
    raise ValueError("bilinmeyen işlem")


def _draft(body: dict) -> dict:
    return {
        "host": (body.get("host") or "").strip(),
        "port": int(body.get("port") or 21),
        "username": (body.get("username") or "").strip(),
        "remote_path": body.get("remote_path") or "/",
        "tls": body.get("tls") or "off",
        "tls_insecure": bool(body.get("tls_insecure")),
        "encoding": "utf-8",
    }


def cmd_selftest(args) -> int:
    from ftpsurucu.selftest import run

    return run(mount=args.mount)


def _selected(name: str | None, all_items: bool) -> list[dict]:
    if all_items:
        items = connections()
        if not items:
            raise RuntimeError("Kayıtlı FTP yok.")
        return items
    if not name:
        raise RuntimeError("Bir bağlantı adı yaz ya da --hepsi kullan.")
    return [find_connection(name)]


def _password(given: str | None) -> str:
    if given is not None:
        return given
    if not sys.stdin.isatty():
        raise RuntimeError("Şifre gerekli. Komuta --sifre ekle.")
    return getpass.getpass("Şifre: ")
