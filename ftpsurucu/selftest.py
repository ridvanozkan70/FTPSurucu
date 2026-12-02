from __future__ import annotations

import base64
import secrets
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import traceback
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from ftpsurucu.backend import FtpBackend, MemoryBackend
from ftpsurucu.listing import parse_list
from ftpsurucu.service import mount_dav
from ftpsurucu.webdav import DAV_USERNAME, serve_webdav


class Failure(Exception):
    pass


def run(mount: bool = False) -> int:
    checks = [
        test_listing,
        test_webdav,
        test_webdav_auth,
        test_ftp,
    ]
    if mount:
        checks.append(test_mount_ftp)
    failed = 0
    for check in checks:
        try:
            check()
            print(f"tamam  {check.__name__}")
        except Exception as exc:
            failed += 1
            print(f"hata  {check.__name__}: {exc}")
            traceback.print_exc()
    if failed:
        print(f"{failed} deneme başarısız")
        return 1
    print("bütün denemeler geçti")
    return 0


def test_listing() -> None:
    now = datetime(2026, 10, 19, 12, 0)
    text = "\n".join(
        [
            "total 16",
            "-rw-r--r--  1 user group           12 Oct 19 10:35 çalışma.txt",
            "drwxr-xr-x  2 user group         4096 Jan  2  2024 klasor",
            "lrwxrwxrwx  1 user group           11 Oct 19 10:00 link -> hedef",
            "-rw-r--r--  1 user group            4 Oct  1 09:05 spaced name.txt",
            "10-19-26  10:35AM                 12 dos.txt",
            "10-19-26  10:35AM       <DIR>          DosKlasor",
        ]
    )
    found = {item["name"]: item for item in parse_list(text, now)}
    expect(found["çalışma.txt"]["size"] == 12 and not found["çalışma.txt"]["is_dir"], "unix dosya")
    expect(found["klasor"]["is_dir"] and found["klasor"]["mtime"].year == 2024, "unix klasör")
    expect(found["link"]["name"] == "link" and not found["link"]["is_dir"], "sembolik bağ")
    expect(found["spaced name.txt"]["size"] == 4, "boşluklu ad")
    expect(found["dos.txt"]["size"] == 12 and not found["dos.txt"]["is_dir"], "dos dosya")
    expect(found["DosKlasor"]["is_dir"], "dos klasör")
    expect("hedef" not in found, "bağ hedefi listeye girmemeli")


def test_webdav() -> None:
    backend = MemoryBackend()
    server = serve_webdav(backend)
    port = server.server_address[1]
    try:
        status, headers, _body = request("OPTIONS", port, "/")
        expect(status == 200, f"OPTIONS {status}")
        dav = headers.get("DAV", "")
        expect("1" in dav and "2" in dav, f"DAV başlığı: {dav}")

        status, _headers, body = request("PROPFIND", port, "/", headers={"Depth": "0"})
        expect(status == 207 and b"<D:collection" in body, "kök klasör")

        status, _headers, _body = request("MKCOL", port, "/isler")
        expect(status == 201, f"MKCOL {status}")
        status, _headers, _body = request("PUT", port, "/isler/merhaba.txt", b"selam")
        expect(status in (201, 204), f"PUT {status}")
        status, _headers, body = request("GET", port, "/isler/merhaba.txt")
        expect(status == 200 and body == b"selam", "GET")

        status, _headers, body = request("PROPFIND", port, "/isler", headers={"Depth": "1"})
        expect(b"merhaba.txt" in body and b"getcontentlength" in body, "liste")

        status, headers, _body = request("LOCK", port, "/isler/yeni.txt")
        expect(status == 201, f"LOCK {status}")
        token = headers.get("Lock-Token", "").strip("<>")
        expect(token.startswith("opaquelocktoken:"), token)
        status, _headers, _body = request(
            "PUT",
            port,
            "/isler/yeni.txt",
            b"kilitli",
            headers={"If": f"(<{token}>)"},
        )
        expect(status in (201, 204), f"kilitli PUT {status}")
        request("UNLOCK", port, "/isler/yeni.txt", headers={"Lock-Token": f"<{token}>"})

        status, _headers, _body = request(
            "MOVE",
            port,
            "/isler/merhaba.txt",
            headers={"Destination": f"http://127.0.0.1:{port}/isler/tasindi.txt"},
        )
        expect(status in (201, 204), f"MOVE {status}")
        status, _headers, body = request("GET", port, "/isler/tasindi.txt")
        expect(body == b"selam", "taşınan dosya")

        name = quote_path("/isler/dosya adı.txt")
        status, _headers, _body = request("PUT", port, name, "içerik".encode("utf-8"))
        expect(status in (201, 204), f"türkçe PUT {status}")
        status, _headers, body = request("GET", port, name)
        expect(body.decode("utf-8") == "içerik", "türkçe GET")

        status, _headers, _body = request("DELETE", port, "/isler/tasindi.txt")
        expect(status == 204, f"DELETE {status}")
        status, _headers, _body = request("GET", port, "/isler/tasindi.txt")
        expect(status == 404, "silinen dosya")
    finally:
        server.shutdown()
        server.server_close()
        backend.close()


def test_webdav_auth() -> None:
    backend = MemoryBackend()
    password = secrets.token_urlsafe(32)
    server = serve_webdav(backend, password=password)
    port = server.server_address[1]
    credential = base64.b64encode(f"{DAV_USERNAME}:{password}".encode("ascii")).decode("ascii")
    auth = {"Authorization": "Basic " + credential}
    try:
        for method in ("OPTIONS", "GET", "PROPFIND", "PUT", "DELETE", "LOCK"):
            status, headers, _body = request(method, port, "/blocked")
            expect(status == 401 and "Basic" in headers.get("WWW-Authenticate", ""), f"{method} {status}")
        status, _headers, _body = request("PROPFIND", port, "/", headers={"Authorization": "Basic invalid"})
        expect(status == 401, "geçersiz şifre reddedilmeli")
        status, _headers, _body = request("PROPFIND", port, "/", headers={**auth, "Host": "wrong.example"})
        expect(status == 403, "geçersiz Host reddedilmeli")
        status, _headers, _body = request("PUT", port, "/ready", data=b"ok", headers=auth)
        expect(status == 201 and backend.stat("/blocked") is None, "yalnız yetkili yazma")
        status, _headers, body = request("GET", port, "/ready", headers=auth)
        expect(status == 200 and body == b"ok", "yetkili okuma")
    finally:
        server.shutdown()
        server.server_close()


def test_ftp() -> None:
    with tempfile.TemporaryDirectory() as folder:
        server = TestFtp(Path(folder))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            _exercise_ftp(port, server)
            server.allow_mlsd = False
            backend = FtpBackend("127.0.0.1", port, "ridvan", "gizli", timeout=10)
            try:
                backend.write_from("/listeden.txt", _Bytes(b"abc"))
                names = [item.name for item in backend.listdir("/")]
                expect("listeden.txt" in names, f"LIST yedeği: {names}")
            finally:
                backend.close()
        finally:
            server.shutdown()
            server.server_close()


def test_mount_ftp() -> None:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        server = TestFtp(root)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        points = []
        web = None
        try:
            backend = FtpBackend("127.0.0.1", server.server_address[1], "ridvan", "gizli", timeout=20)
            password = secrets.token_urlsafe(32)
            web = serve_webdav(backend, password=password)
            point = Path(tempfile.mkdtemp(prefix="ftpsurucu-"))
            points.append(point)
            _mount(web.server_address[1], point, "FtpDeneme", password)
            _exercise_mount(point)
            written = root / "merhaba.txt"
            expect(written.read_text(encoding="utf-8") == "selam\n", "FTP köküne yazılmadı")
            second = Path(tempfile.mkdtemp(prefix="ftpsurucu-"))
            points.append(second)
            second_password = secrets.token_urlsafe(32)
            other = serve_webdav(MemoryBackend(), password=second_password)
            try:
                _mount(other.server_address[1], second, "FtpDeneme2", second_password)
                (second / "ikinci.txt").write_text("iki\n", encoding="utf-8")
                expect((second / "ikinci.txt").read_text(encoding="utf-8") == "iki\n", "ikinci disk")
            finally:
                other.shutdown()
                other.server_close()
        finally:
            for point in points:
                _unmount(point)
            if web is not None:
                web.shutdown()
                web.server_close()
            server.shutdown()
            server.server_close()


def _exercise_ftp(port: int, server: TestFtp) -> None:
    backend = FtpBackend("127.0.0.1", port, "ridvan", "gizli", timeout=10)
    try:
        backend.mkdir("/isler")
        backend.write_from("/isler/a.txt", _Bytes("merhaba".encode("utf-8")))
        backend.write_from("/isler/dosya adı.txt", _Bytes("iç".encode("utf-8")))
        names = sorted(item.name for item in backend.listdir("/isler"))
        expect(names == ["a.txt", "dosya adı.txt"], str(names))
        blob = _Bytes()
        backend.read_into("/isler/a.txt", blob)
        expect(blob.getvalue() == b"merhaba", "okuma")
        backend.rename("/isler/a.txt", "/isler/b.txt")
        expect(backend.stat("/isler/b.txt") is not None, "yeniden adlandırma")
        backend.remove_file("/isler/b.txt")
        backend.remove_file("/isler/dosya adı.txt")
        backend.remove_dir("/isler")
        expect(backend.listdir("/") == [], "kök boşalmadı")
        expect(server.allow_mlsd, "mlsd açık kalmalı")
    finally:
        backend.close()


def _exercise_mount(point: Path) -> None:
    def work() -> None:
        target = point / "merhaba.txt"
        target.write_text("selam\n", encoding="utf-8")
        expect(target.read_text(encoding="utf-8") == "selam\n", "disk okuma")
        folder = point / "klasor"
        folder.mkdir()
        (folder / "a.txt").write_bytes(b"abc")
        expect(sorted(path.name for path in point.iterdir() if not path.name.startswith(".")) == ["klasor", "merhaba.txt"], "liste")
        (folder / "a.txt").rename(point / "b.txt")
        expect((point / "b.txt").read_bytes() == b"abc", "disk taşıma")
        (point / "b.txt").unlink()
        folder.rmdir()

    _within(work, 40)


def _mount(port: int, point: Path, volume: str, password: str) -> None:
    result = mount_dav(port, point, volume, password)
    if result.returncode != 0:
        raise Failure((result.stderr or result.stdout or f"mount kodu {result.returncode}").strip())


def _unmount(point: Path) -> None:
    subprocess.run(["/usr/sbin/diskutil", "unmount", "force", str(point)], capture_output=True, text=True)
    subprocess.run(["/sbin/umount", "-f", str(point)], capture_output=True, text=True)
    shutil.rmtree(point, ignore_errors=True)


def _within(work, seconds: float) -> None:
    box: dict = {}

    def run() -> None:
        try:
            work()
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise Failure("disk işlemi zaman aşımına uğradı")
    if "error" in box:
        raise box["error"]


def request(method: str, port: int, path: str, data: bytes | None = None, headers: dict | None = None):
    call = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers=headers or {},
        method=method,
    )
    try:
        with urllib.request.urlopen(call, timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def quote_path(path: str) -> str:
    from urllib.parse import quote

    return "/" + "/".join(quote(part, safe="") for part in path.strip("/").split("/"))


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


class _Bytes:
    def __init__(self, data: bytes = b"") -> None:
        self._data = data
        self._offset = 0

    def read(self, amount: int = -1) -> bytes:
        if amount < 0 or self._offset + amount > len(self._data):
            amount = len(self._data) - self._offset
        chunk = self._data[self._offset:self._offset + amount]
        self._offset += len(chunk)
        return chunk

    def write(self, data: bytes) -> None:
        self._data += data

    def getvalue(self) -> bytes:
        return self._data


class TestFtp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, root: Path) -> None:
        super().__init__(("127.0.0.1", 0), FtpSession)
        self.root = root
        self.allow_mlsd = True


class FtpSession(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.cwd = "/"
        self.rnfr: Path | None = None
        self.pasv: socket.socket | None = None
        self._send("220 test ftp")
        while True:
            line = self.rfile.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if not text:
                continue
            command, _, arg = text.partition(" ")
            method = getattr(self, "cmd_" + command.upper(), None)
            if method is None:
                self._send("502 desteklenmiyor")
                continue
            method(arg)
            if command.upper() == "QUIT":
                break
        if self.pasv is not None:
            self.pasv.close()

    def cmd_USER(self, _arg: str) -> None:
        self._send("331 şifre")

    def cmd_PASS(self, _arg: str) -> None:
        self._send("230 giriş tamam")

    def cmd_SYST(self, _arg: str) -> None:
        self._send("215 UNIX Type: L8")

    def cmd_FEAT(self, _arg: str) -> None:
        self._send("211-Features")
        self._send(" MLSD")
        self._send(" SIZE")
        self._send(" UTF8")
        self._send("211 End")

    def cmd_OPTS(self, _arg: str) -> None:
        self._send("200 tamam")

    def cmd_TYPE(self, _arg: str) -> None:
        self._send("200 tip")

    def cmd_NOOP(self, _arg: str) -> None:
        self._send("200 tamam")

    def cmd_PWD(self, _arg: str) -> None:
        self._send(f'257 "{self.cwd}"')

    def cmd_CWD(self, arg: str) -> None:
        virtual, local = self._resolve(arg)
        if not local.is_dir():
            self._send("550 yok")
            return
        self.cwd = virtual
        self._send("250 tamam")

    def cmd_PASV(self, _arg: str) -> None:
        if self.pasv is not None:
            self.pasv.close()
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        sock.settimeout(20)
        port = sock.getsockname()[1]
        high, low = divmod(port, 256)
        self.pasv = sock
        self._send(f"227 Entering Passive Mode (127,0,0,1,{high},{low})")

    def cmd_MLSD(self, arg: str) -> None:
        if not self.server.allow_mlsd:
            self._send("500 MLSD yok")
            return
        _virtual, local = self._resolve(arg)
        if not local.is_dir():
            self._send("550 yok")
            return
        lines = []
        for child in sorted(local.iterdir(), key=lambda item: item.name):
            kind = "dir" if child.is_dir() else "file"
            stamp = datetime.fromtimestamp(child.stat().st_mtime).strftime("%Y%m%d%H%M%S")
            size = "" if child.is_dir() else f"size={child.stat().st_size};"
            lines.append(f"type={kind};{size}modify={stamp}; {child.name}")
        payload = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode("utf-8")
        self._data(payload)

    def cmd_LIST(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        if not local.is_dir():
            self._send("550 yok")
            return
        lines = []
        for child in sorted(local.iterdir(), key=lambda item: item.name):
            kind = "d" if child.is_dir() else "-"
            perms = "rwxr-xr-x" if child.is_dir() else "rw-r--r--"
            moment = datetime.fromtimestamp(child.stat().st_mtime)
            size = child.stat().st_size
            month = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")[moment.month - 1]
            lines.append(
                f"{kind}{perms}  1 user group {size:12d} {month} {moment.day:2d} {moment.strftime('%H:%M')} {child.name}"
            )
        payload = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode("utf-8")
        self._data(payload)

    def cmd_RETR(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        if not local.is_file():
            self._send("550 yok")
            return
        self._data(local.read_bytes())

    def cmd_STOR(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        local.parent.mkdir(parents=True, exist_ok=True)
        self._send("150 geliyor")
        conn = self._accept()
        try:
            with local.open("wb") as handle:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    handle.write(chunk)
        finally:
            conn.close()
        self._send("226 tamam")

    def cmd_DELE(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        if not local.is_file():
            self._send("550 yok")
            return
        local.unlink()
        self._send("250 silindi")

    def cmd_MKD(self, arg: str) -> None:
        virtual, local = self._resolve(arg)
        local.mkdir()
        self._send(f'257 "{virtual}" oluşturuldu')

    def cmd_RMD(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        local.rmdir()
        self._send("250 silindi")

    def cmd_RNFR(self, arg: str) -> None:
        _virtual, local = self._resolve(arg)
        if not local.exists():
            self._send("550 yok")
            return
        self.rnfr = local
        self._send("350 hazır")

    def cmd_RNTO(self, arg: str) -> None:
        if self.rnfr is None:
            self._send("503 sıra hatalı")
            return
        _virtual, local = self._resolve(arg)
        self.rnfr.rename(local)
        self.rnfr = None
        self._send("250 adlandırıldı")

    def cmd_QUIT(self, _arg: str) -> None:
        self._send("221 görüşürüz")

    def _data(self, payload: bytes) -> None:
        self._send("150 aktarım")
        conn = self._accept()
        try:
            if payload:
                conn.sendall(payload)
        finally:
            conn.close()
        self._send("226 tamam")

    def _accept(self) -> socket.socket:
        if self.pasv is None:
            raise RuntimeError("PASV yok")
        conn, _addr = self.pasv.accept()
        self.pasv.close()
        self.pasv = None
        return conn

    def _resolve(self, arg: str) -> tuple[str, Path]:
        raw = arg.strip() or self.cwd
        if not raw.startswith("/"):
            raw = self.cwd.rstrip("/") + "/" + raw
        parts: list[str] = []
        for part in raw.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        virtual = "/" + "/".join(parts) if parts else "/"
        return virtual, self.server.root.joinpath(*parts)

    def _send(self, message: str) -> None:
        self.wfile.write((message + "\r\n").encode("utf-8"))
        self.wfile.flush()
