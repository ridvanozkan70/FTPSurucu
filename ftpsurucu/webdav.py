from __future__ import annotations

import base64
import logging
import re
import secrets
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape

from ftpsurucu.backend import AlreadyExists, BackendError, Entry, NotFound
from ftpsurucu.paths import join, normalize, split

log = logging.getLogger("ftpsurucu.webdav")
DAV_USERNAME = "ftpsurucu"

_TOKEN = re.compile(r"opaquelocktoken:[0-9a-fA-F-]+")


class Locked(Exception):
    pass


@dataclass
class Lock:
    token: str
    path: str
    depth: str
    expires: float
    owner: str


class LockManager:
    def __init__(self) -> None:
        self._items: dict[str, Lock] = {}
        self._nulls: set[str] = set()
        self._guard = threading.Lock()

    def covering(self, path: str) -> Lock | None:
        path = normalize(path)
        with self._guard:
            self._purge()
            own = self._items.get(path)
            if own:
                return own
            parent, _name = split(path)
            while True:
                item = self._items.get(parent)
                if item and item.depth == "infinity":
                    return item
                if parent == "/":
                    return None
                parent, _name = split(parent)

    def acquire(self, path: str, depth: str, timeout_s: int, owner: str, exists: bool) -> tuple[Lock, bool]:
        path = normalize(path)
        with self._guard:
            self._purge()
            current = self._items.get(path)
            if current:
                raise Locked()
            created = not exists
            if created:
                self._nulls.add(path)
            token = "opaquelocktoken:" + str(uuid.uuid4())
            item = Lock(token, path, depth if depth in ("0", "infinity") else "0", _now() + timeout_s, owner or "ftpsurucu")
            self._items[path] = item
            return item, created

    def refresh(self, path: str, token: str, timeout_s: int) -> Lock | None:
        path = normalize(path)
        with self._guard:
            self._purge()
            item = self._items.get(path)
            if not item or item.token != token:
                return None
            item.expires = _now() + timeout_s
            return item

    def release(self, path: str, token: str) -> bool:
        path = normalize(path)
        with self._guard:
            item = self._items.get(path)
            if not item or item.token != token:
                return False
            del self._items[path]
            self._nulls.discard(path)
            return True

    def fulfill(self, path: str) -> None:
        with self._guard:
            self._nulls.discard(normalize(path))

    def is_null(self, path: str) -> bool:
        with self._guard:
            return normalize(path) in self._nulls

    def null_children(self, path: str) -> list[str]:
        path = normalize(path)
        with self._guard:
            names = []
            for item in self._nulls:
                parent, name = split(item)
                if parent == path and name:
                    names.append(name)
            return names

    def discovery(self, path: str) -> str:
        item = self.covering(path)
        if not item or item.path != normalize(path):
            direct = None
            with self._guard:
                direct = self._items.get(normalize(path))
            item = direct
        if not item:
            return "<D:lockdiscovery/>"
        seconds = max(1, int(item.expires - _now()))
        return (
            "<D:lockdiscovery><D:activelock>"
            "<D:locktype><D:write/></D:locktype>"
            "<D:lockscope><D:exclusive/></D:lockscope>"
            f"<D:depth>{escape(item.depth)}</D:depth>"
            f"<D:owner><D:href>{escape(item.owner)}</D:href></D:owner>"
            f"<D:timeout>Second-{seconds}</D:timeout>"
            "<D:locktoken><D:href>"
            f"{escape(item.token)}</D:href></D:locktoken>"
            f"<D:lockroot><D:href>{_href(item.path, False)}</D:href></D:lockroot>"
            "</D:activelock></D:lockdiscovery>"
        )

    def _purge(self) -> None:
        now = _now()
        expired = [path for path, item in self._items.items() if item.expires <= now]
        for path in expired:
            del self._items[path]
            self._nulls.discard(path)


class DavServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, backend, password: str | None = None) -> None:
        super().__init__(address, DavHandler)
        self.backend = backend
        self.locks = LockManager()
        self.last_error = ""
        self.authorization = (
            b"Basic " + base64.b64encode(f"{DAV_USERNAME}:{password}".encode("ascii"))
            if password is not None else None
        )


class DavHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FtpSurucu/1.0"

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(300)

    def parse_request(self) -> bool:
        return super().parse_request() and self._authorized()

    def handle_expect_100(self) -> bool:
        return self._authorized() and super().handle_expect_100()

    def _authorized(self) -> bool:
        expected = self.server.authorization
        if expected is None:
            return True
        host = f"127.0.0.1:{self.server.server_address[1]}"
        if self.headers.get_all("Host") == [host]:
            values = self.headers.get_all("Authorization") or []
            if len(values) == 1 and secrets.compare_digest(values[0].encode("latin-1"), expected):
                return True
            status = 401
        else:
            status = 403
        self.close_connection = True
        self.send_response_only(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="FTP Surucu"')
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_OPTIONS(self) -> None:
        self._drain()
        self.send_response(200)
        self._dav_headers()
        self.send_header(
            "Allow",
            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK",
        )
        self.send_header("MS-Author-Via", "DAV")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        if self._finder_noise():
            self._empty(404, "Not Found")
            return
        self._read(include_body=True)

    def do_HEAD(self) -> None:
        if self._finder_noise():
            self._empty(404, "Not Found")
            return
        self._read(include_body=False)

    def do_PROPFIND(self) -> None:
        self._drain()
        if self._finder_noise():
            self._empty(404, "Not Found")
            return
        try:
            path = self._path()
            depth = (self.headers.get("Depth") or "infinity").lower()
            entry = self._stat(path)
            if entry is None:
                self._empty(404, "Not Found")
                return
            entries = [(path, entry)]
            if entry.is_dir and depth != "0":
                for child in self._listdir(path):
                    entries.append((join(path, child.name), child))
                if depth == "infinity":
                    entries = self._walk(path, entry)
            body = self._multistatus(entries)
            self._xml(207, "Multi-Status", body)
        except NotFound:
            self._empty(404, "Not Found")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def do_LOCK(self) -> None:
        path = self._path()
        self._body()
        try:
            depth = "infinity" if (self.headers.get("Depth") or "0").lower() == "infinity" else "0"
            timeout_s = _timeout_header(self.headers.get("Timeout"))
            tokens = _tokens(self.headers.get("If"))
            entry = self._stat(path)
            if tokens:
                refreshed = self.server.locks.refresh(path, tokens[0], timeout_s)
                if refreshed:
                    self._lock_response(200, refreshed)
                    return
            if self.server.locks.covering(path):
                self._empty(423, "Locked")
                return
            item, created = self.server.locks.acquire(
                path, depth, timeout_s, "ftpsurucu", entry is not None
            )
            self._lock_response(201 if created else 200, item)
        except Locked:
            self._empty(423, "Locked")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def do_UNLOCK(self) -> None:
        self._drain()
        path = self._path()
        tokens = _tokens(self.headers.get("Lock-Token"))
        if not tokens or not self.server.locks.release(path, tokens[0]):
            self._empty(409, "Conflict")
            return
        self._empty(204, "No Content")

    def do_PUT(self) -> None:
        path = self._path()
        reader = _BodyReader(self)
        if _noise_name(path.rsplit("/", 1)[-1]):
            reader.read()
            self._empty(204, "No Content")
            return
        try:
            self._check_lock(path)
            _parent, name = split(path)
            if not name:
                reader.read()
                self._empty(405, "Method Not Allowed")
                return
            parent_entry = self._stat(_parent)
            if parent_entry is None or not parent_entry.is_dir:
                reader.read()
                self._empty(409, "Conflict")
                return
            current = self._stat(path)
            if current and current.is_dir:
                reader.read()
                self._empty(409, "Conflict")
                return
            if self.headers.get("If-None-Match") == "*" and current is not None:
                reader.read()
                self._empty(412, "Precondition Failed")
                return
            self.server.backend.write_from(path, reader)
            self.server.locks.fulfill(path)
            self._empty(204 if current else 201, "No Content" if current else "Created")
        except Locked:
            reader.read()
            self._empty(423, "Locked")
        except NotFound:
            reader.read()
            self._empty(409, "Conflict")
        except BackendError as exc:
            reader.read()
            self._fail(502, str(exc))
        except Exception as exc:
            reader.read()
            self._fail(500, str(exc))

    def do_MKCOL(self) -> None:
        self._drain()
        path = self._path()
        try:
            self._check_lock(path)
            self.server.backend.mkdir(path)
            self._empty(201, "Created")
        except Locked:
            self._empty(423, "Locked")
        except AlreadyExists:
            self._empty(405, "Method Not Allowed")
        except NotFound:
            self._empty(409, "Conflict")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def do_DELETE(self) -> None:
        self._drain()
        path = self._path()
        try:
            if path == "/":
                self._empty(403, "Forbidden")
                return
            entry = self._stat(path)
            if entry is None:
                self._empty(404, "Not Found")
                return
            self._check_lock(path)
            _delete_tree(self.server.backend, path, entry)
            self._empty(204, "No Content")
        except Locked:
            self._empty(423, "Locked")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def do_MOVE(self) -> None:
        self._drain()
        self._relocate(copy=False)

    def do_COPY(self) -> None:
        self._drain()
        self._relocate(copy=True)

    def do_PROPPATCH(self) -> None:
        self._drain()
        path = self._path()
        entry = self._stat(path)
        if entry is None:
            self._empty(404, "Not Found")
            return
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:"><D:response>'
            f"<D:href>{_href(path, entry.is_dir)}</D:href>"
            "<D:propstat><D:prop/>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            "</D:response></D:multistatus>"
        )
        self._xml(207, "Multi-Status", body)

    def _read(self, include_body: bool) -> None:
        self._drain()
        path = self._path()
        try:
            entry = self._stat(path)
            if entry is None:
                self._empty(404, "Not Found")
                return
            if entry.is_dir:
                self._empty(405, "Method Not Allowed")
                return
            spool = _Spool()
            try:
                self.server.backend.read_into(path, spool)
                spool.seek(0, 2)
                length = spool.tell()
                spool.seek(0)
                self.send_response(200)
                self._dav_headers()
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(length))
                self.send_header("Accept-Ranges", "none")
                self.send_header("Last-Modified", _http_date(entry.mtime))
                self.send_header("ETag", _etag(entry))
                self.end_headers()
                if include_body:
                    while True:
                        chunk = spool.read(256 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
            finally:
                spool.close()
        except NotFound:
            self._empty(404, "Not Found")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def _relocate(self, copy: bool) -> None:
        source = self._path()
        dest = self._header_path("Destination")
        if dest is None:
            self._empty(400, "Bad Request")
            return
        if normalize(source) == normalize(dest):
            self._empty(403, "Forbidden")
            return
        overwrite = (self.headers.get("Overwrite") or "T").upper() != "F"
        try:
            entry = self._stat(source)
            if entry is None:
                self._empty(404, "Not Found")
                return
            if not copy:
                self._check_lock(source)
            self._check_lock(dest)
            existing = self._stat(dest)
            created = existing is None
            if existing is not None:
                if not overwrite:
                    self._empty(412, "Precondition Failed")
                    return
                _delete_tree(self.server.backend, dest, existing)
            if copy:
                _copy_tree(self.server.backend, source, dest, entry)
            else:
                self.server.backend.rename(source, dest)
            self._empty(201 if created else 204, "Created" if created else "No Content")
        except Locked:
            self._empty(423, "Locked")
        except NotFound:
            self._empty(409, "Conflict")
        except AlreadyExists:
            self._empty(412, "Precondition Failed")
        except BackendError as exc:
            self._fail(502, str(exc))
        except Exception as exc:
            self._fail(500, str(exc))

    def _stat(self, path: str) -> Entry | None:
        entry = self.server.backend.stat(path)
        if entry is not None:
            return entry
        if self.server.locks.is_null(path):
            _parent, name = split(path)
            return Entry(name, False, 0, datetime.now(timezone.utc))
        return None

    def _finder_noise(self) -> bool:
        return _noise_name(self._path().rsplit("/", 1)[-1])

    def _listdir(self, path: str) -> list[Entry]:
        children = [child for child in self.server.backend.listdir(path) if not _noise_name(child.name)]
        known = {child.name for child in children}
        for name in self.server.locks.null_children(path):
            if name not in known:
                children.append(Entry(name, False, 0, datetime.now(timezone.utc)))
        return children

    def _walk(self, path: str, entry: Entry, limit: int = 5000) -> list[tuple[str, Entry]]:
        found = [(path, entry)]
        queue = [(path, entry)]
        while queue and len(found) < limit:
            current, current_entry = queue.pop(0)
            if not current_entry.is_dir:
                continue
            for child in self._listdir(current):
                child_path = join(current, child.name)
                found.append((child_path, child))
                if child.is_dir:
                    queue.append((child_path, child))
                if len(found) >= limit:
                    break
        return found

    def _check_lock(self, path: str) -> None:
        item = self.server.locks.covering(path)
        if item is None:
            return
        presented = _tokens(self.headers.get("If")) + _tokens(self.headers.get("Lock-Token"))
        if item.token not in presented:
            raise Locked()

    def _multistatus(self, entries: list[tuple[str, Entry]]) -> str:
        parts = ['<?xml version="1.0" encoding="utf-8"?>', '<D:multistatus xmlns:D="DAV:">']
        for path, entry in entries:
            parts.append("<D:response>")
            parts.append(f"<D:href>{_href(path, entry.is_dir)}</D:href>")
            parts.append("<D:propstat><D:prop>")
            parts.append(f"<D:displayname>{escape(entry.name or split(path)[1] or '/')}</D:displayname>")
            if entry.is_dir:
                parts.append("<D:resourcetype><D:collection/></D:resourcetype>")
                parts.append("<D:getcontenttype>httpd/unix-directory</D:getcontenttype>")
            else:
                parts.append("<D:resourcetype/>")
                parts.append(f"<D:getcontentlength>{entry.size}</D:getcontentlength>")
                parts.append("<D:getcontenttype>application/octet-stream</D:getcontenttype>")
            parts.append(f"<D:getlastmodified>{_http_date(entry.mtime)}</D:getlastmodified>")
            parts.append(f"<D:creationdate>{escape(_iso(entry.mtime))}</D:creationdate>")
            parts.append(f"<D:getetag>{_etag(entry)}</D:getetag>")
            parts.append(
                "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope>"
                "<D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>"
            )
            parts.append(self.server.locks.discovery(path))
            parts.append("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
            parts.append("</D:response>")
        parts.append("</D:multistatus>")
        return "".join(parts)

    def _lock_response(self, code: int, item: Lock) -> None:
        seconds = max(1, int(item.expires - _now()))
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
            "<D:locktype><D:write/></D:locktype>"
            "<D:lockscope><D:exclusive/></D:lockscope>"
            f"<D:depth>{escape(item.depth)}</D:depth>"
            f"<D:owner><D:href>{escape(item.owner)}</D:href></D:owner>"
            f"<D:timeout>Second-{seconds}</D:timeout>"
            f"<D:locktoken><D:href>{escape(item.token)}</D:href></D:locktoken>"
            f"<D:lockroot><D:href>{_href(item.path, False)}</D:href></D:lockroot>"
            "</D:activelock></D:lockdiscovery></D:prop>"
        )
        self._xml(code, "Created" if code == 201 else "OK", body, [("Lock-Token", f"<{item.token}>")])

    def _path(self) -> str:
        raw = urlsplit(self.path).path
        return normalize(unquote(raw))

    def _header_path(self, name: str) -> str | None:
        raw = self.headers.get(name)
        if not raw:
            return None
        raw = raw.strip().strip("<>")
        if raw.startswith("http://") or raw.startswith("https://"):
            raw = urlsplit(raw).path
        return normalize(unquote(raw))

    def _body(self) -> bytes:
        return _BodyReader(self).read()

    def _drain(self) -> None:
        _BodyReader(self).read()

    def _xml(self, code: int, message: str, body: str, extra: list[tuple[str, str]] | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(code, message)
        self._dav_headers()
        self.send_header("Content-Type", 'application/xml; charset="utf-8"')
        self.send_header("Content-Length", str(len(data)))
        for key, value in extra or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _empty(self, code: int, message: str) -> None:
        self.send_response(code, message)
        self._dav_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _dav_headers(self) -> None:
        self.send_header("DAV", "1, 2")

    def send_response(self, code: int, message: str | None = None) -> None:
        self._response_started = True
        super().send_response(code, message)

    def _fail(self, code: int, message: str) -> None:
        self.server.last_error = message
        callback = getattr(self.server, "on_error", None)
        if callback:
            try:
                callback(message)
            except Exception:
                log.exception("hata durumu yazılamadı")
        log.error("%s %s: %s", self.command, self.path, message)
        if not getattr(self, "_response_started", False):
            self._empty(code, "Bad Gateway" if code == 502 else "Internal Server Error")

    def log_message(self, fmt: str, *args) -> None:
        log.info("%s - %s", self.address_string(), fmt % args)

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        log.info("%s %s -> %s", self.command, self.path, code)


_FINDER_NOISE = {
    ".DS_Store",
    ".Spotlight-V100",
    ".Trashes",
    ".fseventsd",
    ".TemporaryItems",
    ".ql_disablethumbnails",
    ".ql_disablecache",
}


def _noise_name(name: str) -> bool:
    return name.startswith("._") or name in _FINDER_NOISE


def _delete_tree(backend, path: str, entry: Entry) -> None:
    if entry.is_dir:
        for child in list(backend.listdir(path)):
            _delete_tree(backend, join(path, child.name), child)
        if path != "/":
            backend.remove_dir(path)
        return
    backend.remove_file(path)


def _copy_tree(backend, source: str, dest: str, entry: Entry) -> None:
    if not entry.is_dir:
        spool = _Spool()
        try:
            backend.read_into(source, spool)
            spool.seek(0)
            backend.write_from(dest, spool)
        finally:
            spool.close()
        return
    backend.mkdir(dest)
    for child in backend.listdir(source):
        _copy_tree(backend, join(source, child.name), join(dest, child.name), child)


def _href(path: str, is_dir: bool) -> str:
    path = normalize(path)
    if path == "/":
        return "/"
    encoded = "/".join(quote(part, safe="") for part in path.strip("/").split("/"))
    href = "/" + encoded
    if is_dir:
        href += "/"
    return href


def _http_date(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return formatdate(moment.timestamp(), usegmt=True)


def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _etag(entry: Entry) -> str:
    stamp = int(entry.mtime.timestamp()) if entry.mtime else 0
    return f'"{entry.size}-{stamp}"'


def _tokens(header: str | None) -> list[str]:
    if not header:
        return []
    return _TOKEN.findall(header)


def _timeout_header(header: str | None) -> int:
    if not header:
        return 600
    for piece in header.split(","):
        piece = piece.strip()
        if piece.lower().startswith("second-"):
            try:
                return max(30, min(3600, int(piece.split("-", 1)[1])))
            except ValueError:
                return 600
    return 600


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


class _BodyReader:
    def __init__(self, handler: DavHandler) -> None:
        self._handler = handler
        self._pending = b""
        self._remaining = self._measure()
        self._chunked = self._remaining is None and "chunked" in (
            handler.headers.get("Transfer-Encoding") or ""
        ).lower()

    def read(self, amount: int = -1) -> bytes:
        if self._chunked:
            self._pending += self._read_chunked()
            self._chunked = False
        if self._pending:
            if amount < 0 or amount >= len(self._pending):
                data = self._pending
                self._pending = b""
                return data
            data = self._pending[:amount]
            self._pending = self._pending[amount:]
            return data
        if self._remaining is None or self._remaining <= 0:
            return b""
        take = self._remaining if amount < 0 or amount > self._remaining else amount
        data = self._handler.rfile.read(take)
        self._remaining -= len(data)
        return data

    def _measure(self) -> int | None:
        if "chunked" in (self._handler.headers.get("Transfer-Encoding") or "").lower():
            return None
        length = self._handler.headers.get("Content-Length")
        if length is None:
            return 0
        try:
            return max(0, int(length))
        except ValueError:
            return 0

    def _read_chunked(self) -> bytes:
        chunks = []
        while True:
            line = self._handler.rfile.readline().strip()
            size = int(line.split(b";", 1)[0] or b"0", 16)
            if size == 0:
                while self._handler.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                break
            block = self._handler.rfile.read(size)
            chunks.append(block)
            self._handler.rfile.read(2)
        self._chunked = False
        return b"".join(chunks)


class _Spool:
    def __init__(self) -> None:
        import tempfile

        self._file = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)

    def write(self, data: bytes) -> None:
        self._file.write(data)

    def read(self, amount: int = -1) -> bytes:
        return self._file.read(amount)

    def seek(self, offset: int, whence: int = 0) -> None:
        self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def close(self) -> None:
        self._file.close()


def serve_webdav(backend, port: int = 0, password: str | None = None) -> DavServer:
    server = DavServer(("127.0.0.1", port), backend, password)
    thread = threading.Thread(target=server.serve_forever, name="webdav", daemon=True)
    thread.start()
    return server
