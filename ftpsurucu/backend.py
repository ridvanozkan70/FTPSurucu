from __future__ import annotations

import logging
import queue
import ssl
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from ftplib import FTP, FTP_TLS, error_perm, error_proto, error_temp
from typing import Callable, Iterator

from ftpsurucu.listing import parse_list_line, parse_mlsd_modify
from ftpsurucu.paths import join, names_equal, normalize, split

log = logging.getLogger("ftpsurucu.ftp")


class NotFound(Exception):
    pass


class AlreadyExists(Exception):
    pass


class NotADirectory(Exception):
    pass


class IsADirectory(Exception):
    pass


class BackendError(Exception):
    pass


@dataclass
class Entry:
    name: str
    is_dir: bool
    size: int
    mtime: datetime


def _as_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return moment.astimezone(timezone.utc)


class MemoryBackend:
    """Finder bağlama denemesi ve WebDAV testleri için bellek içi disk."""

    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self._nodes: dict[str, bytes | None] = {"/": None}
        self._mtimes: dict[str, datetime] = {"/": now}
        self._guard = threading.Lock()

    def close(self) -> None:
        return None

    def stat(self, path: str) -> Entry | None:
        path = normalize(path)
        with self._guard:
            key = self._key(path)
            if key is None:
                return None
            return self._entry(key)

    def listdir(self, path: str) -> list[Entry]:
        path = normalize(path)
        with self._guard:
            key = self._key(path)
            if key is None:
                raise NotFound(path)
            if self._nodes[key] is not None:
                raise NotADirectory(path)
            return [self._entry(child) for child in self._children(key)]

    def read_into(self, path: str, target) -> None:
        path = normalize(path)
        with self._guard:
            key = self._key(path)
            if key is None:
                raise NotFound(path)
            data = self._nodes[key]
            if data is None:
                raise IsADirectory(path)
            blob = data
        target.write(blob)

    def write_from(self, path: str, source) -> None:
        path = normalize(path)
        parent, name = split(path)
        if not name:
            raise IsADirectory(path)
        data = source.read()
        with self._guard:
            parent_key = self._key(parent)
            if parent_key is None or self._nodes[parent_key] is not None:
                raise NotFound(parent)
            key = self._existing_child(parent_key, name) or join(parent_key, name)
            self._nodes[key] = data
            self._mtimes[key] = datetime.now(timezone.utc)
            self._mtimes[parent_key] = self._mtimes[key]

    def mkdir(self, path: str) -> None:
        path = normalize(path)
        parent, name = split(path)
        if not name:
            raise AlreadyExists(path)
        with self._guard:
            parent_key = self._key(parent)
            if parent_key is None or self._nodes[parent_key] is not None:
                raise NotFound(parent)
            if self._existing_child(parent_key, name):
                raise AlreadyExists(path)
            key = join(parent_key, name)
            self._nodes[key] = None
            self._mtimes[key] = datetime.now(timezone.utc)

    def remove_file(self, path: str) -> None:
        path = normalize(path)
        with self._guard:
            key = self._key(path)
            if key is None:
                raise NotFound(path)
            if self._nodes[key] is None:
                raise IsADirectory(path)
            del self._nodes[key]
            self._mtimes.pop(key, None)

    def remove_dir(self, path: str) -> None:
        path = normalize(path)
        if path == "/":
            raise BackendError("kök klasör silinemez")
        with self._guard:
            key = self._key(path)
            if key is None:
                raise NotFound(path)
            if self._nodes[key] is not None:
                raise NotADirectory(path)
            if self._children(key):
                raise BackendError("klasör boş değil")
            del self._nodes[key]
            self._mtimes.pop(key, None)

    def rename(self, source: str, dest: str) -> None:
        source = normalize(source)
        dest = normalize(dest)
        with self._guard:
            source_key = self._key(source)
            if source_key is None:
                raise NotFound(source)
            dest_parent, dest_name = split(dest)
            parent_key = self._key(dest_parent)
            if parent_key is None or self._nodes[parent_key] is not None:
                raise NotFound(dest_parent)
            if self._existing_child(parent_key, dest_name):
                raise AlreadyExists(dest)
            dest_key = join(parent_key, dest_name)
            self._move_key(source_key, dest_key)

    def _key(self, path: str) -> str | None:
        path = normalize(path)
        if path in self._nodes:
            return path
        if path == "/":
            return None
        parent, name = split(path)
        parent_key = self._key(parent)
        if parent_key is None:
            return None
        return self._existing_child(parent_key, name)

    def _existing_child(self, parent: str, name: str) -> str | None:
        for child in self._children(parent):
            if names_equal(split(child)[1], name):
                return child
        return None

    def _children(self, path: str) -> list[str]:
        found = []
        for candidate in self._nodes:
            if candidate == "/":
                continue
            parent, _name = split(candidate)
            if parent == path:
                found.append(candidate)
        return sorted(found)

    def _entry(self, path: str) -> Entry:
        data = self._nodes[path]
        return Entry(
            name="" if path == "/" else split(path)[1],
            is_dir=data is None,
            size=0 if data is None else len(data),
            mtime=self._mtimes.get(path, datetime.now(timezone.utc)),
        )

    def _move_key(self, source: str, dest: str) -> None:
        moving = [source]
        prefix = source + "/"
        moving.extend(path for path in list(self._nodes) if path.startswith(prefix))
        for path in sorted(moving, key=len, reverse=True):
            tail = path[len(source):]
            target = dest + tail
            self._nodes[target] = self._nodes.pop(path)
            self._mtimes[target] = self._mtimes.pop(path, datetime.now(timezone.utc))


class _Pool:
    def __init__(self, factory: Callable[[], FTP], size: int = 4) -> None:
        self._factory = factory
        self._size = size
        self._available: queue.Queue[FTP] = queue.Queue()
        self._guard = threading.Lock()
        self._live = 0
        self._all: set[FTP] = set()

    def acquire(self) -> FTP:
        ftp = self._take(create=True)
        if self._healthy(ftp):
            return ftp
        self._drop(ftp)
        replacement = self._factory()
        with self._guard:
            self._live += 1
            self._all.add(replacement)
        return replacement

    def release(self, ftp: FTP, broken: bool = False) -> None:
        if broken:
            self._drop(ftp)
            return
        self._available.put(ftp)

    def close(self) -> None:
        with self._guard:
            clients = list(self._all)
            self._all.clear()
            self._live = 0
        while True:
            try:
                self._available.get_nowait()
            except queue.Empty:
                break
        for ftp in clients:
            try:
                ftp.close()
            except Exception:
                pass

    def _take(self, create: bool) -> FTP:
        try:
            return self._available.get_nowait()
        except queue.Empty:
            pass
        with self._guard:
            if create and self._live < self._size:
                self._live += 1
                spawn = True
            else:
                spawn = False
        if spawn:
            try:
                ftp = self._factory()
            except Exception:
                with self._guard:
                    self._live -= 1
                raise
            with self._guard:
                self._all.add(ftp)
            return ftp
        try:
            return self._available.get(timeout=45)
        except queue.Empty as exc:
            raise BackendError("FTP meşgul, biraz sonra yeniden dene") from exc

    def _healthy(self, ftp: FTP) -> bool:
        if getattr(ftp, "sock", None) is None or getattr(ftp, "file", None) is None:
            return False
        try:
            ftp.voidcmd("NOOP")
            return True
        except Exception:
            return False

    def _drop(self, ftp: FTP) -> None:
        try:
            ftp.close()
        except Exception:
            pass
        with self._guard:
            self._live = max(0, self._live - 1)
            self._all.discard(ftp)


class FtpBackend:
    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        remote_path: str = "/",
        tls: str = "off",
        tls_insecure: bool = False,
        encoding: str = "utf-8",
        timeout: int = 120,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.username = username
        self.password = password
        self.remote_path = normalize(remote_path or "/")
        self.tls = tls
        self.tls_insecure = tls_insecure
        self.encoding = encoding or "utf-8"
        self.timeout = timeout
        self._passive: bool | None = None
        self._mode_lock = threading.Lock()
        self._pool = _Pool(self._connect)
        self._cache: dict[str, tuple[float, list[Entry]]] = {}
        self._cache_guard = threading.Lock()
        self._cache_ttl = 1.5

    def close(self) -> None:
        self._pool.close()

    def stat(self, path: str) -> Entry | None:
        path = normalize(path)
        if path == "/":
            return Entry("", True, 0, datetime.now(timezone.utc))
        parent, name = split(path)
        try:
            children = self.listdir(parent)
        except NotFound:
            return None
        except NotADirectory:
            return None
        for child in children:
            if names_equal(child.name, name):
                return child
        return None

    def listdir(self, path: str) -> list[Entry]:
        path = normalize(path)
        cached = self._cached(path)
        if cached is not None:
            return cached
        remote = self._remote(path)
        try:
            entries = self._list_remote(remote)
        except NotFound:
            raise NotFound(path) from None
        self._store(path, entries)
        return entries

    def read_into(self, path: str, target) -> None:
        remote = self._remote(path)
        try:
            with self._session() as ftp:
                ftp.retrbinary(f"RETR {remote}", target.write)
        except error_perm as exc:
            self._raise_perm(exc, missing=NotFound(path))

    def write_from(self, path: str, source) -> None:
        path = normalize(path)
        parent, name = split(path)
        if not name:
            raise IsADirectory(path)
        if self.stat(parent) is None:
            raise NotFound(parent)
        remote = self._remote(path)
        try:
            with self._session() as ftp:
                ftp.storbinary(f"STOR {remote}", source)
        except error_perm as exc:
            self._raise_perm(exc, missing=BackendError(str(exc)))
        self._invalidate(path)

    def mkdir(self, path: str) -> None:
        path = normalize(path)
        parent, name = split(path)
        if not name:
            raise AlreadyExists(path)
        if self.stat(path) is not None:
            raise AlreadyExists(path)
        if self.stat(parent) is None:
            raise NotFound(parent)
        try:
            with self._session() as ftp:
                ftp.mkd(self._remote(path))
        except error_perm as exc:
            message = str(exc).lower()
            if "exist" in message:
                raise AlreadyExists(path) from exc
            self._raise_perm(exc, missing=BackendError(str(exc)))
        self._invalidate(path)

    def remove_file(self, path: str) -> None:
        remote = self._remote(path)
        try:
            with self._session() as ftp:
                ftp.delete(remote)
        except error_perm as exc:
            self._raise_perm(exc, missing=NotFound(path))
        self._invalidate(path)

    def remove_dir(self, path: str) -> None:
        path = normalize(path)
        if path == "/":
            raise BackendError("kök klasör silinemez")
        try:
            with self._session() as ftp:
                ftp.rmd(self._remote(path))
        except error_perm as exc:
            self._raise_perm(exc, missing=NotFound(path))
        self._invalidate(path)

    def rename(self, source: str, dest: str) -> None:
        source = normalize(source)
        dest = normalize(dest)
        try:
            with self._session() as ftp:
                ftp.rename(self._remote(source), self._remote(dest))
        except error_perm as exc:
            message = str(exc).lower()
            if "exist" in message:
                raise AlreadyExists(dest) from exc
            self._raise_perm(exc, missing=NotFound(source))
        self._invalidate(source)
        self._invalidate(dest)

    @contextmanager
    def _session(self) -> Iterator[FTP]:
        broken = False
        try:
            ftp = self._pool.acquire()
        except error_perm as exc:
            raise BackendError(self._login_message(exc)) from exc
        except (OSError, error_proto, error_temp, TimeoutError, AttributeError) as exc:
            raise BackendError(_link_message(exc)) from exc
        try:
            yield ftp
        except (OSError, EOFError, error_proto, error_temp, AttributeError) as exc:
            broken = True
            if isinstance(exc, AttributeError):
                raise BackendError(_link_message(exc)) from exc
            raise
        finally:
            self._pool.release(ftp, broken)

    def _list_remote(self, remote: str) -> list[Entry]:
        try:
            with self._session() as ftp:
                if getattr(ftp, "_ftpsurucu_mlsd", True):
                    try:
                        return self._from_mlsd(ftp, remote)
                    except error_perm as exc:
                        if str(exc)[:3] not in {"500", "502", "504"}:
                            raise
                        ftp._ftpsurucu_mlsd = False
                return self._from_list(ftp, remote)
        except error_perm as exc:
            self._raise_perm(exc, missing=NotFound(remote))
            raise

    def _from_mlsd(self, ftp: FTP, remote: str) -> list[Entry]:
        entries = []
        for name, facts in ftp.mlsd(remote):
            if name in (".", "..") or facts.get("type") in ("cdir", "pdir"):
                continue
            kind = facts.get("type", "file")
            is_dir = kind == "dir"
            size = 0 if is_dir else int(facts.get("size") or 0)
            mtime = parse_mlsd_modify(facts.get("modify", "")) or datetime.now(timezone.utc)
            entries.append(Entry(name, is_dir, size, mtime))
        return entries

    def _from_list(self, ftp: FTP, remote: str) -> list[Entry]:
        lines: list[str] = []
        ftp.retrlines(f"LIST {remote}", lines.append)
        entries = []
        for line in lines:
            parsed = parse_list_line(line)
            if not parsed or parsed["name"] in (".", ".."):
                continue
            entries.append(
                Entry(parsed["name"], parsed["is_dir"], parsed["size"], _as_utc(parsed["mtime"]))
            )
        return entries

    def _connect(self) -> FTP:
        with self._mode_lock:
            if self._passive is None:
                ftp = self._open(passive=True)
                if self._pasv_answers(ftp):
                    self._passive = True
                    return ftp
                try:
                    ftp.close()
                except Exception:
                    pass
                self._passive = False
                log.info("PASV cevap vermedi, aktif bağlantıya geçildi: %s", self.host)
                return self._open(passive=False)
            passive = self._passive
        return self._open(passive=passive)

    def _pasv_answers(self, ftp: FTP) -> bool:
        sock = getattr(ftp, "sock", None)
        if sock is None:
            return False
        previous = sock.gettimeout()
        sock.settimeout(4)
        try:
            ftp.makepasv()
            return True
        except Exception:
            return False
        finally:
            try:
                sock.settimeout(previous)
            except Exception:
                pass

    def _open(self, passive: bool) -> FTP:
        context = None
        if self.tls_insecure:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if self.tls == "implicit":
            ftp = self._connect_implicit(context)
        elif self.tls == "explicit":
            ftp = FTP_TLS(context=context) if context else FTP_TLS()
            ftp.connect(self.host, self.port, timeout=self.timeout)
            ftp.login(self.username, self.password)
            ftp.prot_p()
        else:
            ftp = FTP()
            ftp.connect(self.host, self.port, timeout=self.timeout)
            ftp.login(self.username, self.password)
        ftp.encoding = self.encoding
        ftp.set_pasv(passive)
        try:
            ftp.sendcmd("OPTS UTF8 ON")
        except Exception:
            pass
        try:
            ftp.voidcmd("TYPE I")
        except Exception:
            pass
        ftp._ftpsurucu_mlsd = True
        log.info("FTP bağlandı: %s@%s:%s pasv=%s", self.username, self.host, self.port, passive)
        return ftp

    def _connect_implicit(self, context: ssl.SSLContext | None) -> FTP:
        import socket

        raw = socket.create_connection((self.host, self.port), self.timeout)
        ctx = context or ssl.create_default_context()
        wrapped = ctx.wrap_socket(raw, server_hostname=self.host)
        ftp = FTP_TLS(context=ctx)
        ftp.sock = wrapped
        ftp.af = wrapped.family
        ftp.file = wrapped.makefile("r", encoding=self.encoding)
        ftp.welcome = ftp.getresp()
        ftp.login(self.username, self.password)
        ftp.prot_p()
        return ftp

    def _remote(self, path: str) -> str:
        logical = normalize(path)
        base = self.remote_path
        if base == "/":
            return logical
        if logical == "/":
            return base
        return base + logical

    def _cached(self, path: str) -> list[Entry] | None:
        with self._cache_guard:
            item = self._cache.get(path)
            if not item:
                return None
            expires, entries = item
            if expires < datetime.now().timestamp():
                self._cache.pop(path, None)
                return None
            return list(entries)

    def _store(self, path: str, entries: list[Entry]) -> None:
        with self._cache_guard:
            self._cache[path] = (datetime.now().timestamp() + self._cache_ttl, list(entries))

    def _invalidate(self, path: str) -> None:
        parent, _name = split(normalize(path))
        with self._cache_guard:
            self._cache.pop(normalize(path), None)
            self._cache.pop(parent, None)

    def _raise_perm(self, exc: error_perm, missing: Exception) -> None:
        text = str(exc)
        code = text[:3]
        if code == "530":
            raise BackendError(self._login_message(exc)) from exc
        if code == "550":
            raise missing from exc
        raise BackendError(text) from exc

    @staticmethod
    def _login_message(exc: Exception) -> str:
        return f"FTP girişi başarısız: {exc}"


def _link_message(exc: Exception) -> str:
    if isinstance(exc, AttributeError) or getattr(exc, "file", None) is None and "readline" in str(exc):
        return "FTP bağlantısı koptu. Sunucu cevap vermiyor."
    return f"FTP sunucusuna bağlanılamadı: {exc}"
