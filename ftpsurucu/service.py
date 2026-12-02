from __future__ import annotations

import fcntl
import json
import logging
import os
import resource
import secrets
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ftpsurucu.backend import BackendError, FtpBackend, NotFound
from ftpsurucu.config import data_dir, log_dir, mount_root
from ftpsurucu.webdav import DAV_USERNAME, DavServer

log = logging.getLogger("ftpsurucu.service")
ROOT = Path(__file__).resolve().parent.parent


def setup_logging() -> None:
    directory = log_dir()
    directory.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("ftpsurucu")
    if logger.handlers:
        return
    logger.setLevel(logging.INFO)
    handle = logging.FileHandler(directory / "ftp-surucu.log", encoding="utf-8")
    handle.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handle)


def state_path(connection_id: str) -> Path:
    return data_dir() / "runtime" / f"{connection_id}.json"


def read_state(connection_id: str) -> dict:
    path = state_path(connection_id)
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def update_state(connection_id: str, **fields) -> dict:
    path = state_path(connection_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(".lock")
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        current = {}
        if path.exists():
            try:
                current = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                current = {}
        current.update(fields)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(current, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(path)
        return current


def log_tail(lines: int = 40) -> str:
    path = log_dir() / "ftp-surucu.log"
    if not path.exists():
        return ""
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(content[-lines:])


def mount_point_for(record: dict) -> Path:
    return mount_root() / record["name"]


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def mounted_at(path: Path) -> str | None:
    wanted = str(path).casefold()
    try:
        output = subprocess.check_output(["/sbin/mount"], text=True, errors="replace")
    except (OSError, subprocess.CalledProcessError):
        return None
    for line in output.splitlines():
        if " on " not in line or " (" not in line:
            continue
        mounted = line.split(" on ", 1)[1].rsplit(" (", 1)[0]
        if mounted.casefold() == wanted:
            return mounted
    return None


def is_mounted(path: Path) -> bool:
    return mounted_at(path) is not None


def reveal(path: Path) -> None:
    subprocess.run(["/usr/bin/open", str(path)], check=False)


def preflight(record: dict, password: str, attempts: int = 1) -> str:
    last: Exception | None = None
    for attempt in range(attempts):
        backend = _backend(record, password, timeout=8)
        try:
            entries = backend.listdir("/")
            return f"{len(entries)} öğe"
        except NotFound as exc:
            raise BackendError(f"Uzak klasör bulunamadı: {record.get('remote_path', '/')}") from exc
        except BackendError as exc:
            last = exc
            if attempt + 1 >= attempts or not _retryable(exc):
                raise
            time.sleep(2)
        finally:
            backend.close()
    raise last or BackendError("FTP sunucusuna bağlanılamadı")


def mount_connection(record: dict, password: str, open_finder: bool = True) -> Path:
    with _mount_lock(record["id"]):
        return _mount_connection(record, password, open_finder)


@contextmanager
def _mount_lock(connection_id: str):
    path = state_path(connection_id).with_suffix(".mount.lock")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _mount_connection(record: dict, password: str, open_finder: bool) -> Path:
    point = mount_point_for(record)
    state = read_state(record["id"])
    existing = mounted_at(point)
    if existing and state.get("authenticated") and pid_alive(int(state.get("pid") or 0)) and existing == str(point):
        if open_finder:
            reveal(point)
        return point
    if existing:
        _force_unmount_path(existing)
        if mounted_at(point):
            raise RuntimeError(f"Eski disk yanıt vermiyor: {existing}")
    summary = preflight(record, password)
    log.info("%s hazır: %s", record["name"], summary)
    point.mkdir(parents=True, exist_ok=True)
    if mounted_at(point) is None and any(point.iterdir()):
        raise RuntimeError(f"Bağlama klasörü boş değil: {point}")
    dav_password = secrets.token_urlsafe(32)
    state = _start_server(record, password, point, dav_password)
    _raise_nofile()
    try:
        result = mount_dav(state["port"], point, record["name"][:64], dav_password)
    except (OSError, subprocess.TimeoutExpired):
        _stop_pid(state["pid"])
        update_state(record["id"], ready=False, mounted=False)
        raise
    if result.returncode != 0 or not _wait_until(lambda: is_mounted(point), 5):
        detail = (result.stderr or result.stdout).strip()
        _stop_pid(state.get("pid", 0))
        update_state(record["id"], ready=False, mounted=False, error=detail)
        raise RuntimeError(detail or "Finder bu diski bağlayamadı")
    update_state(record["id"], mounted=True, mount_point=str(point), error="")
    if open_finder:
        reveal(point)
    return point


def mount_dav(port: int, point: Path, volume: str, password: str) -> subprocess.CompletedProcess:
    # mount_webdav receives credentials through an inherited descriptor, as in Apple's Finder plug-in.
    with tempfile.TemporaryFile() as credentials:
        for field in (DAV_USERNAME, password, "", "", ""):
            encoded = field.encode("ascii")
            credentials.write(struct.pack("!I", len(encoded)))
            credentials.write(encoded)
        credentials.seek(0)
        descriptor = credentials.fileno()
        return subprocess.run(
            ["/sbin/mount_webdav", "-S", f"-a{descriptor}", "-v", volume, f"http://127.0.0.1:{port}/", str(point)],
            capture_output=True, text=True, pass_fds=(descriptor,), timeout=30,
        )


def unmount_connection(record: dict) -> None:
    with _mount_lock(record["id"]):
        _unmount_connection(record)


def _unmount_connection(record: dict) -> None:
    point = mount_point_for(record)
    state = read_state(record["id"])
    existing = mounted_at(point)
    if existing:
        result = subprocess.run(
            ["/usr/sbin/diskutil", "unmount", existing],
            capture_output=True,
            text=True,
        )
        if mounted_at(point):
            subprocess.run(
                ["/usr/sbin/diskutil", "unmount", "force", existing],
                capture_output=True,
                text=True,
            )
        if mounted_at(point):
            subprocess.run(["/sbin/umount", "-f", existing], capture_output=True, text=True)
        if mounted_at(point):
            holders = _holders(point)
            detail = "Disk meşgul, ayırılamadı."
            if holders:
                detail += " Klasörü açık tutan programlar: " + ", ".join(holders) + "."
            else:
                raw = (result.stderr or result.stdout).strip()
                if raw:
                    detail += " " + raw
            raise RuntimeError(detail)
    _stop_pid(state.get("pid", 0))
    update_state(record["id"], ready=False, mounted=False, pid=0, port=0, error="")
    try:
        point.rmdir()
    except OSError:
        pass


def connection_status(record: dict) -> dict:
    point = mount_point_for(record)
    state = read_state(record["id"])
    mounted = is_mounted(point)
    return {
        "id": record["id"],
        "name": record["name"],
        "host": record["host"],
        "port": record["port"],
        "username": record["username"],
        "remote_path": record["remote_path"],
        "tls": record.get("tls", "off"),
        "mounted": mounted,
        "mount_point": str(point) if mounted else "",
        "error": "" if mounted else state.get("error", ""),
    }


def serve_payload(payload: dict) -> int:
    dav_password = payload.get("dav_password")
    if not isinstance(dav_password, str) or len(dav_password) < 32 or not dav_password.isascii():
        raise ValueError("WebDAV kimlik doğrulama bilgisi eksik")
    _raise_nofile()
    setup_logging()
    backend = _backend(payload, payload.get("password", ""), timeout=120)
    server = DavServer(("127.0.0.1", 0), backend, dav_password)
    port = server.server_address[1]
    connection_id = payload["id"]

    def remember(message: str) -> None:
        update_state(connection_id, error=message)

    server.on_error = remember
    update_state(
        connection_id,
        pid=os.getpid(),
        port=port,
        ready=True,
        authenticated=True,
        mounted=False,
        error="",
        mount_point=payload.get("mount_point", ""),
        name=payload.get("name", ""),
    )
    log.info("WebDAV dinliyor: 127.0.0.1:%s (%s)", port, payload.get("name"))

    def stop(_signum, _frame) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever()
    finally:
        backend.close()
        server.server_close()
        update_state(connection_id, ready=False, pid=0)
    return 0


def _start_server(record: dict, password: str, point: Path, dav_password: str) -> dict:
    state = read_state(record["id"])
    _stop_pid(int(state.get("pid") or 0))
    directory = log_dir()
    directory.mkdir(parents=True, exist_ok=True)
    handle = open(directory / "ftp-surucu.log", "a", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "ftpsurucu", "serve"],
            stdin=subprocess.PIPE,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            cwd=str(ROOT),
            env=env,
        )
    finally:
        handle.close()
    body = json.dumps({**record, "password": password, "dav_password": dav_password, "mount_point": str(point)}).encode("utf-8")
    assert process.stdin is not None
    process.stdin.write(body)
    process.stdin.close()
    return _wait_ready(record["id"], process)


def _wait_ready(connection_id: str, process: subprocess.Popen, timeout: float = 15) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Yerel disk hizmeti kapandı.\n" + log_tail())
        state = read_state(connection_id)
        if state.get("pid") == process.pid and state.get("ready") and state.get("port"):
            return state
        time.sleep(0.1)
    _stop_pid(process.pid)
    raise RuntimeError("Yerel disk hizmeti açılmadı.\n" + log_tail())


def _force_unmount_path(path: str) -> None:
    subprocess.run(["/usr/sbin/diskutil", "unmount", "force", path], capture_output=True, text=True)
    if mounted_at(Path(path)):
        subprocess.run(["/sbin/umount", "-f", path], capture_output=True, text=True)


def _raise_nofile() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = min(8192, hard)
    if soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        except (ValueError, OSError):
            pass


def _holders(point: Path) -> list[str]:
    target = str(point)
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-n", "-P", "-d", "cwd", "-F", "cn"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    names: list[str] = []
    command = ""
    for line in result.stdout.splitlines():
        if line.startswith("c"):
            command = line[1:]
        elif line.startswith("n") and (line[1:] == target or line[1:].startswith(target + "/")):
            if command and command != "lsof" and command not in names:
                names.append(command)
            if len(names) >= 4:
                break
    return names


def _stop_pid(pid: int) -> None:
    if not pid_alive(pid):
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    for _ in range(30):
        if not pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def _wait_until(check, seconds: float) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if check():
            return True
        time.sleep(0.1)
    return bool(check())


def _backend(record: dict, password: str, timeout: int) -> FtpBackend:
    return FtpBackend(
        host=record["host"],
        port=int(record["port"]),
        username=record["username"],
        password=password,
        remote_path=record.get("remote_path") or "/",
        tls=record.get("tls") or "off",
        tls_insecure=bool(record.get("tls_insecure")),
        encoding=record.get("encoding") or "utf-8",
        timeout=timeout,
    )


def _retryable(exc: Exception) -> bool:
    text = str(exc).lower()
    if "girişi başarısız" in text or "530" in text:
        return False
    return True
