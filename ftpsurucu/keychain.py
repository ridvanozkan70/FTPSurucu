from __future__ import annotations

import fcntl
import os
import subprocess
from pathlib import Path

from ftpsurucu.config import data_dir


class KeychainError(Exception):
    pass


class PasswordNotFound(KeychainError):
    pass


class _AuthorizationRequired(KeychainError):
    pass


def _helper() -> Path:
    root = Path(__file__).resolve().parent.parent
    for candidate in (
        root.parent / "MacOS" / "FtpSurucuKeychain",
        root / "FTP Sürücü.app" / "Contents" / "MacOS" / "FtpSurucuKeychain",
        root / "dist" / "FTP Sürücü.app" / "Contents" / "MacOS" / "FtpSurucuKeychain",
    ):
        if candidate.is_file():
            return candidate
    raise KeychainError("Anahtar Zinciri bileşeni bulunamadı. mac/build.sh ile uygulamayı derle.")


def _invoke(helper: Path, action: str, account: str, password: bytes = b"") -> str:
    result = subprocess.run([str(helper), action, account], input=password, capture_output=True)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        error = {2: PasswordNotFound, 3: _AuthorizationRequired}.get(result.returncode, KeychainError)
        raise error(detail or "Anahtar Zinciri işlemi tamamlanamadı")
    return result.stdout.decode("utf-8")


def _run(action: str, account: str, password: str = "") -> str:
    directory = data_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / "keychain.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        helper = _helper()
        try:
            return _invoke(helper, action, account, password.encode("utf-8"))
        except _AuthorizationRequired:
            if action != "migrate":
                raise
            # Older items may trust Apple's tool but not our new helper. Read
            # only the legacy service, then send that password over a pipe.
            command = ["/usr/bin/security", "find-generic-password", "-s", "com.ftpsurucu.password", "-a", account, "-w"]
            if keychain := os.environ.get("FTPSURUCU_KEYCHAIN"):
                command.append(keychain)
            try:
                legacy = subprocess.run(command, capture_output=True, timeout=5)
            except subprocess.TimeoutExpired as exc:
                raise KeychainError("Eski Anahtar Zinciri kaydı erişim izni bekliyor") from exc
            if legacy.returncode != 0:
                raise
            return _invoke(helper, "migrate-legacy", account, legacy.stdout.removesuffix(b"\n"))


def set_password(account: str, password: str) -> None:
    _run("set", account, password)


def get_password(account: str) -> str:
    return _run("get", account)


def delete_password(account: str) -> None:
    _run("delete", account)


def migrate_password(account: str) -> None:
    _run("migrate", account)
