from __future__ import annotations

import json
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from pathlib import Path

from ftpsurucu.backend import BackendError
from ftpsurucu.config import connections, delete_connection, find_connection, make_connection, upsert
from ftpsurucu.keychain import KeychainError, delete_password, get_password, set_password
from ftpsurucu.service import connection_status, mount_connection, preflight, reveal, unmount_connection

PAGE = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FTP Sürücü</title>
<style>
  :root { color-scheme: light; --ink:#1c2430; --muted:#5c6b7a; --line:#d9e0e7; --paper:#f5f7fa; --card:#fff; --blue:#0f4c81; --green:#0f7b4c; }
  * { box-sizing: border-box; }
  body { margin:0; font: 15px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color:var(--ink); background:var(--paper); }
  main { max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 28px; margin: 0 0 6px; letter-spacing: -0.03em; }
  .lead { color: var(--muted); margin: 0 0 22px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 16px; margin-bottom: 14px; }
  form { display:grid; grid-template-columns: 1fr 1fr; gap: 10px 12px; }
  label { display:flex; flex-direction:column; gap: 4px; font-size: 12px; color: var(--muted); }
  input, select { font: inherit; color: var(--ink); border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; background: #fff; }
  .wide { grid-column: 1 / -1; }
  .row { display:flex; gap: 8px; align-items:center; flex-wrap: wrap; }
  button { font: inherit; border: 0; border-radius: 8px; padding: 8px 12px; background: var(--blue); color: white; cursor: pointer; }
  button.ghost { background: #e8eef5; color: var(--ink); }
  button.warn { background: #f3e4e1; color: #8d2d24; }
  button:disabled { opacity: .55; cursor: wait; }
  .item { display:flex; justify-content:space-between; gap: 12px; align-items:center; }
  .name { font-weight: 650; }
  .meta { color: var(--muted); font-size: 13px; margin-top: 2px; }
  .badge { font-size: 12px; border-radius: 99px; padding: 3px 8px; background: #e7ecef; color: #44515e; }
  .badge.on { background: #e5f6ee; color: var(--green); }
  .error { color: #8d2d24; font-size: 13px; margin-top: 6px; }
  #banner { display:none; margin-bottom: 12px; padding: 10px 12px; border-radius: 10px; background: #f8ece9; color: #8d2d24; }
  .check { flex-direction: row; align-items: center; gap: 8px; color: var(--ink); font-size: 14px; }
</style>
</head>
<body>
<main>
  <h1>FTP Sürücü</h1>
  <p class="lead">Her FTP sunucusu Finder'da ayrı bir klasör olur. Açıp dosya kopyalayabilir, silebilir ve kaydedebilirsin.</p>
  <div id="banner"></div>
  <section class="card">
    <form id="form">
      <label>Ad<input name="name" required placeholder="Kamera"></label>
      <label>Sunucu<input name="host" required placeholder="192.168.1.20"></label>
      <label>Port<input name="port" type="number" value="21" min="1" max="65535"></label>
      <label>Kullanıcı<input name="username" required></label>
      <label>Şifre<input name="password" type="password"></label>
      <label>Uzak klasör<input name="remote_path" value="/"></label>
      <label>Şifreleme
        <select name="tls">
          <option value="off">Yok (düz FTP)</option>
          <option value="explicit">FTPS (açık)</option>
          <option value="implicit">FTPS (kapalı, port 990)</option>
        </select>
      </label>
      <label class="check"><input name="tls_insecure" type="checkbox"> Kendinden imzalı sertifikaya izin ver</label>
      <div class="wide row">
        <button type="submit">Ekle ve bağla</button>
        <button type="button" class="ghost" id="test">Önce dene</button>
      </div>
    </form>
  </section>
  <section id="list"></section>
</main>
<script>
const banner = document.getElementById("banner");
function showError(error) {
  banner.style.display = "block";
  banner.style.background = "#f8ece9";
  banner.style.color = "#8d2d24";
  banner.textContent = error.message || String(error);
}
function clearError() { banner.style.display = "none"; }
async function api(path, options) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + panelToken }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "İşlem başarısız");
  return data;
}
const launchToken = location.hash.slice(1);
if (launchToken) {
  sessionStorage.setItem("ftpsurucu-token", launchToken);
  history.replaceState(null, "", "/");
}
const panelToken = sessionStorage.getItem("ftpsurucu-token") || "";
function formData() {
  const form = document.getElementById("form");
  const data = Object.fromEntries(new FormData(form).entries());
  data.port = Number(data.port || 21);
  data.tls_insecure = form.tls_insecure.checked;
  data.remote_path = data.remote_path || "/";
  return data;
}
function draw(items) {
  const root = document.getElementById("list");
  if (!items.length) {
    root.innerHTML = '<section class="card"><div class="meta">Henüz bağlantı yok.</div></section>';
    return;
  }
  root.innerHTML = items.map(item => `
    <section class="card" data-id="${item.id}">
      <div class="item">
        <div>
          <div class="name">${escapeHtml(item.name)}</div>
          <div class="meta">${escapeHtml(item.username)}@${escapeHtml(item.host)}:${item.port} · ${escapeHtml(item.remote_path)}</div>
          ${item.mounted ? `<div class="meta">${escapeHtml(item.mount_point)}</div>` : ""}
          ${item.error ? `<div class="error">${escapeHtml(item.error)}</div>` : ""}
        </div>
        <span class="badge ${item.mounted ? "on" : ""}">${item.mounted ? "bağlı" : "kapalı"}</span>
      </div>
      <div class="row" style="margin-top:12px">
        ${item.mounted
          ? '<button data-act="open">Finder\\'da aç</button><button class="ghost" data-act="unmount">Kopar</button>'
          : '<button data-act="mount">Bağla</button>'}
        <button class="ghost" data-act="password">Şifreyi değiştir</button>
        <button class="warn" data-act="delete">Sil</button>
      </div>
    </section>`).join("");
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[ch]));
}
async function refresh() {
  const data = await api("/api/connections");
  draw(data.connections);
}
document.getElementById("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearError();
  const button = event.submitter;
  button.disabled = true;
  try {
    await api("/api/connections", { method: "POST", body: JSON.stringify({ ...formData(), mount: true }) });
    event.target.reset();
    event.target.port.value = 21;
    event.target.remote_path.value = "/";
    await refresh();
  } catch (error) { showError(error); }
  finally { button.disabled = false; }
});
document.getElementById("test").addEventListener("click", async () => {
  clearError();
  try {
    const result = await api("/api/test", { method: "POST", body: JSON.stringify(formData()) });
    banner.style.display = "block";
    banner.style.background = "#e5f6ee";
    banner.style.color = "#0f7b4c";
    banner.textContent = result.message;
  } catch (error) {
    banner.style.background = "#f8ece9";
    banner.style.color = "#8d2d24";
    showError(error);
  }
});
document.getElementById("list").addEventListener("click", async (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const card = button.closest("[data-id]");
  const id = card.dataset.id;
  const act = button.dataset.act;
  clearError();
  button.disabled = true;
  try {
    if (act === "delete" && !confirm("Bu bağlantı silinsin mi?")) return;
    if (act === "password") {
      const password = prompt("Yeni şifre");
      if (password === null) return;
      await api(`/api/connections/${id}/password`, { method: "POST", body: JSON.stringify({ password }) });
    } else if (act === "delete") {
      await api(`/api/connections/${id}`, { method: "DELETE" });
    } else {
      await api(`/api/connections/${id}/${act}`, { method: "POST", body: "{}" });
    }
    await refresh();
  } catch (error) { showError(error); }
  finally { button.disabled = false; }
});
refresh().catch(showError);
setInterval(() => refresh().catch(() => {}), 4000);
</script>
</body>
</html>
"""


class PanelHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FtpSurucuPanel/1.0"

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        host = f"127.0.0.1:{self.server.server_address[1]}"
        required = self.command != "GET" or urlsplit(self.path).path not in {"/", "/favicon.ico"}
        authorized = secrets.compare_digest(
            self.headers.get("Authorization", "").encode("latin-1"), self.server.authorization
        )
        if self.headers.get_all("Host") != [host] or (required and not authorized):
            self.close_connection = True
            self._json(403, {"error": "Panel oturumu geçersiz. Paneli terminalden yeniden aç."})
            return False
        return True

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self._bytes(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/api/connections":
            self._json(200, {"connections": [connection_status(item) for item in self._records()]})
            return
        if path == "/favicon.ico":
            self._bytes(204, b"", "text/plain")
            return
        self._json(404, {"error": "bulunamadı"})

    def do_POST(self) -> None:
        self._route("POST")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def _route(self, method: str) -> None:
        path = unquote(urlsplit(self.path).path)
        try:
            body = self._json_body()
            if path == "/api/connections" and method == "POST":
                self._add(body)
                return
            if path == "/api/test" and method == "POST":
                self._test(body)
                return
            parts = [part for part in path.split("/") if part]
            if len(parts) >= 3 and parts[0] == "api" and parts[1] == "connections":
                connection_id = parts[2]
                action = parts[3] if len(parts) > 3 else ""
                if method == "DELETE" and not action:
                    self._remove(connection_id)
                    return
                if method == "POST" and action == "mount":
                    self._mount(connection_id)
                    return
                if method == "POST" and action == "unmount":
                    self._unmount(connection_id)
                    return
                if method == "POST" and action == "open":
                    record = find_connection(connection_id)
                    status = connection_status(record)
                    if not status["mounted"]:
                        raise RuntimeError("Önce diski bağla")
                    reveal(Path(status["mount_point"]))
                    self._json(200, {"ok": True})
                    return
                if method == "POST" and action == "password":
                    set_password(find_connection(connection_id)["id"], body.get("password", ""))
                    self._json(200, {"ok": True})
                    return
            self._json(404, {"error": "bulunamadı"})
        except KeyError:
            self._json(404, {"error": "bağlantı yok"})
        except (ValueError, KeychainError, RuntimeError, BackendError) as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:
            self._json(500, {"error": str(exc)})

    def _add(self, body: dict) -> None:
        record = make_connection(
            name=body.get("name", ""),
            host=body.get("host", ""),
            username=body.get("username", ""),
            port=int(body.get("port") or 21),
            remote_path=body.get("remote_path") or "/",
            tls=body.get("tls") or "off",
            tls_insecure=bool(body.get("tls_insecure")),
            encoding=body.get("encoding") or "utf-8",
        )
        password = body.get("password") or ""
        if body.get("mount"):
            preflight(record, password, attempts=1)
        set_password(record["id"], password)
        upsert(record)
        mounted = ""
        if body.get("mount"):
            try:
                mounted = str(mount_connection(record, password, open_finder=True))
            except Exception:
                delete_connection(record["id"])
                delete_password(record["id"])
                raise
        self._json(200, {"ok": True, "id": record["id"], "mount_point": mounted})

    def _test(self, body: dict) -> None:
        record = {
            "host": (body.get("host") or "").strip(),
            "port": int(body.get("port") or 21),
            "username": (body.get("username") or "").strip(),
            "remote_path": body.get("remote_path") or "/",
            "tls": body.get("tls") or "off",
            "tls_insecure": bool(body.get("tls_insecure")),
            "encoding": "utf-8",
        }
        summary = preflight(record, body.get("password") or "", attempts=1)
        self._json(200, {"ok": True, "message": f"Bağlantı tamam. Kök klasörde {summary}."})

    def _mount(self, connection_id: str) -> None:
        record = find_connection(connection_id)
        point = mount_connection(record, get_password(record["id"]), open_finder=True)
        self._json(200, {"ok": True, "mount_point": str(point)})

    def _unmount(self, connection_id: str) -> None:
        unmount_connection(find_connection(connection_id))
        self._json(200, {"ok": True})

    def _remove(self, connection_id: str) -> None:
        record = find_connection(connection_id)
        if connection_status(record)["mounted"]:
            unmount_connection(record)
        delete_password(record["id"])
        delete_connection(record["id"])
        self._json(200, {"ok": True})

    def _records(self):
        return connections()

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("istek gövdesi nesne olmalı")
        return data

    def _json(self, code: int, payload: dict) -> None:
        self._bytes(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _bytes(self, code: int, data: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, fmt: str, *args) -> None:
        return


def run_panel() -> int:
    server = None
    for port in range(8741, 8761):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), PanelHandler)
            break
        except OSError:
            continue
    if server is None:
        print("Panel portu açılamadı.")
        return 1
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    token = secrets.token_urlsafe(32)
    server.authorization = f"Bearer {token}".encode("ascii")
    launch_url = url + "#" + token
    print(f"Panel açık: {url}")
    print("Bu pencereyi kapatırsan panel kapanır. Bağlı FTP diskleri açık kalır.")

    def open_browser() -> None:
        # Keep the session URL out of the launcher command line.
        script = f"""ObjC.import("AppKit");
const url = $.NSURL.URLWithString({json.dumps(launch_url)});
if (!$.NSWorkspace.sharedWorkspace.openURL(url)) throw new Error("openURL");
"""
        result = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript"], input=script, text=True, capture_output=True)
        if result.returncode != 0:
            print(f"Tarayıcı açılamadı. Bu oturum için aç: {launch_url}", flush=True)

    threading.Timer(0.4, open_browser).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPanel kapatıldı.")
    finally:
        server.server_close()
    return 0
