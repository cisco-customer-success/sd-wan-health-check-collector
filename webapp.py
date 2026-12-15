#!/usr/bin/env python3
"""SD-WAN collector – web page (Python standard library only).

  python webapp.py                 # opens http://127.0.0.1:5050 in your browser
  python webapp.py --port 8080     # different port
  python webapp.py --host 0.0.0.0  # allow other machines (NOT recommended: credentials cross the network)

The password is used once to log in, kept only in memory, and never written anywhere.
The live page is shared with the assessor web app (`sdwan_core/live_ui.py`).
"""
from __future__ import annotations

import argparse
import html
import json
import re
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from collect import OUT_DIR, VERSION, bundle, collector, live_ui, run_collection

JOBS: dict[str, dict] = {}
TITLE = "SD-WAN Health Check Collector"
describe, CAT = live_ui.describe, live_ui.CAT  # re-exported for tests


def page(body: str, refresh: bool = False, script: str = "") -> bytes:
    return live_ui.page(TITLE, body, VERSION, refresh, script)


FORM = f"""<div class=card><form method=post action=/start autocomplete=off>
<label>Customer name</label><input type=text name=customer required>
{live_ui.connection_fields()}
<button>▶ Start collection</button></form>
<div class=note>Only read (GET) requests are sent – nothing on the Manager is changed. The password is used to log in and is never stored.
Passwords, keys and tokens are replaced with “[redacted]” before anything is saved. A read-only Manager account is enough.</div></div>"""


_LOCAL = re.compile(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?(/|$)")  # same rule as the assessor's web.py


class Handler(BaseHTTPRequestHandler):
    server_version = "sdwan-collector"

    def log_message(self, *a):  # keep the console quiet (and never log form data)
        pass

    def _send(self, body: bytes, code=200, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            return self._send(page(FORM))
        if self.path.startswith("/status/"):
            j = JOBS.get(self.path.split("/")[2])
            if not j:
                return self._send(b'{"state":"unknown"}', 404, "application/json")
            return self._send(json.dumps(live_ui.status(j)).encode(), 200, "application/json")
        if self.path.startswith("/job/"):
            jid = self.path.split("/")[2]
            j = JOBS.get(jid)
            if not j:
                return self._send(page("<div class=card><p>Unknown job. <a class=btn href=/>Start again</a></p></div>"), 404)
            st, err, out = j["state"], j["error"], j.get("file", "")
            log = html.escape("\n".join(live_ui.status(j)["log"]))
            if st == "done":
                files, q = j.get("files") or [out], html.escape(jid)  # 'files' = several zips (multitenant)
                if len(files) == 1:
                    got = (f"<p>File: <b>{html.escape(Path(out).name)}</b><br><small>Saved in {html.escape(str(OUT_DIR))}</small></p>"
                           f"<a class=btn href=/download/{q}>⬇ Download the zip</a> "
                           f"<a class=btn href='/viewer#zip=/download/{q}' target=_blank rel=noopener>🔍 View collected data</a> ")
                else:  # multitenant, "one zip per tenant": send each one only to whom it belongs
                    got = (f"<p>{len(files)} files (one per tenant / provider view), saved in "
                           f"<small>{html.escape(str(OUT_DIR))}</small></p><ul>" + "".join(
                               f"<li><b>{html.escape(Path(f).name)}</b> · <a href=/download/{q}/{i}>⬇ download</a> · "
                               f"<a href='/viewer#zip=/download/{q}/{i}' target=_blank rel=noopener>🔍 view</a></li>"
                               for i, f in enumerate(files)) + "</ul>")
                body = (f"<div class=card><h2 class=ok>✔ Collection complete</h2>{live_ui.summary_html(j)}{got}"
                        f"<a class='btn alt' href=/>New collection</a>"
                        f"<div class=note><b>Next:</b> send this zip to your Cisco Customer Success Specialist (CSS) engineer, using the secure method they "
                        f"give you. Please don't post it in public places or chat rooms. Click <b>View collected data</b> to review exactly what is inside "
                        f"(every data set and its JSON file); passwords and keys are already replaced with [redacted]. "
                        f"Later, open <b>viewer.html</b> in the collector folder and choose the zip."
                        + (" <b>Multitenant:</b> each tenant's zip contains only that tenant's data; share it only with "
                           "people allowed to see that tenant." if len(files) > 1 else
                           " <b>Multitenant:</b> this one zip holds every view you chose (provider and tenants); send it to "
                           "Cisco, not to a single tenant. The assessment tool creates one report per view."
                           if j.get("multi") else "") + "</div>"
                        f"<h3>Console</h3><div class=log>{log}</div></div>")
                return self._send(page(body))
            if st == "failed":
                return self._send(page(f"<div class=card><h2 class=err>✖ Collection failed</h2><p>{html.escape(err)}</p>"
                                       f"<a class=btn href=/>Try again</a><h3>Console</h3><div class=log>{log}</div></div>"))
            if st == "choose":
                return self._send(page(live_ui.picker_html(j, f"/job/{jid}/tenants", zip_choice=True)))
            return self._send(page(live_ui.running_html(j), refresh=True, script=live_ui.script(jid)))
        if self.path == "/viewer":  # read-only viewer for the collected zip (runs in the browser)
            v = Path(__file__).resolve().parent / "viewer.html"
            if not v.is_file():
                return self._send(page("<div class=card><p>The viewer file (viewer.html) is missing from this collector folder. "
                                       "Open the zip directly, or download the collector again.</p></div>"), 404)
            return self._send(v.read_bytes())
        if self.path.startswith("/download/"):
            parts = self.path.split("/")
            j = JOBS.get(parts[2])
            if not j or j["state"] != "done":
                return self._send(b"not found", 404, "text/plain")
            files = j.get("files") or [j["file"]]
            i = parts[3] if len(parts) > 3 else "0"
            if not i.isdigit() or int(i) >= len(files):
                return self._send(b"not found", 404, "text/plain")
            p = Path(files[int(i)]).resolve()
            if OUT_DIR.resolve() not in p.parents:  # only files the collector wrote
                return self._send(b"not found", 404, "text/plain")
            return self._send(p.read_bytes(), 200, "application/zip",
                              {"Content-Disposition": f'attachment; filename="{p.name}"'})
        self._send(b"not found", 404, "text/plain")

    def _form(self) -> dict[str, list[str]]:
        try:
            n = max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            n = 0
        return parse_qs(self.rfile.read(min(n, 65536)).decode(errors="replace"))

    def do_POST(self):
        # CSRF guard, same rule as the assessor's web.py. A post with neither header is let through on purpose:
        # browsers always send one on cross-site form posts, and scripts on this computer (curl) send none.
        origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
        own = origin.split("/")[2:3] == [self.headers.get("Host", "")]  # the page this collector served (also with --host)
        if origin and not (_LOCAL.match(origin) or own):  # another web page in the same browser must not drive it
            return self._send(b"Blocked: request did not come from this collector's own page.", 403, "text/plain")
        parts = self.path.split("/")
        if len(parts) == 4 and parts[1] == "job" and parts[3] == "tenants":  # tenant picker answer
            j = JOBS.get(parts[2])
            form = self._form()
            if not j or not live_ui.choose(j, form.get("pick", []), split=form.get("zip") == ["per-tenant"]):
                return self._send(b"not found", 404, "text/plain")
            self.send_response(303)
            self.send_header("Location", f"/job/{parts[2]}")
            return self.end_headers()
        if self.path != "/start":
            return self._send(b"not found", 404, "text/plain")
        f = {k: v[0] for k, v in self._form().items()}
        try:
            url = live_ui.manager_url(f.get("host") or f.get("url", ""), f.get("port") or 443)
        except ValueError as e:
            return self._send(page(f"<div class=card><p class=err>{html.escape(str(e))}</p><a class=btn href=/>Back</a></div>"), 400)
        jid = uuid.uuid4().hex[:10]
        JOBS[jid] = live_ui.new_job(live_ui.COLLECTOR_PHASES, file="")
        args = (jid, url, f.get("username", ""), f.get("password", ""), f.get("customer", "customer"),
                not f.get("insecure"), int(f.get("max_edges") or 100), int(f.get("workers") or 20),
                f.get("tenant_address", ""))
        threading.Thread(target=worker, args=args, daemon=True).start()
        self.send_response(303)
        self.send_header("Location", f"/job/{jid}")
        self.end_headers()


def worker(jid, url, user, pw, customer, verify, max_edges, workers, tenant_address=""):
    j = JOBS[jid]
    log, progress = live_ui.hooks(j)
    try:
        paths = run_collection(url, user, pw, customer, verify, None, max_edges, workers, progress, log,
                               lambda n: live_ui.expect(j, n), choose=lambda avail: live_ui.ask_tenants(j, avail),
                               split=lambda: j.get("split", False), tenant_address=tenant_address)
        multi = len(paths) == 1 and bundle.is_multi(bundle.read_manifest(paths[0]))  # one zip holding several views
        live_ui.finish(j, "done", file=str(paths[0]), files=[str(x) for x in paths], multi=multi)
    except collector.LoginError as e:
        live_ui.finish(j, "failed", f"Login failed: {e}")
    except (collector.TenantError, ValueError) as e:  # tenant choice cancelled / timed out, or invalid input
        live_ui.finish(j, "failed", str(e))
    except Exception as e:
        msg = str(e)
        if "CERTIFICATE_VERIFY_FAILED" in msg:
            msg = "The Manager's TLS certificate is not trusted by this computer. Tick 'Skip TLS certificate check'."
        live_ui.finish(j, "failed", f"{type(e).__name__}: {msg[:300]}")
    finally:
        pw = None  # drop the password reference


def main():
    live_ui.any_charset()
    import logging
    logging.basicConfig(level=logging.ERROR, format="%(message)s")
    ap = argparse.ArgumentParser(description="SD-WAN collector web page")
    ap.add_argument("--host", default="127.0.0.1", help="Listen address (default 127.0.0.1 = this computer only)")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--no-browser", action="store_true", help="Don't open the browser automatically")
    a = ap.parse_args()
    if a.host not in ("127.0.0.1", "localhost"):
        print("WARNING: listening on", a.host, "– other machines can reach this page and credentials would cross the network without TLS.")
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://{'127.0.0.1' if a.host in ('0.0.0.0', '') else a.host}:{a.port}"
    print(f"SD-WAN Health Check Collector v{VERSION} running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
