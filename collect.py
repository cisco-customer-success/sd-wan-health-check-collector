#!/usr/bin/env python3
"""SD-WAN collector – command line.

Collects read-only data from Cisco Catalyst SD-WAN Manager and writes one zip for the
SD-WAN assessor. Nothing on the Manager is changed (GET requests only; on a multitenant
Manager, opening a tenant's read view is the one extra call – it changes no configuration).

Examples
  python collect.py --url https://vmanage.example.com -u readonly-user --customer "ACME"
  python collect.py --url https://10.1.1.1:8443 -u admin --customer ACME --insecure      (lab / self-signed)
  python collect.py --url mt-manager -u provider-admin --list-tenants                   (multitenant)
  python collect.py --url mt-manager -u provider-admin --customer SP --tenants "provider,Tenant A"
The password is asked for (hidden), or read from the SDWAN_PW environment variable.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
import time
from pathlib import Path

try:  # packaged collector: core modules are shipped in ./sdwan_core
    from sdwan_core import bundle, collector, endpoints, live_ui
except ImportError:  # running inside the assessor repo during development
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from sdwan_assessor import bundle, collector, endpoints, live_ui  # type: ignore

HERE = Path(__file__).resolve().parent
VERSION = (HERE / "VERSION").read_text(encoding="utf-8").strip() if (HERE / "VERSION").exists() else "dev"
OUT_DIR = HERE / "output"


def run_collection(url: str, username: str, password: str, customer: str, verify_tls: bool = True,
                   ca_bundle: str | None = None, max_edges: int = 100, workers: int = 20,
                   progress=None, log=None, expect=None, tenants: str | None = None, choose=None,
                   split=False, tenant_address: str = "") -> list[Path]:
    """Login once, collect, write the zip(s), log out. Returns the zip paths.

    Several views (multitenant): one zip holding every view (default), or one zip per view when split is true
    (split may be a function, read once the tenants are chosen – the web picker asks both at the same time).

    tenants (multitenant provider login only): 'all' or a comma list of tenant names/IDs, 'provider' = the
    provider's own view. None = the login's own view; on a provider login with tenants that stops with
    TenantChoiceNeeded, so nobody's data is collected by accident – unless choose(available_tenants) is given
    (web page picker): it returns the scopes to collect, or None to cancel.
    """
    say = log or (lambda m: None)
    c = _collector(url, username, password, verify_tls, ca_bundle, workers, tenant_address)
    t0, multi = time.monotonic(), None
    try:
        say("Logging in…")
        c.login()
        mt = c.tenancy()
        avail = c.list_tenants() if mt["multi"] and mt["provider"] else []
        if tenants is not None and not (mt["multi"] and mt["provider"]):
            raise collector.TenantError("Choosing tenants needs a provider login on a multitenant Manager.")
        if tenants is None and avail and choose:
            say(f"Multitenant Manager, provider login: {len(avail)} tenant(s). Waiting for your choice…")
            scopes = choose(avail)
            if not scopes:
                raise collector.TenantError(live_ui.NO_CHOICE)
        elif tenants is None and avail:
            raise collector.TenantChoiceNeeded(
                f"This multitenant Manager has {len(avail)} tenants: {', '.join(t['name'] for t in avail)}. "
                "Choose which to collect (--tenants all, or names separated by commas; 'provider' = shared controllers).")
        else:
            scopes = collector.pick_tenants(avail, tenants) if tenants is not None else [None]
        if mt["multi"]:
            say(f"Multitenant Manager ({'provider' if mt['provider'] else 'tenant'} login); collecting {len(scopes)} scope(s).")
        used: set[str] = set()
        meta = {"name": "sdwan-collector", "version": VERSION}
        # read once, now: the web picker has already answered (tenants and output are chosen together)
        one = len(scopes) > 1 and not (split() if callable(split) else split)
        multi = bundle.MultiBundle(OUT_DIR, customer, c.base_url, username, meta) if one else None

        def save(t, res):
            ok = sum(r.ok for r in res)
            say(f"Collected {ok}/{len(res)} data sets in {time.monotonic() - t0:.0f} s. Writing the bundle…")
            label, tag = collector.scope_label(customer, mt, t, used, res)
            if multi:
                multi.add(label, tag, res)
                return multi.path
            path = bundle.write_bundle(OUT_DIR, label, c.base_url, username, res, meta, tenant=tag)
            say(f"Done: {path}")
            return path

        own = mt["tenant_id"] if mt["multi"] and not mt["provider"] else None  # tenant's own login
        paths = collector.collect_tenants(c, scopes, save, max_edges, progress, say, expect, own_tenant=own)
        if multi:
            say(f"Done: {multi.close()} ({len(multi.scopes)} views in one zip)")
            multi = None
            return paths[:1]
        return paths
    finally:
        if multi:  # a later view failed: keep the finished views in a valid zip, or drop an empty one
            kept = multi.abort()
            if kept:
                say(f"Kept the {len(multi.scopes)} finished view(s): {kept}")
        c.logout()


def _collector(url, username, password, verify_tls=True, ca_bundle=None, workers=20, tenant_address=""):
    c = collector.Collector(url, username, password, verify_tls=verify_tls, workers=workers, tenant_address=tenant_address)
    if ca_bundle:  # corporate CA bundle for TLS verification
        c.verify_tls = c.session.verify = ca_bundle
    return c


def show_tenants(url, username, password, verify_tls=True, ca_bundle=None, tenant_address="") -> int:
    """--list-tenants: log in, print the tenancy mode and tenants, log out."""
    c = _collector(url, username, password, verify_tls, ca_bundle, tenant_address=tenant_address)
    try:
        c.login()
        mt = c.tenancy()
        ts = c.list_tenants() if mt["multi"] and mt["provider"] else []
    finally:
        c.logout()
    if not mt["multi"]:
        print("Single-tenant Manager: no tenants to choose.")
    elif not mt["provider"]:
        print("Multitenant Manager, tenant login: collects this tenant only.")
    else:
        print(f"Multitenant Manager, provider login. {len(ts)} tenant(s):")
        for t in ts:
            print(f"  {t['name']:<30} {t['id']}" + (f"  ({t['org']})" if t["org"] and t["org"] != t["name"] else ""))
        print("Collect with --tenants all, or --tenants \"provider,<name>,…\"")
    return 0


def main() -> int:
    live_ui.any_charset()
    logging.basicConfig(level=logging.ERROR, format="%(message)s")  # keep the console clean for end users
    ap = argparse.ArgumentParser(description="Read-only SD-WAN data collector for the SD-WAN assessor.")
    ap.add_argument("--url", "--host", dest="url", required=True, help="SD-WAN Manager name or IP (https is implied)")
    ap.add_argument("--port", default=443, help="Manager HTTPS port (default 443)")
    ap.add_argument("-u", "--username", required=True)
    ap.add_argument("--customer", help="Customer name (used in the file name)")
    ap.add_argument("--verify-tls", action="store_true", help="Check the Manager's TLS certificate (default: skipped)")
    ap.add_argument("--insecure", action="store_true", help=argparse.SUPPRESS)  # old flag; skipping is now the default
    ap.add_argument("--ca-bundle", help="Path to a corporate CA bundle (.pem) for TLS verification")
    ap.add_argument("--max-edges", type=int, default=100, help="Edges sampled for per-device data (default 100)")
    ap.add_argument("--workers", type=int, default=20, help="Parallel API calls (default 20; lower for busy Managers)")
    ap.add_argument("--tenants", help="Multitenant Manager, provider login: 'all' or tenant names/IDs separated by "
                                      "commas ('provider' = shared controllers). Output: see --zip.")
    ap.add_argument("--list-tenants", action="store_true", help="Show the Manager's tenants and stop")
    ap.add_argument("--tenant-address", default="",
                    help="Multitenant tenant login without DNS: the tenant's own name (e.g. tenant1.example.com); "
                         "--url is then the Manager IP")
    ap.add_argument("--zip", choices=("one", "per-tenant"), default="one",
                    help="Several tenants: one zip with every view (default) or one zip per tenant")
    a = ap.parse_args()
    if not (a.customer or a.list_tenants):
        ap.error("--customer is required")

    url = live_ui.manager_url(a.url, a.port)
    pw = os.environ.get("SDWAN_PW") or getpass.getpass(f"Password for {a.username}@{url}: ")
    last = [0.0]

    def progress(i, n, key):
        if time.monotonic() - last[0] > 0.5 or i == n:
            last[0] = time.monotonic()
            print(f"\r  {i}/{n}  {key[:60]:<60}", end="", flush=True)
            if i == n:
                print()

    try:
        if a.list_tenants:
            return show_tenants(url, a.username, pw, a.verify_tls or bool(a.ca_bundle), a.ca_bundle, a.tenant_address)
        paths = run_collection(url, a.username, pw, a.customer, a.verify_tls or bool(a.ca_bundle), a.ca_bundle,
                               a.max_edges, a.workers, progress, log=print, tenants=a.tenants,
                               split=a.zip == "per-tenant", tenant_address=a.tenant_address)
    except collector.LoginError as e:
        print(f"\nLogin failed: {e}", file=sys.stderr)
        return 2
    except (collector.TenantError, ValueError) as e:  # tenant choice / invalid input (e.g. tenant address)
        print(f"\n{e}", file=sys.stderr)
        return 3
    except Exception as e:  # plain-language error, no stack trace for end users
        msg = str(e)
        if "CERTIFICATE_VERIFY_FAILED" in msg:
            msg = "TLS certificate not trusted. Use --ca-bundle <your-ca.pem>, or leave out --verify-tls."
        print(f"\nCollection failed: {type(e).__name__}: {msg}", file=sys.stderr)
        return 1
    print("\nSend " + ("this file" if len(paths) == 1 else "these files") + " to your Cisco team:\n  "
          + "\n  ".join(map(str, paths)))
    print(f"To review what is inside, open viewer.html (in {HERE}) in a browser and choose the zip.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
