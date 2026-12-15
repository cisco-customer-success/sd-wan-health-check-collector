"""Read-only SD-WAN Manager collector.

Safety rules enforced in code:
- Only GET requests to /dataservice are allowed. The two exceptions are the
  login form POST to /j_security_check (required by Manager to authenticate) and,
  on a multitenant Manager, POST /dataservice/tenant/<id>/vsessionid (opens a
  read view of one tenant; changes no configuration) – see open_tenant_view().
- Credentials live only in memory for the session; never logged or saved.
- Requests are rate-limited so we don't load the customer's controllers.
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

import requests
import urllib3

from .bundle import slug

log = logging.getLogger(__name__)
_SAFE_ID = re.compile(r"[A-Za-z0-9_.:-]+")
# Data the Manager serves one request at a time (live running configs, ~3.5 s each): own lane, this many in flight.
# Measured on a 26.x Manager: 20 configs took ~70 s with 1, 5 or 20 parallel requests; 20 at once caused timeouts.
SLOW_LANE = {"running_config": 2}
_TENANT_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
_HOSTNAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")  # tenant IDs are UUIDs; nothing that could change the URL path
TENANT_SWITCH = "/dataservice/tenant/{}/vsessionid"  # the only non-GET API call besides login


class ReadOnlyViolation(RuntimeError):
    """Raised if anything tries to send a non-GET API request."""


class LoginError(RuntimeError):
    pass


@dataclass
class EndpointResult:
    key: str
    path: str
    ok: bool
    status: int | None
    seconds: float
    data: Any = None
    error: str | None = None


@dataclass
class Collector:
    base_url: str
    username: str
    password: str = field(repr=False)
    verify_tls: bool = True
    workers: int = 20          # parallel API calls
    max_retries: int = 3       # on HTTP 429/503 (Manager busy) with exponential back-off
    timeout: tuple[int, int] = (10, 90)
    session: requests.Session = field(default_factory=requests.Session, repr=False)
    tenant_address: str = ""   # multitenant tenant login without DNS: connect to the Manager IP, present this name
    _token: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        if not self.base_url.startswith("https://"):
            raise ValueError("Manager URL must start with https://")
        self.tenant_address = (self.tenant_address or "").strip().lower()
        if self.tenant_address and not _HOSTNAME.fullmatch(self.tenant_address):
            raise ValueError("Tenant address must be a plain name such as tenant1.example.com (no https://, port or path).")
        self._apply_tenant_address()
        self.session.verify = self.verify_tls
        from requests.adapters import HTTPAdapter
        ad = HTTPAdapter(pool_connections=4, pool_maxsize=max(self.workers, 10))
        self.session.mount("https://", ad)
        if not self.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _apply_tenant_address(self) -> None:
        """The Manager tells tenants apart by the requested host name: send the tenant's name, keep the IP connection."""
        if self.tenant_address:
            port = urlsplit(self.base_url).port
            self.session.headers["Host"] = self.tenant_address + (f":{port}" if port and port != 443 else "")

    # --- auth -----------------------------------------------------------
    def login(self) -> None:
        self._apply_tenant_address()
        for attempt in range(self.max_retries + 1):
            r = self.session.post(
                f"{self.base_url}/j_security_check",
                data={"j_username": self.username, "j_password": self.password},
                timeout=self.timeout,
                allow_redirects=False,
                verify=self.verify_tls,
            )
            if r.status_code not in (429, 503) or attempt == self.max_retries:
                break
            time.sleep(min(2 ** (attempt + 1), 10))  # Manager busy/starting: back off
        # Successful login returns 200 with empty body; failure returns HTML.
        if r.status_code != 200 or "<html" in r.text.lower():
            msg = ("Manager is busy or unavailable (HTTP 503) – try again in a few minutes."
                   if r.status_code in (429, 503) else "Check URL and credentials. On a multitenant Manager, tenant "
                   "users must use their tenant's own address (for example tenant1.example.com): if it has no DNS record, "
                   "enter the Manager's IP and fill in 'Tenant address' (--tenant-address).")
            raise LoginError(f"Login failed (HTTP {r.status_code}). {msg}")
        t = self.session.get(f"{self.base_url}/dataservice/client/token", timeout=self.timeout,
                             verify=self.verify_tls)
        if t.status_code == 200 and t.text and "<html" not in t.text.lower():
            self._token = t.text.strip()
            self.session.headers["X-XSRF-TOKEN"] = self._token
        self.password = ""  # drop it from memory once we are in

    def logout(self) -> None:
        try:  # GET logout is read-only and ends the session on the Manager
            self.session.get(f"{self.base_url}/logout", timeout=(5, 15), allow_redirects=False,
                             verify=self.verify_tls)
        except requests.RequestException:
            pass

    # --- multitenancy ----------------------------------------------------
    def tenancy(self) -> dict:
        """{'multi', 'provider', 'tenant_id'} for the logged-in user (False/"" if the Manager doesn't say)."""
        r = self.request("GET", "/dataservice/client/server")
        try:
            d = r.json().get("data", {}) if r.status_code == 200 else {}
        except ValueError:
            d = {}
        multi, provider = d.get("tenancyMode") == "MultiTenant", "provider" in (d.get("userMode"), d.get("viewMode"))
        tid = str(d.get("tenantId") or "")
        own = multi and not provider
        # tenant_id: only for a tenant's own login (its data must not list other tenants); "" if unknown -> fail safe
        out = {"multi": multi, "provider": provider, "tenant_id": tid if own and _TENANT_ID.fullmatch(tid) else ""}
        if own:  # tenant users log in via <tenant>.<providerDomain> and can't read the tenant list: name from the address
            host = self.tenant_address or urlsplit(self.base_url).hostname or ""
            dom = str(d.get("providerDomain") or "").lower().strip(".")
            if dom and host.lower().endswith("." + dom):
                out["tenant_hint"] = host[: -len(dom) - 1]
        return out

    def list_tenants(self) -> list[dict]:
        """Tenants a provider can see: [{'id','name','org'}]. Empty for single-tenant Managers or tenant users."""
        r = self.request("GET", "/dataservice/tenant")
        try:
            rows = r.json().get("data", []) if r.status_code == 200 else []
        except ValueError:
            rows = []
        out = []
        for t in rows:
            tid = str(t.get("tenantId") or t.get("tenant-id") or "")
            if _TENANT_ID.fullmatch(tid):
                out.append({"id": tid, "name": str(t.get("name") or t.get("orgName") or tid),
                            "org": str(t.get("orgName") or "")})
        return out

    def open_tenant_view(self, tenant_id: str) -> None:
        """Switch into one tenant's view (provider login). The one allowed non-GET call; it changes no configuration.
        Every later read carries the VSessionId header until close_tenant_view()."""
        if not _TENANT_ID.fullmatch(tenant_id or ""):
            raise ReadOnlyViolation(f"Blocked tenant switch: unexpected tenant ID {tenant_id!r}")
        self.close_tenant_view()
        r = self.session.post(f"{self.base_url}{TENANT_SWITCH.format(tenant_id)}", timeout=self.timeout,
                              allow_redirects=False, verify=self.verify_tls)
        try:
            vs = r.json().get("VSessionId") if r.status_code == 200 else None
        except ValueError:
            vs = None
        if not vs:
            raise TenantError(f"Could not open the tenant's view (HTTP {r.status_code}). Is this a provider login?")
        self.session.headers["VSessionId"] = vs  # a session secret: never logged or saved

    def close_tenant_view(self) -> None:
        self.session.headers.pop("VSessionId", None)

    # --- read-only request ---------------------------------------------
    def request(self, method: str, path: str, **kw: Any) -> requests.Response:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"Blocked {method} {path}: collector is read-only")
        if not path.startswith("/dataservice/"):
            raise ReadOnlyViolation(f"Blocked path outside /dataservice: {path}")
        # verify passed explicitly: env REQUESTS_CA_BUNDLE would otherwise override session.verify
        for attempt in range(self.max_retries + 1):
            r = self.session.get(f"{self.base_url}{path}", timeout=self.timeout, verify=self.verify_tls, **kw)
            if r.status_code not in (429, 503) or attempt == self.max_retries:
                return r
            ra = r.headers.get("Retry-After", "")
            time.sleep(min(float(ra), 30) if ra.replace(".", "", 1).isdigit() else min(2 ** attempt, 8))  # Manager busy
        return r

    def get(self, key: str, path: str) -> EndpointResult:
        t0 = time.monotonic()
        try:
            r = self.request("GET", path)
            dt = time.monotonic() - t0
            if r.status_code != 200:
                return EndpointResult(key, path, False, r.status_code, dt, error=r.text[:200])
            try:
                body = r.json()
            except ValueError:
                # Some endpoints (device config) return text/HTML: keep it as text.
                body = {"text": r.text, "content_type": r.headers.get("content-type", "")}
            return EndpointResult(key, path, True, 200, dt, data=body)
        except ReadOnlyViolation:
            raise
        except requests.RequestException as e:
            return EndpointResult(key, path, False, None, time.monotonic() - t0, error=str(e)[:200])

    def collect(
        self,
        endpoints: list[tuple[str, str, str]],
        progress: Callable[[int, int, str], None] | None = None,
    ) -> list[EndpointResult]:
        jobs = [(key, path) for key, _cat, path in endpoints]
        res = self._parallel(jobs, lambda j: self.get(*j), progress, lambda j: j[0])
        for r in res:
            log.info("%s %s %s", "OK " if r.ok else "ERR", r.status, r.path)
        return res

    def _parallel(self, jobs, fn, progress=None, label=lambda j: str(j), workers: int | None = None):
        """Run fn(job) for every job on `workers` threads; results keep the job order."""
        from concurrent.futures import ThreadPoolExecutor, as_completed
        out = [None] * len(jobs)
        done = 0
        if not jobs:
            return out
        with ThreadPoolExecutor(max_workers=workers or self.workers) as ex:
            futs = {ex.submit(fn, j): i for i, j in enumerate(jobs)}
            for f in as_completed(futs):
                i = futs[f]
                out[i] = f.result()
                done += 1
                if progress:
                    progress(done, len(jobs), label(jobs[i]))
        return out

    def collect_paths(self, key: str, paths: dict[str, str],
                      progress: Callable[[int, int, str], None] | None = None) -> EndpointResult:
        """One GET per id with its own path ({id: path}); data = {"per_id": {id: body}}. Unsafe ids are skipped."""
        items = [(i, p) for i, p in paths.items() if i and _SAFE_ID.fullmatch(str(i)) and p.startswith("/dataservice/")]
        t0 = time.monotonic()
        res = self._parallel(items, lambda ip: self.get(key, ip[1]), progress, lambda ip: f"{key} {ip[0]}")
        got = {i: r.data for (i, _), r in zip(items, res) if r.ok}
        errs = [f"{i}: {r.status}" for (i, _), r in zip(items, res) if not r.ok]
        ok = bool(got) or not items
        return EndpointResult(key, "per-id paths", ok, 200 if ok else None, time.monotonic() - t0,
                              data={"per_id": got, "requested": len(items)} if ok else None,
                              error=(f"{len(errs)}/{len(items)} not read: " + "; ".join(errs))[:200] if errs else None)

    def collect_per_id(self, key: str, tmpl: str, ids: list[str],
                       progress: Callable[[int, int, str], None] | None = None) -> EndpointResult:
        """One GET per id (tmpl has {id}); data = {"per_id": {id: body}}. One failure is recorded, not fatal."""
        ids = [i for i in dict.fromkeys(ids) if i and _SAFE_ID.fullmatch(str(i))]
        t0 = time.monotonic()
        res = self._parallel(ids, lambda i: self.get(key, tmpl.format(id=i)), progress, lambda i: f"{key} {i}")
        got = {i: r.data for i, r in zip(ids, res) if r.ok}
        errs = [f"{i}: {r.status}" for i, r in zip(ids, res) if not r.ok]
        ok = bool(got) or not ids
        return EndpointResult(key, tmpl, ok, 200 if ok else None, time.monotonic() - t0,
                              data={"per_id": got, "requested": len(ids)} if ok else None,
                              error="; ".join(errs)[:200] or None)

    def get_bulk(self, key: str, state_type: str, page: int = 1000) -> EndpointResult:
        """Bulk state API: one data type for ALL devices, paged by startId/moreEntries."""
        t0, rows, start = time.monotonic(), [], None
        for n in range(1, 1001):  # safety cap: 1M rows
            q = f"?count={page}" + (f"&startId={start}" if start else "")
            r = self.get(key, f"/dataservice/data/device/state/{state_type}{q}")
            if not r.ok or not isinstance(r.data, dict) or "data" not in r.data:
                return EndpointResult(key, f"bulk:{state_type}", False, r.status, time.monotonic() - t0, error=f"page {n}: {r.error or r.status}")
            rows += r.data["data"]
            pi = r.data.get("pageInfo") or {}
            nxt = pi.get("endId")
            if not pi.get("moreEntries") or not nxt or nxt == start:
                break  # no further page, or the Manager did not advance the cursor
            start = nxt
        return EndpointResult(key, f"bulk:{state_type}", True, 200, time.monotonic() - t0, data=rows)

    def plan_per_device(self, devices: list[dict], per_device, max_edges: int = 100, bulk=None) -> dict[str, int]:
        """Expected number of calls for collect_per_device: {"slow": n, "fast": n} (bulk counted as fast)."""
        bulk = bulk or {}
        ctrl = sum(d.get("personality") in ("vsmart", "vbond", "vmanage") for d in devices)
        edges = min(max_edges, sum(d.get("personality") == "vedge" and d.get("reachability") == "reachable" for d in devices))
        size = {"controllers": ctrl, "edges": edges, "all": ctrl + edges}
        slow = fast = 0
        for k, _c, _t, sc in per_device:
            if k in bulk:
                fast += len(bulk[k][0])
            elif k in SLOW_LANE:
                slow += size[sc]
            else:
                fast += size[sc]
        return {"slow": slow, "fast": fast}

    def collect_per_device(
        self,
        devices: list[dict],
        per_device: list[tuple[str, str, str, str]],
        max_edges: int = 100,
        progress: Callable[[int, int, str], None] | None = None,
        bulk: dict[str, tuple[list[str], list[str]]] | None = None,
        wait: bool = True,
    ):
        """One aggregated result per key: data = {"per_device": {host-name: {"data": rows}}}.

        Keys in SLOW_LANE (running configs: the Manager serves them one at a time) run on their own small
        thread pool, in the background, so they never queue past the timeout and the rest keeps going.
        wait=False returns a function that waits for that lane and then returns the results.

        Keys listed in `bulk` are fetched with the bulk state API (all devices, few calls);
        if bulk fails for a key, it falls back to one call per device.
        """
        bulk = bulk or {}
        ctrl = [d for d in devices if d.get("personality") in ("vsmart", "vbond", "vmanage")]
        edges = [d for d in devices if d.get("personality") == "vedge" and d.get("reachability") == "reachable"]
        edges = sorted(edges, key=lambda d: str(d.get("host-name")))[:max_edges]
        scopes = {"controllers": ctrl, "edges": edges, "all": ctrl + edges}
        host_of = {d.get("system-ip"): d.get("host-name") for d in devices}
        scope_of = {k: sc for k, _c, _t, sc in per_device}

        # 1) bulk keys, in parallel
        bulk_res: dict[str, EndpointResult] = {}
        bjobs = [(k, t) for k, (types, _req) in bulk.items() if k in scope_of for t in types]
        for (k, t), r in zip(bjobs, self._parallel(bjobs, lambda j: self.get_bulk(*j), progress, lambda j: f"bulk {j[1]}")):
            if not r.ok:
                continue
            prev = bulk_res.get(k)
            if prev:
                prev.data += r.data
            else:
                bulk_res[k] = r
        out: dict[str, EndpointResult] = {}
        allowed = {k: {d.get("host-name") for d in scopes[sc]} | {d.get("system-ip") for d in scopes[sc]}
                   for k, sc in scope_of.items()}
        for k, r in bulk_res.items():
            have = {f for row in r.data for f in row}
            missing = [f for f in bulk[k][1] if f not in have]
            if not r.data or missing:  # empty or incomplete bulk -> per-device calls instead
                log.warning("bulk %s empty or lacks %s – falling back to per-device calls", k, missing)
                continue
            agg: dict[str, dict] = {}
            for row in r.data:
                host = row.get("vdevice-host-name") or host_of.get(row.get("vdevice-name")) or row.get("vdevice-name")
                if host not in allowed[k] and row.get("vdevice-name") not in allowed[k]:
                    continue  # keep bulk results inside the key's scope (and the max_edges sample)
                agg.setdefault(host, {"data": []})["data"].append(row)
            out[k] = EndpointResult(k, r.path, True, 200, r.seconds,
                                    data={"per_device": agg, "sampled_edges": len(edges), "source": "bulk"})

        # 2) everything else: one call per device, in parallel
        jobs = [(k, tmpl, d) for k, _c, tmpl, sc in per_device if k not in out for d in scopes[sc]]

        def one(job):
            key, tmpl, d = job
            for alt in tmpl.split("|"):  # alternatives, first success wins
                path = alt.format(sip=d.get("system-ip") or d.get("deviceId"), uuid=d.get("uuid"))
                r = self.get(key, path)
                if r.ok and not (isinstance(r.data, dict) and r.data.get("config") == "No config available"):
                    break
            return r

        import threading
        label = lambda j: f"{j[0]} {j[2].get('host-name')}"
        slow = [j for j in jobs if j[0] in SLOW_LANE]
        fast = [j for j in jobs if j[0] not in SLOW_LANE]
        t0 = time.monotonic()
        slow_out: list = []
        lane = threading.Thread(target=lambda: slow_out.extend(
            self._parallel(slow, one, progress, label, workers=max(SLOW_LANE.values(), default=1))), daemon=True)
        lane.start()
        fast_res = self._parallel(fast, one, progress, label)

        def finish() -> list[EndpointResult]:
            lane.join()
            by_job = dict(zip(map(id, fast), fast_res)) | dict(zip(map(id, slow), slow_out))
            return _assemble([by_job[id(j)] for j in jobs])

        def _assemble(results):
            agg2: dict[str, dict] = {}
            errs: dict[str, list[str]] = {}
            for (key, _t, d), r in zip(jobs, results):
                if r.ok:
                    agg2.setdefault(key, {})[d.get("host-name") or d.get("system-ip")] = r.data
                else:
                    errs.setdefault(key, []).append(f"{d.get('host-name')}: {r.status}")
            dt = time.monotonic() - t0
            for key, _c, tmpl, sc in per_device:
                if key in out:
                    continue
                ok = bool(agg2.get(key)) or not scopes[sc]
                out[key] = EndpointResult(key, tmpl, ok, 200 if ok else None, dt,
                                          data={"per_device": agg2.get(key, {}), "sampled_edges": len(edges)} if ok else None,
                                          error="; ".join(errs.get(key, []))[:200] or None)
            return [out[k] for k, *_ in per_device]

        return finish() if wait else finish


def collect_all(c: "Collector", max_edges: int = 100, progress=None, log=None, expect=None) -> list[EndpointResult]:
    """Everything after login, in one place for the tool and the standalone collector.

    log(text) narrates the steps; expect({"slow": n, "fast": n}) announces upcoming work so a progress
    display can show an honest percentage. Running configs run in their own lane while the rest continues.
    """
    from . import endpoints as E
    say, plan = log or (lambda m: None), expect or (lambda counts: None)
    plan({"fast": len(E.ENDPOINTS), "provisional": 1})  # before the first message, so login isn't counted against an empty plan
    say("Logged in. Collecting fabric-wide data…")
    res = c.collect(E.ENDPOINTS, progress)
    devs = next((r.data.get("data", []) for r in res if r.key == "devices" and r.ok), [])
    ids = E.template_ids(res)
    jobs = E.config_group_jobs(res)
    plan({**c.plan_per_device(devs, E.PER_DEVICE, max_edges, E.BULK), "provisional": -1})
    n_groups, n_profiles = len(jobs[0][1]), len(jobs[1][1])
    plan({"light": len(ids) * len(E.PER_TEMPLATE) + n_groups + 2 * n_profiles})  # features estimated = profiles; corrected below
    say(f"{len(devs)} devices found. Collecting per-device data (running configs in their own lane)…")
    pending = c.collect_per_device(devs, E.PER_DEVICE, max_edges, progress, bulk=E.BULK, wait=False)
    say(f"Reading {len(ids)} device templates, {len(jobs[0][1])} configuration groups and {len(jobs[1][1])} feature profiles…")
    res += [c.collect_per_id(k, t, ids, progress) for k, t in E.PER_TEMPLATE]
    res += [c.collect_paths(k, p, progress) for k, p in jobs]
    parcels = E.parcel_jobs(res)
    plan({"light": len(parcels) - n_profiles})  # replace the estimate with the real number
    res.append(c.collect_paths("feature_parcels", parcels, progress))
    plan({"light": len(E.DR_PATHS)})
    res.append(c.collect_paths("dr_info", E.DR_PATHS, progress))
    defs = E.policy_definition_jobs(res)
    plan({"light": len(defs)})
    r = c.collect_paths("policy_definition_objects", defs, progress)
    r.path = E.POLICY_DEFINITION_PATH  # the path template: an importer (CSC) matches on it
    res.append(r)
    say("Reading every router's WAN interfaces (bulk)…")
    res += [c.get_bulk(k, t) for k, t in E.BULK_ALL.items()]  # a few paged reads for the whole fabric
    say("Waiting for the remaining running configurations…")
    res += pending()
    jobs = E.series_jobs(res)
    plan({"light": sum(len(p) for _, p in jobs)})
    cnt = {k: len(p) for k, p in jobs}
    say(f"Reading 7-day hourly history ({sum(cnt.values())} summary reads: {cnt.get('circuit_series', 0)} routers' circuits, "
        f"{cnt.get('tunnel_series', 0)} routers' tunnels, {cnt.get('site_pair_series', 0)} site pairs, {cnt.get('app_series', 0)} application sets)…")
    res += [c.collect_paths(k, p, progress) for k, p in jobs]
    return res


def collect_tenants(c: "Collector", scopes: list, save, max_edges: int = 100, progress=None, log=None, expect=None,
                    own_tenant: str | None = None) -> list:
    """Multitenant collection, one scope at a time (never in parallel, so tenants' data can't mix).

    scopes: tenant dicts from list_tenants(); None = the login's own view (provider-level on a provider login).
    own_tenant: a tenant's own login -> the tenancy() dict's tenant_id ("" = unknown, drops every tenant row).
    save(scope, results) runs after each scope, so earlier bundles survive a later failure. Returns save()'s results.
    """
    say, out = log or (lambda m: None), []
    for t in scopes:
        say(f"Tenant {t['name']}: switching to its view…" if t else "Provider view (shared controllers)…")
        try:
            if t:
                c.open_tenant_view(t["id"])
            res = collect_all(c, max_edges, progress, log, expect)
        finally:
            c.close_tenant_view()
        if t or own_tenant is not None:
            own_tenant_only(res, t["id"] if t else own_tenant)
        out.append(save(t, res))
    return out


# The Manager answers these with EVERY tenant even inside one tenant's view (seen on 20.18): keep only that tenant,
# so a tenant's bundle never names or describes another tenant.
OWN_TENANT_ONLY = ("tenants", "tenant_status")


def own_tenant_only(results: list, tenant_id: str) -> None:
    for r in results:
        if r.key in OWN_TENANT_ONLY and r.ok and isinstance(r.data, dict):
            rows = r.data.get("data") or []
            r.data["data"] = [x for x in rows if isinstance(x, dict)
                              and str(x.get("tenantId") or x.get("tenant-id") or "") == tenant_id]
            if rows and not r.data["data"]:  # fails safe; say why the list is empty (field renamed in a new release?)
                log.warning("%s: no row matched this tenant's ID; all %d rows dropped", r.key, len(rows))


def tenant_name(results: list, tenant_id: str) -> str:
    """A tenant's name from its own (already filtered) 'tenants' data set; '' if not there."""
    for r in results:
        if r.key == "tenants" and r.ok and isinstance(r.data, dict):
            for x in r.data.get("data") or []:
                if isinstance(x, dict) and str(x.get("tenantId") or x.get("tenant-id") or "") == tenant_id and tenant_id:
                    return str(x.get("name") or x.get("orgName") or "")
    return ""


def scope_label(customer: str, mt: dict, t: dict | None, used: set[str], results: list = ()) -> tuple[str, dict | None]:
    """Customer label (= bundle file / run folder name) and manifest tenant tag for one collected scope.

    mt: Collector.tenancy(); t: tenant dict or None (the login's own view); used: labels already taken this run
    (two tenant names that become the same file name get part of the tenant ID added). Shared by the tool and
    the standalone collector so both name things the same way.
    """
    if not mt["multi"]:
        return customer, None
    if t:
        label, tag = f"{customer}-{t['name']}", {"scope": "tenant", **t}
    elif mt["provider"]:
        label, tag = f"{customer}-provider", {"scope": "provider"}
    else:  # a tenant's own login: the customer name already is the tenant
        tid = mt.get("tenant_id", "")
        name = tenant_name(results, tid) or mt.get("tenant_hint", "")
        label, tag = customer, {"scope": "tenant", "id": tid, **({"name": name} if name else {})}
    if slug(label) in used and t:
        label = f"{label}-{t['id'][:8]}"
    used.add(slug(label))
    return label, tag


class TenantError(ValueError):
    """Plain-language problem with the tenant choice (unknown name, not a provider login, …)."""


class TenantChoiceNeeded(TenantError):
    """Provider login on a multitenant Manager with tenants, but no tenants chosen."""


def pick_tenants(available: list[dict], spec: str) -> list:
    """Turn 'all' or 'provider,Name,<id>,…' into collect_tenants() scopes (None = provider view). Raises TenantError."""
    if spec.strip().lower() == "all":
        return [None, *available]
    out = []
    for want in (w.strip() for w in spec.split(",") if w.strip()):
        if want.lower() == "provider":
            hit = None
        else:
            hit = next((t for t in available if want == t["id"] or want.lower() == t["name"].lower()), "")
            if hit == "":
                names = ", ".join(t["name"] for t in available) or "none"
                raise TenantError(f"Unknown tenant {want!r}. Tenants on this Manager: {names}.")
        if hit not in out:
            out.append(hit)
    if not out:
        raise TenantError("No tenants chosen.")
    return out
