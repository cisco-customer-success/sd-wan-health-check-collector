"""Collection bundle: the zip a standalone collector produces and the assessor imports.

Layout (format 'sdwan-assessor-collection', schema 1):
    manifest.json        customer, manager, user (never the password), collected_utc,
                         endpoints[{key,path,ok,status,seconds,error}], format, schema, collector{name,version}
    raw/<key>.json       one redacted JSON file per data set (same layout as runs/<customer>/<ts>/raw)
    README.txt           plain-language list of what is inside, for the customer's privacy review

Multitenant bundle (several views of one multitenant Manager in one zip, schema 5+):
    manifest.json        as above plus tenancy="multi" and scopes[{dir, customer, tenant}]; endpoints = []
    <dir>/manifest.json  a normal single-view manifest (customer = "<customer>-<tenant>", tenant tag)
    <dir>/raw/<key>.json that view's data sets
    README.txt           lists every view
The assessor imports each <dir> as its own assessment.

Shared by the assessor and the standalone collector so both always agree on the format.
"""
from __future__ import annotations

import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .redact import redact

FORMAT = "sdwan-assessor-collection"
SCHEMA = 5  # 2: adds device_template_objects; 3: adds licence lists (msla) + config-group devices/profiles/features;
# 4 (1.9.0): adds the data sets CSC reads (alarms_critical_24h ... custom_apps, policy_definition_objects, wan_interfaces_all)
# 5 (1.11.0): multitenancy – manifest 'tenant' {id,name,org,scope} + data sets tenants, tenant_status
MAX_FILE = 512 * 1024 * 1024          # per file, uncompressed
MAX_TOTAL = 2 * 1024 * 1024 * 1024    # whole bundle, uncompressed
_SAFE_NAME = re.compile(r"^(manifest\.json|README\.txt|raw/[A-Za-z0-9_.-]+\.json"
                        r"|[A-Za-z0-9_-]{1,80}/(manifest\.json|raw/[A-Za-z0-9_.-]+\.json))$")  # 2nd line: multitenant


class BundleError(ValueError):
    """The zip isn't a valid collection bundle (wrong format, unsafe paths, too large)."""


def slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", s).strip("-") or "customer"


def build_manifest(customer, base_url, username, results, collector=None, ts=None, tenant=None) -> dict:
    m = {
        "format": FORMAT, "schema": SCHEMA,
        "collector": collector or {"name": "sdwan-assessor", "version": "embedded"},
        "customer": customer, "manager": base_url,
        "user": username,  # username only, never the password
        "collected_utc": ts or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
        "endpoints": [{"key": r.key, "path": r.path, "ok": r.ok, "status": r.status,
                       "seconds": round(r.seconds, 2), "error": r.error} for r in results],
    }
    if tenant:  # multitenant Manager: {"scope": "tenant"|"provider", "id", "name", "org"}
        m["tenant"] = tenant
    return m


README = """SD-WAN assessment data collection
===================================

Customer:        {customer}
SD-WAN Manager:  {manager}{tenant_line}
Collected (UTC): {collected}
Collector:       {cname} {cver}

What this file contains
- Read-only data from SD-WAN Manager APIs (GET requests only; nothing was changed):
  inventory, device status, control/data-plane state, statistics summaries, templates,
  configuration groups, policies and device running configurations.
- {ok} of {total} data sets were collected successfully (see manifest.json).

What it does NOT contain
- Your password (it was only used to log in and was never stored).
- Session tokens, passwords, keys, SNMP communities or password hashes:
  these were replaced with "[redacted]" before anything was written.

Review raw/*.json if you want to see exactly what is shared (easiest: open viewer.html
from the collector folder in a browser and choose this zip). Send this zip to your
Cisco team; they will import it into the assessment tool.
"""


def write_bundle(out_dir: Path, customer: str, base_url: str, username: str, results, collector: dict,
                 tenant: dict | None = None) -> Path:
    """Write the collection zip (data redacted before it is written). tenant: see build_manifest."""
    m = build_manifest(customer, base_url, username, results, collector, tenant=tenant)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"sdwan_collection_{slug(customer)}_{m['collected_utc']}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        z.writestr("manifest.json", json.dumps(m, indent=1))
        for r in results:
            if r.ok:
                z.writestr(f"raw/{slug(r.key)}.json", json.dumps(redact(r.data), indent=1))
        z.writestr("README.txt", README.format(
            customer=customer, manager=base_url, tenant_line=_tenant_line(tenant),
            collected=m["collected_utc"], cname=collector.get("name"),
            cver=collector.get("version"), ok=sum(r.ok for r in results), total=len(results)))
    return path


def _tenant_line(t: dict | None) -> str:
    if not t:
        return ""
    return "\nTenant:          " + ("provider view (shared controllers)" if t.get("scope") == "provider" else str(t.get("name")))


def read_manifest(zip_path: Path) -> dict:
    """Validate a bundle and return its manifest. Raises BundleError with a plain-language reason."""
    try:
        z = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise BundleError("This file is not a valid zip archive.") from e
    with z:
        total = 0
        for i in z.infolist():
            if i.is_dir():
                continue
            if not _SAFE_NAME.match(i.filename):
                raise BundleError(f"Unexpected file in the bundle: {i.filename!r} (only manifest, README and raw/*.json are allowed).")
            if i.file_size > MAX_FILE:
                raise BundleError(f"{i.filename} is larger than allowed.")
            total += i.file_size
        if total > MAX_TOTAL:
            raise BundleError("The bundle is larger than allowed.")
        if "manifest.json" not in z.namelist():
            raise BundleError("manifest.json is missing – this is not a collection bundle.")
        try:
            m = json.loads(z.read("manifest.json"))
        except ValueError as e:
            raise BundleError("manifest.json is not valid JSON.") from e
        _check(m)
        dirs = {n.split("/")[0] for n in z.namelist() if "/" in n and not n.startswith("raw/")}
        if is_multi(m):
            listed = [sc.get("dir") for sc in m["scopes"]]
            if len(set(listed)) != len(listed) or not all(isinstance(d, str) and d != "raw"
                                                          and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", d) for d in listed):
                raise BundleError("manifest.json lists an invalid or repeated view folder.")
            if dirs - set(listed):
                raise BundleError(f"Unexpected folder in the bundle: {sorted(dirs - set(listed))[0]!r}.")
            for d in listed:
                try:
                    _check(json.loads(z.read(f"{d}/manifest.json")), where=f"{d}/manifest.json")
                except KeyError as e:
                    raise BundleError(f"{d}/manifest.json is missing.") from e
                except ValueError as e:
                    if isinstance(e, BundleError):
                        raise
                    raise BundleError(f"{d}/manifest.json is not valid JSON.") from e
        elif dirs:
            raise BundleError(f"Unexpected folder in the bundle: {sorted(dirs)[0]!r}.")
    return m


def is_multi(m: dict) -> bool:
    """True for a multitenant bundle (several views in one zip)."""
    return m.get("tenancy") == "multi" and isinstance(m.get("scopes"), list) and bool(m["scopes"])


def _check(m: dict, where: str = "manifest.json") -> None:
    if not isinstance(m, dict) or m.get("format") != FORMAT:
        raise BundleError("This zip was not produced by the SD-WAN collector (unknown format).")
    if int(m.get("schema", 0)) > SCHEMA:
        raise BundleError(f"Bundle schema {m.get('schema')} is newer than this assessor supports ({SCHEMA}); please update the assessor.")
    for k in ("customer", "manager", "collected_utc", "endpoints"):
        if k not in m:
            raise BundleError(f"{where} is missing '{k}'.")


def extract_bundle(zip_path: Path, runs_dir: Path) -> Path:
    """Validate and unpack a single-view bundle into runs/<customer>/<collected_utc>[-n]/ (re-redacted on the way in).
    For a multitenant bundle this returns the first view; use extract_all() to get every view."""
    return extract_all(zip_path, runs_dir)[0]


def extract_all(zip_path: Path, runs_dir: Path) -> list[Path]:
    """Validate and unpack every view: one run folder per view (a single-tenant bundle gives one)."""
    m = read_manifest(zip_path)
    with zipfile.ZipFile(zip_path) as z:
        if not is_multi(m):
            return [_unpack(z, "", m, runs_dir, Path(zip_path).name)]
        return [_unpack(z, f"{sc['dir']}/", json.loads(z.read(f"{sc['dir']}/manifest.json")), runs_dir, Path(zip_path).name)
                for sc in m["scopes"]]


def _unpack(z: zipfile.ZipFile, prefix: str, m: dict, runs_dir: Path, zip_name: str) -> Path:
    ts = slug(str(m["collected_utc"]))
    dest = runs_dir / slug(str(m["customer"])) / ts
    n = 1
    while dest.exists():
        n += 1
        dest = runs_dir / slug(str(m["customer"])) / f"{ts}-{n}"
    (dest / "raw").mkdir(parents=True)
    for name in z.namelist():
        if name.startswith(prefix + "raw/") and name.endswith(".json"):
            try:
                data = json.loads(z.read(name))
            except ValueError:
                continue  # skip a damaged file; the check that needs it becomes N/A
            (dest / "raw" / Path(name).name).write_text(json.dumps(redact(data), indent=1), encoding="utf-8")
    m["imported_from"] = zip_name
    (dest / "manifest.json").write_text(json.dumps(m, indent=1), encoding="utf-8")
    return dest


class MultiBundle:
    """One zip holding several views of a multitenant Manager, written view by view as each finishes
    (so finished views survive a later failure). add() per view, then close() writes the top manifest."""

    def __init__(self, out_dir: Path, customer: str, base_url: str, username: str, collector: dict):
        self.customer, self.base_url, self.username, self.collector = customer, base_url, username, collector
        self.ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out_dir.mkdir(parents=True, exist_ok=True)
        self.path = out_dir / f"sdwan_collection_{slug(customer)}-multitenant_{self.ts}.zip"
        self.z = zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED, compresslevel=6)
        self.scopes: list[dict] = []

    def add(self, label: str, tag: dict | None, results) -> Path:
        d = slug((tag or {}).get("name") or (tag or {}).get("scope") or "view")[:60]
        if d == "raw":  # reserved: the single-view data folder
            d = "tenant-raw"
        while d in {s["dir"] for s in self.scopes}:
            d = f"{d}-{len(self.scopes)}"
        m = build_manifest(label, self.base_url, self.username, results, self.collector, self.ts, tenant=tag)
        self.z.writestr(f"{d}/manifest.json", json.dumps(m, indent=1))
        for r in results:
            if r.ok:
                self.z.writestr(f"{d}/raw/{slug(r.key)}.json", json.dumps(redact(r.data), indent=1))
        self.scopes.append({"dir": d, "customer": label, "tenant": tag, "ok": sum(r.ok for r in results),
                            "total": len(results)})
        return self.path

    def abort(self) -> Path | None:
        """A later view failed: keep the finished views in a valid zip (returns it), or delete an empty one."""
        if self.scopes:
            return self.close()
        self.z.close()
        self.path.unlink(missing_ok=True)
        return None

    def close(self) -> Path:
        m = build_manifest(self.customer, self.base_url, self.username, [], self.collector, self.ts)
        m.update(tenancy="multi", scopes=[{k: s[k] for k in ("dir", "customer", "tenant")} for s in self.scopes])
        self.z.writestr("manifest.json", json.dumps(m, indent=1))
        views = "\n".join(f"  {s['dir']}/  {s['customer']}: {s['ok']} of {s['total']} data sets" for s in self.scopes)
        self.z.writestr("README.txt", README.format(
            customer=self.customer, manager=self.base_url, collected=self.ts, cname=self.collector.get("name"),
            cver=self.collector.get("version"), ok=sum(s["ok"] for s in self.scopes),
            total=sum(s["total"] for s in self.scopes),
            tenant_line="\nViews:           multitenant Manager, one folder per view:\n" + views))
        self.z.close()
        return self.path
