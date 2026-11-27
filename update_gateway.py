"""Synchronize Hagezi Pro++ into Cloudflare Gateway without touching unmanaged resources."""
from __future__ import annotations

import logging
import os
import re
import sys
from typing import Any


ACCOUNT_ID = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")
BASE_URL = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/gateway"
LIST_PREFIX = "Hagezi-ProPlus-List-"
POLICY_NAME = "Hagezi-ProPlus-Policy"
CHUNK_SIZE = 1000
POLICY_PRECEDENCE = 10000
SOURCE_URLS = (
    "https://hagezi-mirror.dnsbunker.org/wildcard/pro.plus-onlydomains.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt",
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/pro.plus-onlydomains.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt",
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(message)s")
log = logging.getLogger("hagezi-gateway")


def require_credentials() -> None:
    if not ACCOUNT_ID or not TOKEN:
        raise RuntimeError("Missing CLOUDFLARE_ACCOUNT_ID or CLOUDFLARE_API_TOKEN")


def session() -> requests.Session:
    import requests
    s = requests.Session()
    s.headers.update({"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    return s


def request_json(s: requests.Session, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
    url = f"{BASE_URL}{path}"
    for attempt in range(3):
        response = s.request(method, url, timeout=60, **kwargs)
        if response.status_code == 429 or response.status_code >= 500:
            if attempt < 2:
                delay = int(response.headers.get("Retry-After", "5"))
                import time
                time.sleep(min(delay * (2 ** attempt), 60))
                continue
        if not response.ok:
            raise RuntimeError(f"Cloudflare API {method} {path} failed with HTTP {response.status_code}")
        payload = response.json()
        if not payload.get("success"):
            raise RuntimeError(f"Cloudflare API {method} {path} returned success=false")
        return payload
    raise RuntimeError(f"Cloudflare API {method} {path} exhausted retries")


def all_items(s: requests.Session, path: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    page = 1
    while True:
        payload = request_json(s, "GET", path, params={"page": page, "per_page": 100})
        page_items = payload.get("result") or []
        result.extend(page_items)
        info = payload.get("result_info") or {}
        if not page_items or page * int(info.get("per_page", 100)) >= int(info.get("total_count", len(result))):
            return result
        page += 1


def parse_domains(text: str) -> list[str]:
    domains: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        line = line.removeprefix("||").removesuffix("^").strip()
        line = line.split("#", 1)[0].strip()
        if "/" in line or " " in line or "\t" in line:
            continue
        if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", line):
            domains.add(line)
    return sorted(domains)


def fetch_domains() -> list[str]:
    import requests
    last_error: Exception | None = None
    for url in SOURCE_URLS:
        try:
            response = requests.get(url, timeout=120)
            response.raise_for_status()
            domains = parse_domains(response.text)
            if domains:
                log.info("Downloaded %s domains", len(domains))
                return domains
            raise RuntimeError("source contained no valid domains")
        except Exception as exc:
            last_error = exc
            log.warning("Source failed; trying fallback")
    raise RuntimeError(f"All Hagezi sources failed: {last_error}")


def chunks(values: list[str], size: int = CHUNK_SIZE) -> list[list[str]]:
    return [values[i:i + size] for i in range(0, len(values), size)]


def managed_lists(lists: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    found: dict[int, dict[str, Any]] = {}
    for item in lists:
        match = re.fullmatch(re.escape(LIST_PREFIX) + r"(\d{3,})", item.get("name", ""))
        if match:
            found[int(match.group(1))] = item
    return found


def list_items(s: requests.Session, list_id: str) -> set[str]:
    return {item["value"].lower() for item in all_items(s, f"/lists/{list_id}/items")}


def sync_list(s: requests.Session, existing: dict[str, Any] | None, name: str, values: list[str]) -> dict[str, Any]:
    if existing is None:
        payload = {"name": name, "type": "DOMAIN", "description": "Managed by Hagezi Pro++ updater", "items": [{"value": v} for v in values]}
        return request_json(s, "POST", "/lists", json=payload)["result"]
    current = list_items(s, existing["id"])
    desired = set(values)
    remove = sorted(current - desired)
    append = [{"value": v} for v in sorted(desired - current)]
    if remove or append:
        payload: dict[str, Any] = {}
        if remove:
            payload["remove"] = remove
        if append:
            payload["append"] = append
        request_json(s, "PATCH", f"/lists/{existing['id']}", json=payload)
    return existing


def sync_policy(s: requests.Session, rules: list[dict[str, Any]], list_ids: list[str], domain_count: int) -> None:
    if not list_ids:
        raise RuntimeError("No lists were produced; refusing to change policy")
    traffic = " or ".join(f"any(dns.domains[*] in ${list_id})" for list_id in list_ids)
    payload = {"action": "block", "description": f"Hagezi Pro++ ({len(list_ids)} lists, {domain_count} domains)", "enabled": True, "filters": ["dns"], "name": POLICY_NAME, "precedence": POLICY_PRECEDENCE, "traffic": traffic}
    existing = next((r for r in rules if r.get("name") == POLICY_NAME), None)
    if existing:
        request_json(s, "PUT", f"/rules/{existing['id']}", json=payload)
    else:
        request_json(s, "POST", "/rules", json=payload)


def main() -> int:
    require_credentials()
    domains = fetch_domains()
    desired_chunks = chunks(domains)
    s = session()
    current_lists = managed_lists(all_items(s, "/lists"))
    rules = all_items(s, "/rules")
    synced: list[dict[str, Any]] = []
    for index, values in enumerate(desired_chunks, 1):
        synced.append(sync_list(s, current_lists.get(index), f"{LIST_PREFIX}{index:03d}", values))
    sync_policy(s, rules, [item["id"] for item in synced], len(domains))
    obsolete = [item for index, item in current_lists.items() if index > len(desired_chunks)]
    for item in obsolete:
        request_json(s, "DELETE", f"/lists/{item['id']}")
    log.info("Synchronized %s domains across %s lists", len(domains), len(synced))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        log.error("Update failed: %s", exc)
        raise SystemExit(1)


