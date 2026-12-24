"""Fetch verified Solidity for a Base mainnet address.

Primary source is Sourcify (no API key, covers Base). Etherscan V2 is the
fallback when an API key is available, because some teams verify only there.
Nothing here signs, sends or spends: it is a read-only HTTP GET.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
USER_AGENT = "base-contract-auditor/1.0 (+static analysis)"

SOURCIFY_URL = "https://sourcify.dev/server/v2/contract/{chain}/{address}?fields=all"
ETHERSCAN_URL = "https://api.etherscan.io/v2/api"

CHAIN_NAMES = {8453: "Base", 84532: "Base Sepolia", 1: "Ethereum"}


class FetchError(RuntimeError):
    """Raised when no explorer can return verified source for an address."""


@dataclasses.dataclass
class FetchedContract:
    address: str
    chain_id: int
    sources: Dict[str, str]
    compiler: Optional[str] = None
    name: Optional[str] = None
    verified: bool = True
    source: str = ""
    proxy: Optional[Dict[str, object]] = None
    implementation: Optional[str] = None

    @property
    def chain_name(self) -> str:
        return CHAIN_NAMES.get(self.chain_id, "chain %d" % self.chain_id)


def normalise_address(address: str) -> str:
    address = (address or "").strip()
    if not ADDRESS_RE.match(address):
        raise FetchError("not an EVM address: %r" % (address,))
    return address


def _get(url: str, timeout: int = 30, attempts: int = 3) -> Tuple[int, str]:
    last_error: Optional[Exception] = None
    for attempt in range(attempts):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", "replace")
            except Exception:  # pragma: no cover - defensive
                pass
            if exc.code in (404, 400):
                return exc.code, body
            last_error = exc
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = exc
        time.sleep(1.5 * (attempt + 1))
    raise FetchError("request failed after %d attempts: %s" % (attempts, last_error))


def fetch_sourcify(address: str, chain_id: int = 8453, timeout: int = 30) -> FetchedContract:
    address = normalise_address(address)
    url = SOURCIFY_URL.format(chain=chain_id, address=address)
    status, body = _get(url, timeout=timeout)
    if status != 200:
        raise FetchError("Sourcify has no verified source for %s on chain %d (HTTP %d)" % (address, chain_id, status))
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise FetchError("Sourcify returned non-JSON") from exc
    sources_raw = payload.get("sources") or {}
    sources: Dict[str, str] = {}
    for path, value in sources_raw.items():
        if isinstance(value, dict):
            content = value.get("content")
        else:
            content = value
        if isinstance(content, str):
            sources[path] = content
    if not sources:
        raise FetchError("Sourcify returned no sources for %s" % address)
    compilation = payload.get("compilation") or {}
    proxy_resolution = payload.get("proxyResolution") or None
    implementation = None
    if isinstance(proxy_resolution, dict):
        impls = proxy_resolution.get("implementations") or []
        if impls and isinstance(impls, list):
            first = impls[0]
            if isinstance(first, dict):
                implementation = first.get("address")
    name = None
    contracts = (payload.get("stdJsonOutput") or {}).get("contracts") or {}
    for file_name, entries in contracts.items():
        if file_name in sources and entries:
            name = sorted(entries)[0]
            break
    return FetchedContract(
        address=address,
        chain_id=chain_id,
        sources=sources,
        compiler=compilation.get("compilerVersion"),
        name=name,
        verified=True,
        source="sourcify",
        proxy=(proxy_resolution if isinstance(proxy_resolution, dict) else None),
        implementation=implementation,
    )


def fetch_etherscan(address: str, chain_id: int = 8453, api_key: Optional[str] = None, timeout: int = 30) -> FetchedContract:
    address = normalise_address(address)
    key = api_key or os.environ.get("ETHERSCAN_API_KEY") or os.environ.get("BASESCAN_API_KEY")
    if not key:
        raise FetchError("no ETHERSCAN_API_KEY set")
    query = urllib.parse.urlencode(
        {"chainid": chain_id, "module": "contract", "action": "getsourcecode", "address": address, "apikey": key}
    )
    status, body = _get("%s?%s" % (ETHERSCAN_URL, query), timeout=timeout)
    if status != 200:
        raise FetchError("Etherscan HTTP %d" % status)
    payload = json.loads(body)
    if str(payload.get("status")) != "1":
        raise FetchError("Etherscan: %s" % payload.get("result"))
    entry = (payload.get("result") or [{}])[0]
    raw_source = entry.get("SourceCode") or ""
    sources: Dict[str, str] = {}
    if raw_source.startswith("{{"):
        try:
            standard = json.loads(raw_source[1:-1])
        except ValueError:
            standard = {}
        for path, value in (standard.get("sources") or {}).items():
            content = value.get("content") if isinstance(value, dict) else value
            if isinstance(content, str):
                sources[path] = content
    elif raw_source:
        sources["%s.sol" % (entry.get("ContractName") or "Contract")] = raw_source
    if not sources:
        raise FetchError("%s is not verified on Etherscan/Basescan" % address)
    return FetchedContract(
        address=address,
        chain_id=chain_id,
        sources=sources,
        compiler=entry.get("CompilerVersion"),
        name=entry.get("ContractName"),
        verified=True,
        source="etherscan",
    )


def fetch_contract(
    address: str,
    chain_id: int = 8453,
    api_key: Optional[str] = None,
    timeout: int = 30,
    prefer: str = "sourcify",
) -> FetchedContract:
    """Try Sourcify first, then Etherscan V2. Raises FetchError with both reasons."""

    errors: List[str] = []
    order = ("sourcify", "etherscan") if prefer == "sourcify" else ("etherscan", "sourcify")
    for provider in order:
        try:
            if provider == "sourcify":
                return fetch_sourcify(address, chain_id=chain_id, timeout=timeout)
            return fetch_etherscan(address, chain_id=chain_id, api_key=api_key, timeout=timeout)
        except FetchError as exc:
            errors.append("%s: %s" % (provider, exc))
        except Exception as exc:  # pragma: no cover - network shape drift
            errors.append("%s: %s" % (provider, exc))
    raise FetchError("; ".join(errors))


def materialise(contract: FetchedContract, directory: str) -> List[str]:
    """Write the fetched sources under `directory` and return the .sol paths."""

    written: List[str] = []
    for path, content in sorted(contract.sources.items()):
        safe = re.sub(r"[^A-Za-z0-9._/-]", "_", path).lstrip("/")
        if not safe.endswith(".sol"):
            continue
        target = os.path.join(directory, safe)
        os.makedirs(os.path.dirname(target) or directory, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(content)
        written.append(target)
    return written
