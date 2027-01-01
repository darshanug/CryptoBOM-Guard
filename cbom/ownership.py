"""Validated, non-inventing ownership mapping for CryptoBOM-Guard findings.

Distinguishes explicit ownership (from scanner metadata or a validated mapping
file) from unknown ownership. Never invents service names, owners, or
repositories, and rejects ambiguous or conflicting mappings.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple


_ENDPOINT_RE = re.compile(r"^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$")
_ALLOWED_MAP_KEYS = {"source_prefixes", "tls_endpoints"}
_ALLOWED_ENTRY_KEYS = {"service", "repository", "owner", "source_ref"}


def _clean_text(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _normalize_posix(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").strip("/")


def _validate_endpoint(raw: str) -> str:
    text = raw.strip()
    match = _ENDPOINT_RE.fullmatch(text)
    if not match:
        raise ValueError(
            f"Ambiguous or invalid TLS endpoint mapping {raw!r}; "
            "expected explicit 'host:port' format"
        )
    host = match.group(1).strip("[]").lower()
    port = int(match.group(2))
    if not host or port < 1 or port > 65535:
        raise ValueError(f"Invalid TLS endpoint port or host in {raw!r}")
    return f"{host}:{port}"


def _validate_entry(entry: object, label: str) -> Dict[str, str]:
    if not isinstance(entry, dict):
        raise ValueError(f"Ownership entry {label!r} must be a JSON object")
    unknown = set(entry.keys()) - _ALLOWED_ENTRY_KEYS
    if unknown:
        raise ValueError(f"Ownership entry {label!r} has unknown keys: {sorted(unknown)}")
    service = _clean_text(entry.get("service"))
    repository = _clean_text(entry.get("repository"))
    owner = _clean_text(entry.get("owner"))
    if not (service or repository or owner):
        raise ValueError(
            f"Ownership entry {label!r} must specify at least one of service, repository, or owner"
        )
    cleaned: Dict[str, str] = {}
    if service:
        cleaned["service"] = service
    if repository:
        cleaned["repository"] = repository
    if owner:
        cleaned["owner"] = owner
    source_ref = _clean_text(entry.get("source_ref"))
    if source_ref:
        cleaned["source_ref"] = source_ref
    return cleaned


def load_ownership_map(file_path: Path) -> Dict[str, Dict[str, Dict[str, str]]]:
    """Load and validate an explicit ownership mapping JSON file."""
    data = json.loads(Path(file_path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("Ownership map root must be a JSON object")
    unknown = set(data.keys()) - _ALLOWED_MAP_KEYS
    if unknown:
        raise ValueError(f"Ownership map contains unknown top-level keys: {sorted(unknown)}")

    source_prefixes: Dict[str, Dict[str, str]] = {}
    raw_prefixes = data.get("source_prefixes", {})
    if not isinstance(raw_prefixes, dict):
        raise ValueError("source_prefixes must be a JSON object")
    for raw_prefix, entry in raw_prefixes.items():
        norm = _normalize_posix(str(raw_prefix))
        if not norm:
            raise ValueError("source_prefixes contains an empty path prefix")
        cleaned = _validate_entry(entry, f"source_prefixes[{raw_prefix!r}]")
        if norm in source_prefixes and source_prefixes[norm] != cleaned:
            raise ValueError(f"Conflicting ownership mapping for prefix {norm!r}")
        source_prefixes[norm] = cleaned

    tls_endpoints: Dict[str, Dict[str, str]] = {}
    raw_endpoints = data.get("tls_endpoints", {})
    if not isinstance(raw_endpoints, dict):
        raise ValueError("tls_endpoints must be a JSON object")
    for raw_ep, entry in raw_endpoints.items():
        norm_ep = _validate_endpoint(str(raw_ep))
        cleaned = _validate_entry(entry, f"tls_endpoints[{raw_ep!r}]")
        if norm_ep in tls_endpoints and tls_endpoints[norm_ep] != cleaned:
            raise ValueError(f"Conflicting ownership mapping for endpoint {norm_ep!r}")
        tls_endpoints[norm_ep] = cleaned

    return {
        "source_prefixes": source_prefixes,
        "tls_endpoints": tls_endpoints,
    }


def _match_source_prefix(
    file_path: str, source_prefixes: Dict[str, Dict[str, str]]
) -> Optional[Dict[str, str]]:
    norm = _normalize_posix(file_path)
    matches: List[Tuple[int, str, Dict[str, str]]] = []
    for prefix, entry in source_prefixes.items():
        # Strict path-segment boundary check: 'svc' must not match 'svc_v2/a.py'.
        if norm == prefix or norm.startswith(prefix + "/"):
            matches.append((len(prefix), prefix, entry))
    if not matches:
        return None
    matches.sort(key=lambda item: item[0], reverse=True)
    max_len = matches[0][0]
    top = [m for m in matches if m[0] == max_len]
    if len(top) > 1:
        raise ValueError(f"Ambiguous ownership mappings match {file_path!r}")
    return top[0][2]


def _finding_endpoint(finding: dict) -> Optional[str]:
    host = _clean_text(finding.get("host"))
    port = finding.get("port")
    if not host:
        return None
    match = _ENDPOINT_RE.fullmatch(host)
    if match:
        h = match.group(1).strip("[]").lower()
        p = int(match.group(2))
        if port is not None and (type(port) is not int or port != p):
            raise ValueError(
                f"Ambiguous TLS endpoint in finding {finding.get('id')!r}: "
                f"host={host!r} port={port!r}"
            )
        return f"{h}:{p}"
    if type(port) is int and 1 <= port <= 65535:
        return f"{host.strip('[]').lower()}:{port}"
    return None


def apply_ownership(
    findings: List[dict],
    ownership_map: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None,
) -> List[dict]:
    """Attach explicit ownership metadata without overwriting verified scanner fields."""
    source_prefixes = (ownership_map or {}).get("source_prefixes", {})
    tls_endpoints = (ownership_map or {}).get("tls_endpoints", {})

    enriched: List[dict] = []
    for original in findings:
        item = dict(original)
        has_scanner_owner = bool(
            _clean_text(item.get("service"))
            or _clean_text(item.get("repository"))
            or _clean_text(item.get("owner"))
        )

        mapped: Optional[Dict[str, str]] = None
        if item.get("source") == "tls":
            endpoint = _finding_endpoint(item)
            if endpoint and endpoint in tls_endpoints:
                mapped = tls_endpoints[endpoint]
        elif _clean_text(item.get("file")):
            mapped = _match_source_prefix(str(item["file"]), source_prefixes)

        if mapped:
            for field in ("service", "repository", "owner"):
                if field not in mapped:
                    continue
                existing = _clean_text(item.get(field))
                if existing is not None and existing != mapped[field]:
                    raise ValueError(
                        f"Conflicting {field} for finding {item.get('id') or item.get('file')!r}: "
                        f"scanner={existing!r} vs map={mapped[field]!r}"
                    )
                item[field] = mapped[field]
            item["ownership_source"] = "scanner" if has_scanner_owner else "explicit_map"
        elif has_scanner_owner:
            item["ownership_source"] = "scanner"
        else:
            item["ownership_source"] = "unknown"

        enriched.append(item)

    return enriched
