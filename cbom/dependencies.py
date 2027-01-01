"""Deterministic, evidence-supported CycloneDX 1.6 dependency relationships.

Builds native application (service) and library components solely from explicit
metadata present on cryptographic-asset components, and emits duplicate-free,
dangling-free, deterministically ordered CycloneDX 1.6 dependency entries.
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Set, Tuple


_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def _slug(value: str) -> str:
    return _SLUG_RE.sub("-", value.strip().lower()).strip("-") or "unnamed"


def _stable_id(prefix: str, *parts: str) -> str:
    """Return a readable, deterministic, collision-resistant CycloneDX bom-ref."""
    canonical = "\x1f".join(p.strip() for p in parts)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10]
    readable = "/".join(_slug(p) for p in parts if p.strip())
    return f"{prefix}:{readable}-{digest}"


def _prop_map(component: dict) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and isinstance(prop.get("name"), str):
            val = prop.get("value")
            if isinstance(val, str) and val.strip():
                out[prop["name"]] = val.strip()
    return out


def build_dependency_graph(
    crypto_components: List[dict],
) -> Tuple[List[dict], List[dict]]:
    """Return (extra_components, dependencies) for CycloneDX 1.6 CBOM output."""
    crypto_refs: Set[str] = set()
    for comp in crypto_components:
        ref = comp.get("bom-ref")
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError("Cryptographic asset component missing bom-ref")
        if ref in crypto_refs:
            raise ValueError(f"Duplicate cryptographic asset bom-ref: {ref}")
        crypto_refs.add(ref)

    service_components: Dict[str, dict] = {}
    library_components: Dict[str, dict] = {}
    edges: Dict[str, Set[str]] = {}

    def add_edge(src: str, dst: str) -> None:
        if src == dst:
            return
        edges.setdefault(src, set()).add(dst)

    def ensure_service(service_name: str, repository: str | None) -> str:
        # Collision-resistant ref scoped by repository when known so distinct
        # repos/services (even with similar slugs) never collide or merge.
        ref = (
            _stable_id("app", repository, service_name)
            if repository
            else _stable_id("app", service_name)
        )
        if ref not in service_components:
            props = [{"name": "cryptobom-guard:ownership_source", "value": "explicit"}]
            if repository:
                props.append({"name": "cryptobom-guard:repository", "value": repository})
            service_components[ref] = {
                "type": "application",
                "bom-ref": ref,
                "name": service_name,
                "properties": props,
            }
        return ref

    def ensure_library(lib_name: str) -> str:
        ref = _stable_id("lib", lib_name)
        if ref not in library_components:
            library_components[ref] = {
                "type": "library",
                "bom-ref": ref,
                "name": lib_name,
            }
        return ref

    for comp in crypto_components:
        ref = comp["bom-ref"]
        props = _prop_map(comp)
        service = props.get("cryptobom-guard:service")
        repository = props.get("cryptobom-guard:repository")
        library = props.get("cryptobom-guard:library")

        svc_ref = ensure_service(service, repository) if service else None
        lib_ref = ensure_library(library) if library else None

        if svc_ref and lib_ref:
            add_edge(svc_ref, lib_ref)
        if svc_ref:
            add_edge(svc_ref, ref)
        if lib_ref:
            add_edge(lib_ref, ref)

        crypto_props = comp.get("cryptoProperties") or {}

        # Protocol -> negotiated algorithm/cipher references
        proto_props = crypto_props.get("protocolProperties") or {}
        for target in proto_props.get("cryptoRefArray") or []:
            if isinstance(target, str) and target in crypto_refs:
                add_edge(ref, target)

        # Certificate -> signature algorithm and subject public key
        cert_props = crypto_props.get("certificateProperties") or {}
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            target = cert_props.get(key)
            if isinstance(target, str) and target in crypto_refs:
                add_edge(ref, target)

        # Public key material -> key algorithm
        mat_props = crypto_props.get("relatedCryptoMaterialProperties") or {}
        alg_ref = mat_props.get("algorithmRef")
        if isinstance(alg_ref, str) and alg_ref in crypto_refs:
            add_edge(ref, alg_ref)

    extra_components = sorted(
        list(service_components.values()) + list(library_components.values()),
        key=lambda c: c["bom-ref"],
    )
    all_refs = set(crypto_refs) | {c["bom-ref"] for c in extra_components}

    dependencies: List[dict] = []
    for src in sorted(edges.keys()):
        if src not in all_refs:
            raise ValueError(f"Dangling dependency source ref: {src}")
        targets = sorted(edges[src])
        for dst in targets:
            if dst not in all_refs:
                raise ValueError(f"Dangling dependency target ref: {dst}")
        if targets:
            dependencies.append({"ref": src, "dependsOn": targets})

    return extra_components, dependencies
