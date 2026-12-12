"""Sensitive data detection and tokenization.

Uses Google Cloud Sensitive Data Protection (DLP) when SECUREFLOW_DLP=1 and a project
is configured. Otherwise falls back to local regex detection and HMAC tokens, and every
result says which engine produced it, so the demo never claims DLP when it did not run.

DLP tokenization uses CryptoDeterministicConfig (AES-SIV) with an unwrapped key from
SECUREFLOW_DLP_KEY (base64, 32 bytes): the same SSN always maps to the same token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from functools import lru_cache

INFO_TYPES = ["US_SOCIAL_SECURITY_NUMBER", "EMAIL_ADDRESS", "PERSON_NAME", "CREDIT_CARD_NUMBER"]
SURROGATE = "SF_TOKEN"
# Google's built-in SSN detector rejects numbers that were never issued (e.g. area 000),
# which is exactly what our fake test data uses. A custom regex info type catches the SSN format too.
SSN_FORMAT = "SF_SSN_FORMAT"
_SSN_CUSTOM = {"info_type": {"name": SSN_FORMAT}, "regex": {"pattern": r"\b\d{3}-\d{2}-\d{4}\b"}, "likelihood": "LIKELY"}


def _dlp_types(types: list[str]) -> tuple[list[dict], list[dict]]:
    builtin = [{"name": t} for t in types]
    custom = [_SSN_CUSTOM] if "US_SOCIAL_SECURITY_NUMBER" in types else []
    return builtin, custom

_PATTERNS = {
    "US_SOCIAL_SECURITY_NUMBER": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "EMAIL_ADDRESS": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "CREDIT_CARD_NUMBER": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
}
_TOKEN_RE = re.compile(r"\[tok:[0-9a-f]{12}\]|SF_TOKEN\(\d+\):\S+")


def _use_dlp() -> bool:
    return os.environ.get("SECUREFLOW_DLP") == "1" and bool(os.environ.get("GOOGLE_CLOUD_PROJECT"))


def engine() -> str:
    return "google-dlp" if _use_dlp() else "local-regex"


@lru_cache(maxsize=1)
def _client():
    from google.cloud import dlp_v2
    return dlp_v2.DlpServiceClient()


def _parent() -> str:
    return f"projects/{os.environ['GOOGLE_CLOUD_PROJECT']}/locations/global"


def _key() -> bytes:
    raw = os.environ.get("SECUREFLOW_DLP_KEY")
    if raw:
        return base64.b64decode(raw)
    return hashlib.sha256(b"secureflow-demo-key").digest()


def _as_text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str)


def inspect(value, info_types: list[str] | None = None) -> list[dict]:
    """Return a list of {info_type, quote} for sensitive data in value."""
    text = _as_text(value)
    if not text:
        return []
    types = info_types or INFO_TYPES
    if _use_dlp():
        from google.cloud import dlp_v2
        builtin, custom = _dlp_types(types)
        resp = _client().inspect_content(request={
            "parent": _parent(),
            "inspect_config": {
                "info_types": builtin,
                "custom_info_types": custom,
                "min_likelihood": dlp_v2.Likelihood.POSSIBLE,
                "include_quote": True,
            },
            "item": {"value": text},
        })
        seen, hits = set(), []
        for f in resp.result.findings:
            name = "US_SOCIAL_SECURITY_NUMBER" if f.info_type.name == SSN_FORMAT else f.info_type.name
            if (name, f.quote) not in seen:
                seen.add((name, f.quote))
                hits.append({"info_type": name, "quote": f.quote})
        return hits
    hits = []
    for t in types:
        pat = _PATTERNS.get(t)
        if pat:
            hits += [{"info_type": t, "quote": m.group(0)} for m in pat.finditer(_TOKEN_RE.sub("", text))]
    return hits


def tokenize_text(text: str, info_types: list[str] | None = None) -> str:
    """Replace sensitive values in text with deterministic tokens."""
    types = info_types or ["US_SOCIAL_SECURITY_NUMBER"]
    if _use_dlp():
        builtin, custom = _dlp_types(types)
        resp = _client().deidentify_content(request={
            "parent": _parent(),
            "inspect_config": {"info_types": builtin, "custom_info_types": custom},
            "deidentify_config": {"info_type_transformations": {"transformations": [{
                "primitive_transformation": {"crypto_deterministic_config": {
                    "crypto_key": {"unwrapped": {"key": _key()}},
                    "surrogate_info_type": {"name": SURROGATE},
                }},
            }]}},
            "item": {"value": text},
        })
        return resp.item.value
    out = text
    for t in types:
        pat = _PATTERNS.get(t)
        if pat:
            out = pat.sub(lambda m: f"[tok:{hmac.new(_key(), m.group(0).encode(), 'sha256').hexdigest()[:12]}]", out)
    return out


def tokenize(value, info_types: list[str] | None = None):
    """Tokenize sensitive values anywhere inside a str, dict or list (keeps the shape)."""
    if isinstance(value, str):
        return tokenize_text(value, info_types)
    if isinstance(value, dict):
        return {k: tokenize(v, info_types) for k, v in value.items()}
    if isinstance(value, list):
        return [tokenize(v, info_types) for v in value]
    return value
