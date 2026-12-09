"""Single source of truth for URL feature extraction.

Used by training (train.py), the Lambda handler (app.py) and the tests, so the
features seen at inference are exactly the ones seen at training.
Features are lexical only: the URL string is never fetched.
"""
import math
import re
from urllib.parse import urlsplit

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
KEYWORDS = ("login", "signin", "secure", "account", "update", "verify",
            "bank", "password", "confirm", "webscr", "paypal", "ebay")

FEATURE_ORDER = [
    "url_length", "host_length", "path_length", "query_length",
    "has_at_symbol", "subdomain_count", "count_hyphens", "count_digits",
    "digit_ratio", "count_dots", "count_slashes", "count_special",
    "has_ip_address", "host_entropy", "keyword_count", "percent_encoded",
]


def normalize(url: str) -> str:
    """Drop scheme and a leading 'www.' so that http/https and www/no-www
    forms of the same URL give identical features (the training data uses
    these as accidental labels: 100% of legitimate rows are https)."""
    u = str(url).strip()
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", u)
    u = re.sub(r"^www\d*\.", "", u, flags=re.I)
    return u


def _split(norm: str):
    try:
        p = urlsplit("//" + norm)
        host = (p.hostname or "").lower()
        return host, p.path or "", p.query or ""
    except ValueError:
        return "", "", ""


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def extract_features(url: str) -> dict:
    norm = normalize(url)
    host, path, query = _split(norm)
    labels = host.split(".") if host else []
    return {
        "url_length": len(norm),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "has_at_symbol": int("@" in norm),
        "subdomain_count": max(len(labels) - 2, 0),
        "count_hyphens": norm.count("-"),
        "count_digits": sum(c.isdigit() for c in norm),
        "digit_ratio": (sum(c.isdigit() for c in norm) / len(norm)) if norm else 0.0,
        "count_dots": norm.count("."),
        "count_slashes": norm.count("/"),
        "count_special": sum(norm.count(c) for c in "?=&_~#"),
        "has_ip_address": int(bool(IP_RE.match(host))),
        "host_entropy": _entropy(host),
        "keyword_count": sum(k in norm.lower() for k in KEYWORDS),
        "percent_encoded": norm.count("%"),
    }


def features_vector(url: str):
    f = extract_features(url)
    return [f[k] for k in FEATURE_ORDER]


def registered_host(url: str) -> str:
    """Grouping key for leakage-free splits."""
    return _split(normalize(url))[0]


_SLD = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"}


def group_key(url: str) -> str:
    """Approximate registrable domain (e.g. mail.google.com -> google.com,
    foo.co.uk -> foo.co.uk). Used so one site never appears in both the
    train and test split. Heuristic, not the public suffix list."""
    labels = registered_host(url).split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else ".".join(labels)
