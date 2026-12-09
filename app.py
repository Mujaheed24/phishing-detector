"""AWS Lambda handler for the phishing URL detector (API Gateway proxy integration).

Security properties (see SECURITY.md):
  * The submitted URL is only parsed as text. It is never fetched or resolved.
  * The model file is verified against MODEL_SHA256 before it is unpickled.
    If the hash is missing or wrong, the function refuses to load it (fail closed).
  * Input is validated; errors return a generic message, never a stack trace.
  * The URL is not echoed back and not logged (only a short hash of the host).
"""
import base64
import hashlib
import hmac
import io
import json
import logging
import os
from urllib.parse import urlsplit

import joblib
import numpy as np

from phishing_detector.features import features_vector

logger = logging.getLogger()
logger.setLevel(logging.INFO)

MAX_BODY_BYTES = 8 * 1024
MAX_URL_LENGTH = 2048

_cache = {"model": None}


class ModelError(Exception):
    pass


def _read_model_bytes() -> bytes:
    local = os.environ.get("MODEL_LOCAL_PATH")  # used by tests and local runs
    if local:
        with open(local, "rb") as f:
            return f.read()
    bucket = os.environ.get("S3_BUCKET_NAME")
    key = os.environ.get("MODEL_KEY") or os.environ.get("MODEL_FILE_NAME")
    if not bucket or not key:
        raise ModelError("S3_BUCKET_NAME / MODEL_KEY not configured")
    import boto3  # imported lazily so tests do not need AWS
    return boto3.client("s3").get_object(Bucket=bucket, Key=key)["Body"].read()


def load_model():
    """Download, verify the SHA-256, then unpickle. Cached for warm starts."""
    if _cache["model"] is not None:
        return _cache["model"]
    expected = os.environ.get("MODEL_SHA256", "").strip().lower()
    if not expected:
        raise ModelError("MODEL_SHA256 is not set; refusing to load an unverified model")
    data = _read_model_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ModelError("model hash mismatch")
    _cache["model"] = joblib.load(io.BytesIO(data))
    return _cache["model"]


def validate_url(value):
    """Return an error string, or None if the URL is acceptable."""
    if not isinstance(value, str):
        return "'url' must be a string"
    if not value.strip():
        return "'url' must not be empty"
    if len(value) > MAX_URL_LENGTH:
        return f"'url' is longer than {MAX_URL_LENGTH} characters"
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in value):
        return "'url' must not contain whitespace or control characters"
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return "'url' is not a valid URL"
    if parts.scheme not in ("http", "https") or not host:
        return "'url' must be an http or https URL"
    return None


def _response(status: int, payload: dict):
    headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
    origin = os.environ.get("ALLOWED_ORIGIN")  # e.g. chrome-extension://<id>; unset = no CORS header
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
    return {"statusCode": status, "headers": headers, "body": json.dumps(payload)}


def _parse_body(event):
    body = event.get("body")
    if body is None:
        return None, "request body is required"
    if event.get("isBase64Encoded"):
        try:
            body = base64.b64decode(body, validate=True).decode("utf-8")
        except Exception:
            return None, "request body could not be decoded"
    if len(body.encode("utf-8", "ignore")) > MAX_BODY_BYTES:
        return None, "request body is too large"
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return None, "request body must be valid JSON"
    if not isinstance(data, dict) or "url" not in data:
        return None, "JSON body must be an object with a 'url' field"
    return data["url"], None


def handler(event, context):
    url, err = _parse_body(event or {})
    if err:
        return _response(400, {"error": err})
    err = validate_url(url)
    if err:
        return _response(400, {"error": err})

    try:
        model = load_model()
        threshold = float(os.environ.get("THRESHOLD", "0.5"))
        proba = float(model.predict_proba(np.array([features_vector(url)]))[0, 1])
    except ModelError:
        logger.error("model unavailable")
        return _response(503, {"error": "service temporarily unavailable"})
    except Exception:
        logger.exception("prediction failed")
        return _response(500, {"error": "internal error"})

    host_tag = hashlib.sha256((urlsplit(url).hostname or "").encode()).hexdigest()[:12]
    label = "phishing" if proba >= threshold else "legitimate"
    logger.info(json.dumps({"event": "prediction", "host_sha256_12": host_tag,
                            "label": label, "probability": round(proba, 4)}))
    return _response(200, {"prediction": label, "probability": round(proba, 4),
                           "threshold": threshold})
