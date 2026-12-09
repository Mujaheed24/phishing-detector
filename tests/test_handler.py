import base64, hashlib, json
import joblib, numpy as np, pytest
from sklearn.ensemble import RandomForestClassifier
import app
from phishing_detector.features import features_vector

@pytest.fixture(autouse=True)
def model_env(tmp_path, monkeypatch):
    """Train a tiny throwaway model so tests do not need the real one."""
    urls = ["https://google.com/", "https://github.com/", "https://wikipedia.org/a",
            "http://paypal-secure-login.verify-account.com/a/b/c?x=1&y=2",
            "http://192.168.0.1/login/update/verify", "http://a.b.c.d.evil-site-1234.net/%20/x"]
    X = np.array([features_vector(u) for u in urls]); y = [0, 0, 0, 1, 1, 1]
    path = tmp_path / "m.joblib"; joblib.dump(RandomForestClassifier(20, random_state=0).fit(X, y), path)
    monkeypatch.setenv("MODEL_LOCAL_PATH", str(path))
    monkeypatch.setenv("MODEL_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    monkeypatch.setenv("THRESHOLD", "0.5")
    app._cache["model"] = None
    return path

def call(body, **extra):
    return app.handler({"body": body if isinstance(body, str) or body is None else json.dumps(body), **extra}, None)

def test_valid_request():
    r = call({"url": "https://github.com/"})
    d = json.loads(r["body"])
    assert r["statusCode"] == 200 and d["prediction"] in ("phishing", "legitimate")
    assert 0 <= d["probability"] <= 1 and "url" not in d

@pytest.mark.parametrize("body", [None, "{bad json", "[]", '{"nope": 1}', '{"url": 5}', '{"url": ""}',
                                  '{"url": "ftp://x.com/"}', '{"url": "javascript:alert(1)"}',
                                  '{"url": "https://exa mple.com"}', '{"url": "https://x.com/\\u0000"}'])
def test_bad_input_gives_400_without_traceback(body):
    r = call(body)
    assert r["statusCode"] == 400
    assert "Traceback" not in r["body"] and "error" in json.loads(r["body"])

def test_oversized_url_and_body_rejected():
    assert call({"url": "http://" + "a" * 5000 + ".com"})["statusCode"] == 400
    assert call("x" * 20000)["statusCode"] == 400

def test_base64_body_supported():
    b = base64.b64encode(json.dumps({"url": "https://example.com/"}).encode()).decode()
    assert call(b, isBase64Encoded=True)["statusCode"] == 200

def test_tampered_model_is_refused(model_env, monkeypatch):
    model_env.write_bytes(model_env.read_bytes() + b"x")   # hash no longer matches
    app._cache["model"] = None
    r = call({"url": "https://example.com/"})
    assert r["statusCode"] == 503 and "hash" not in r["body"]

def test_missing_hash_is_refused(monkeypatch):
    monkeypatch.delenv("MODEL_SHA256"); app._cache["model"] = None
    assert call({"url": "https://example.com/"})["statusCode"] == 503

def test_cors_header_only_when_configured(monkeypatch):
    assert "Access-Control-Allow-Origin" not in call({"url": "https://a.com/"})["headers"]
    monkeypatch.setenv("ALLOWED_ORIGIN", "chrome-extension://abc")
    assert call({"url": "https://a.com/"})["headers"]["Access-Control-Allow-Origin"] == "chrome-extension://abc"
