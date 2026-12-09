from phishing_detector.features import (extract_features, features_vector, FEATURE_ORDER,
                                        normalize, group_key)

def test_scheme_and_www_do_not_change_features():
    a = features_vector("https://www.example.com/path?q=1")
    b = features_vector("http://example.com/path?q=1")
    assert a == b

def test_vector_matches_feature_order():
    f = extract_features("https://example.com/")
    assert list(f) == FEATURE_ORDER and len(features_vector("x")) == len(FEATURE_ORDER)

def test_at_symbol_and_ip_host():
    assert extract_features("http://user@evil.com/")["has_at_symbol"] == 1
    assert extract_features("http://192.168.1.10/login")["has_ip_address"] == 1
    assert extract_features("http://example.com/")["has_ip_address"] == 0

def test_subdomains_and_hyphens():
    f = extract_features("http://a.b.example.com/x-y-z")
    assert f["subdomain_count"] == 2 and f["count_hyphens"] == 2

def test_keyword_count():
    assert extract_features("http://x.com/login/verify")["keyword_count"] == 2

def test_malformed_urls_do_not_raise():
    for u in ["http://[::1", "", "%%%", "http://", "a" * 5000]:
        assert len(features_vector(u)) == len(FEATURE_ORDER)

def test_normalize_and_group_key():
    assert normalize("HTTPS://www.Example.com/a") == "Example.com/a"
    assert group_key("https://mail.google.com/x") == "google.com"
    assert group_key("https://foo.co.uk/") == "foo.co.uk"
