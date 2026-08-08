from fastapi.testclient import TestClient

from url_detector.api import app


def test_scan_endpoint(monkeypatch, tmp_path):
    blacklist = tmp_path / "blacklists"
    blacklist.mkdir()
    for name in ("domains.txt", "urls.txt", "patterns.txt"):
        (blacklist / name).write_text("", encoding="utf-8")
    monkeypatch.setenv("BLACKLIST_DIR", str(blacklist))
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "missing.skops"))
    with TestClient(app) as client:
        response = client.post("/scan", json={"url": "https://example.org"})
        assert response.status_code == 200
        report = response.json()
        assert report["verdict"] == "safe"
        assert report["scan_id"]
        assert report["risk_level"] == "minimal"
        assert report["url_details"]["hostname"] == "example.org"
        assert "hostname_entropy" in report["features"]


def test_rejects_non_http_url(monkeypatch, tmp_path):
    blacklist = tmp_path / "blacklists"
    blacklist.mkdir()
    monkeypatch.setenv("BLACKLIST_DIR", str(blacklist))
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "missing.skops"))
    with TestClient(app) as client:
        response = client.post("/scan", json={"url": "file:///etc/passwd"})
        assert response.status_code == 422


def test_dashboard_and_security_headers(monkeypatch, tmp_path):
    blacklist = tmp_path / "blacklists"
    blacklist.mkdir()
    monkeypatch.setenv("BLACKLIST_DIR", str(blacklist))
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "missing.skops"))
    with TestClient(app) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert "TrustWho?" in response.text
        assert response.headers["x-frame-options"] == "DENY"
        assert "default-src 'self'" in response.headers["content-security-policy"]
