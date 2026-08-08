from url_detector.blacklist import LocalBlacklist
from url_detector.detector import UrlDetector
from url_detector.model import LexicalModel


def make_detector(tmp_path):
    blacklist = tmp_path / "blacklists"
    blacklist.mkdir()
    (blacklist / "domains.txt").write_text("evil.example\n", encoding="utf-8")
    (blacklist / "urls.txt").write_text("", encoding="utf-8")
    (blacklist / "patterns.txt").write_text("/bad-campaign/\n", encoding="utf-8")
    return UrlDetector(LocalBlacklist(blacklist), LexicalModel(tmp_path / "missing.skops"))


def test_local_domain_forces_malicious(tmp_path):
    result = make_detector(tmp_path).scan("https://sub.evil.example/file")
    assert result.verdict == "malicious"
    assert result.malicious_probability == 1.0
    assert result.blacklist["source"] == "local"


def test_benign_url_in_degraded_mode(tmp_path):
    result = make_detector(tmp_path).scan("https://example.org/about")
    assert result.verdict == "safe"
    assert result.model["mode"] == "heuristic_degraded"


def test_exact_url_paths_are_case_sensitive(tmp_path):
    detector = make_detector(tmp_path)
    blacklist = tmp_path / "blacklists" / "urls.txt"
    blacklist.write_text("https://case.example/Download.exe\n", encoding="utf-8")
    detector.local_blacklist.reload()
    assert detector.scan("https://case.example/Download.exe").verdict == "malicious"
    assert detector.scan("https://case.example/download.exe").blacklist["matched"] is False


def test_urlhaus_feed_hot_reloads(tmp_path):
    detector = make_detector(tmp_path)
    feed = tmp_path / "blacklists" / "urlhaus_urls.txt"
    feed.write_text("http://fresh-threat.test/payload.exe\n", encoding="utf-8")
    result = detector.scan("http://fresh-threat.test/payload.exe")
    assert result.verdict == "malicious"
    assert result.blacklist["source"] == "urlhaus_feed"
    assert result.blacklist["urlhaus_feed_count"] == 1
