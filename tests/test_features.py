from url_detector.features import FEATURE_NAMES, extract_features
from url_detector.train import load_dataset


def test_ip_and_suspicious_features():
    features = extract_features("http://192.0.2.10/login/verify?account=1")
    assert list(features) == FEATURE_NAMES
    assert features["is_ip"] == 1
    assert features["suspicious_keyword_count"] >= 3
    assert features["uses_https"] == 0


def test_shortener_feature():
    assert extract_features("https://bit.ly/abc")["is_shortener"] == 1


def test_chunked_dataset_sampling_is_bounded_and_deterministic(tmp_path):
    dataset = tmp_path / "urls.csv"
    rows = ["url,class_label"]
    rows.extend(f"https://safe{i}.example,benign" for i in range(10))
    rows.extend(f"http://bad{i}.test/login,phishing" for i in range(10))
    dataset.write_text("\n".join(rows), encoding="utf-8")
    first = load_dataset(dataset, "url", "class_label", max_rows=8, chunk_size=3, seed=7)
    second = load_dataset(dataset, "url", "class_label", max_rows=8, chunk_size=4, seed=7)
    assert len(first) == 8
    assert set(first["url"]) == set(second["url"])
    assert first["label"].nunique() == 2
