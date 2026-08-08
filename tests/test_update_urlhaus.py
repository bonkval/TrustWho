from url_detector.update_urlhaus import parse_feed


def test_parse_feed_normalizes_and_deduplicates():
    lines = ["# URLhaus test feed"]
    lines.extend(f"http://threat{i}.test/payload" for i in range(1000))
    lines.append("http://threat0.test/payload")
    urls, invalid = parse_feed("\n".join(lines).encode())
    assert len(urls) == 1000
    assert invalid == 0
    assert "http://threat0.test/payload" in urls


def test_parse_feed_rejects_error_page():
    try:
        parse_feed(b"service unavailable")
    except ValueError as exc:
        assert "unexpectedly small" in str(exc)
    else:
        raise AssertionError("Small non-feed response was accepted")
