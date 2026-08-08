# TrustWho?

> “Trust who? Trust me and I can set you free”

# Screenshots
<img width="1840" height="977" alt="image" src="https://github.com/user-attachments/assets/853aaa5f-bbd4-4d98-a53e-9336315c4f89" />
<img width="1832" height="972" alt="image" src="https://github.com/user-attachments/assets/919ef778-42f4-4260-aaec-e665445c8f68" />
<img width="1833" height="942" alt="image" src="https://github.com/user-attachments/assets/d9d15b2b-e087-4445-905f-b2b1c109a52b" />
<img width="1820" height="966" alt="image" src="https://github.com/user-attachments/assets/60195ef4-cde7-452a-8de1-acb49f66302d" />

TrustWho? is a local-first Python service combining exact/domain/substring blacklists with a
scikit-learn lexical classifier. It uses only free and open-source dependencies. An
optional URLhaus integration adds current community threat intelligence.

The detector **does not open, resolve, or download the submitted URL**. This avoids
turning the API into an SSRF proxy and avoids retrieving live malware. It analyzes the
string and queries threat intelligence only when explicitly enabled.

## What it detects

The lexical extractor produces 34 numeric features, including URL/host/path length,
IP-literal hosts, Shannon entropy, HTTPS use, explicit ports, userinfo tricks, Punycode,
URL shorteners, suspicious terms, subdomain count, query parameters, percent encoding,
and character ratios. A class-balanced random forest learns from these features.

Checks run in this order:

1. Exact URLs, domains (including subdomains), and carefully chosen substrings in
   `data/blacklists/`.
2. URLhaus exact-URL lookup, if the operator opts in and supplies a free key.
3. Lexical model inference for previously unseen URLs.

A blacklist hit returns malicious probability `1.0`. Otherwise, the configured ML
threshold is applied. `confidence` is confidence in the returned verdict;
`malicious_probability` is always the estimated malicious probability.

## Install and run

Python 3.11 or newer is required.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

Train a smoke-test model using the included synthetic/reserved-domain data:

```powershell
url-detector-train --dataset data/sample_training.csv --label-column label
uvicorn url_detector.api:app --host 127.0.0.1 --port 8000
```

The sample data only verifies the pipeline; it is far too small for real-world
accuracy. Until a model exists, the API stays usable in `heuristic_degraded` mode and
`GET /health` reports `degraded`.

Scan a URL:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/scan `
  -ContentType application/json -Body '{"url":"https://example.org/"}'
```

Example response:

```json
{
  "url": "https://example.org/",
  "normalized_url": "https://example.org/",
  "verdict": "safe",
  "confidence": 0.91,
  "malicious_probability": 0.09,
  "reasons": ["No strong blacklist or lexical indicators detected"],
  "blacklist": {"matched": false, "source": null, "match_type": null, "urlhaus_status": "disabled"},
  "model": {"mode": "machine_learning", "version": "20260809T120000Z"}
}
```

Interactive OpenAPI documentation is at `http://127.0.0.1:8000/docs`.

The non-technical web interface is at `http://127.0.0.1:8000/`. It provides a
plain-language risk report, engine status, explainable indicators, technical details,
session-only scan history, and print/save-to-PDF support.

## Train with public data

One commonly used source is Kaggle's
[Malicious URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset)
by S. Siddhartha. Its CSV normally has `url` and `type` columns, with `benign`,
`phishing`, `defacement`, and `malware` labels. Download it under its displayed license
and train with:

```powershell
url-detector-train --dataset .\datasets\malicious_phish.csv `
  --url-column url --label-column type --output models/url_classifier.skops
```

For the included 2026 MUD dataset, use the normalized URL field and bounded streaming
sampling. The complete CSV is scanned for label statistics, while at most 100,000
deterministically selected URLs are retained in memory:

```powershell
url-detector-train --dataset .\MUD_malicious_urls_2026_V2.csv `
  --url-column url_normalized --label-column class_label --max-rows 100000 `
  --output models/url_classifier.skops
```

Accepted labels are:

- Benign: `0`, `benign`, `good`, `legitimate`, `safe`
- Malicious: `1`, `bad`, `malicious`, `malware`, `phishing`, `spam`, `defacement`

The trainer validates and deduplicates URLs, extracts features, prefers a
registrable-domain grouped holdout to reduce domain leakage, trains a class-balanced
random forest, and writes a `skops` model plus JSON metadata containing metrics,
versions, timestamp, feature schema, and dataset SHA-256. Review ROC AUC, per-class
precision/recall, and the confusion matrix before deploying. Use a recent,
representative dataset and retain a separate time-based test set when possible.

Training reports classification metrics at `--threshold 0.50` by default, matching the
API default. If you select another evaluation threshold, set the same value in
`MALICIOUS_THRESHOLD` when serving.

Do not load model files from untrusted sources. This project refuses unknown types in
`skops` artifacts; train models in your own controlled environment.

## URLhaus and local feeds

[URLhaus community access](https://urlhaus.abuse.ch/api/) requires a free abuse.ch auth
key. Create one in the [abuse.ch authentication portal](https://auth.abuse.ch/), then
set:

```dotenv
URLHAUS_ENABLED=true
URLHAUS_AUTH_KEY=your-key-here
```

Enabling this sends the submitted normalized URL to URLhaus. Leave it disabled if URLs
may be private. Lookups use short timeouts, no redirects, and an in-memory TTL cache;
feed failure does not take down lexical detection. URLhaus covers malware distribution
URLs specifically and should not be treated as a complete phishing feed.

For fully offline operation, periodically obtain an authorized URLhaus plaintext/CSV
export and convert its indicators into `data/blacklists/urls.txt` or `domains.txt`.
URLhaus asks consumers not to fetch exports more often than every five minutes. You can
also add internal confirmed indicators to these files and restart the service.

TrustWho? can safely import URLhaus's official current plaintext feed directly. The
generated feed stays separate from manual indicators, validates and deduplicates every
URL, refuses truncated/error responses, writes atomically, and hot-reloads without a
service restart:

```powershell
.venv\Scripts\python.exe -m url_detector.update_urlhaus
```

Run that command daily using your normal scheduler to keep current. Conditional HTTP
headers and a five-minute minimum refresh interval prevent unnecessary downloads. The
current public feed does not represent every historical URL shown by the browse-page
counter; it is the parsable protection feed URLhaus makes available to consumers.

## Configuration

All settings are environment variables and may be placed in `.env`:

| Setting | Default | Purpose |
|---|---:|---|
| `MODEL_PATH` | `models/url_classifier.skops` | Trained artifact |
| `BLACKLIST_DIR` | `data/blacklists` | Local indicators |
| `MALICIOUS_THRESHOLD` | `0.50` | Decision threshold |
| `MAX_URL_LENGTH` | `4096` | Parser resource limit |
| `URLHAUS_ENABLED` | `false` | Opt in to remote lookups |
| `URLHAUS_TIMEOUT_SECONDS` | `3.0` | Remote timeout |
| `URLHAUS_CACHE_TTL_SECONDS` | `3600` | Lookup cache lifetime |
| `LOG_LEVEL` | `INFO` | Application logging |

Run tests with `pytest`. Build a container with `docker build -t url-detector .`.
Mount a trained artifact at `/app/models/url_classifier.skops` in production.

## Production notes

- No URL classifier is perfect. Treat this score as one security signal, not proof.
- Tune the threshold against false-positive and false-negative costs; monitor drift and
  retrain on fresh, reviewed data.
- Put the API behind authentication, TLS, request-rate limiting, and centralized logs.
- Multiple worker processes each load a model and keep a separate URLhaus cache.
- Do not label every URLhaus entry as generic phishing: URLhaus specifically covers
  malware-distribution URLs.

## License

MIT. Dataset and threat-feed licenses/terms remain their respective owners' terms.
