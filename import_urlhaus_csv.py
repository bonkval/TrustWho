import csv
import json
from pathlib import Path
from url_detector.url_utils import parse_url

src = Path('urlhaus_recent_database.csv')
dst = Path('data/blacklists/urlhaus_urls.txt')
metadata = Path('data/blacklists/urlhaus_metadata.json')

existing_lines = dst.read_text(encoding='utf-8').splitlines() if dst.exists() else []
existing_urls = {
    line.strip()
    for line in existing_lines
    if line.strip() and not line.lstrip().startswith('#')
}

added = []
with src.open('r', encoding='utf-8', newline='') as handle:
    reader = csv.reader(handle)
    for row in reader:
        if not row:
            continue
        if not row[0].strip() or row[0].lstrip().startswith('#'):
            continue
        if row[0].strip().startswith('id,'):
            continue
        if len(row) < 3:
            continue
        value = row[2].strip().strip('"')
        if not value:
            continue
        try:
            normalized = parse_url(value).normalized
        except Exception:
            continue
        if normalized not in existing_urls:
            existing_urls.add(normalized)
            added.append(normalized)

if added:
    with dst.open('a', encoding='utf-8') as handle:
        handle.write('\n' + '\n'.join(added) + '\n')

if metadata.exists():
    meta = json.loads(metadata.read_text(encoding='utf-8')) if metadata.exists() else {}
    if isinstance(meta, dict):
        meta['url_count'] = len(existing_urls)
        meta['source'] = 'urlhaus_recent_database.csv'
        metadata.write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')

print(f'Added {len(added)} URLs to {dst}')
print(f'Total entries: {len(existing_urls)}')
