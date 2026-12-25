"""Fake, reserved .test domains ONLY for smoke-testing scripts."""
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

folder = Path(__file__).resolve().parent
with (folder / 'online-valid.csv').open('w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['phish_id', 'url', 'submission_time', 'verified', 'online'])
    i = 0
    for month in (8, 9, 10):
        for n in range(150):
            date = datetime(2026, month, 1, tzinfo=timezone.utc) + timedelta(days=n % 25)
            w.writerow([i, f'https://suspicious-access-{month}-{n:05d}.test/verify', date.isoformat(), 'yes', 'yes'])
            i += 1
for month in (8, 9, 10):
    with (folder / f'tranco_2026-{month:02d}-15.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        for n in range(300):
            w.writerow([n + 1, f'regular-{month}-{n:05d}.test'])
print('Synthetic .test domains generated in demo/. Do NOT use their model metrics in your report.')
