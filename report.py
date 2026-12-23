"""Render inert, escaped reports; no secrets or executable content."""
import json
from html import escape
from pathlib import Path

def write_reports(report, directory):
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, ensure_ascii=True)
    (out / "report.json").write_text(payload + "\n", encoding="utf-8")
    style = "body{font:16px system-ui;max-width:950px;margin:3rem auto;padding:1rem;background:#f6f8fa;color:#18242f}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:1.2rem;border-radius:12px}h1{color:#125b4c}"
    (out / "report.html").write_text(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Local Header Review</title>'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f'<style>{style}</style><h1>Local Header Review</h1>'
        '<p>Observed configuration only. No vulnerability is established.</p>'
        f'<pre>{escape(payload)}</pre></html>', encoding="utf-8")
