"""Render a paper markdown file to PDF with the python-markdown package and headless Chrome.
    python scripts/build_paper_pdf.py paper/paper_v3.md paper/paper_v3.pdf
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

CSS = """
@page { size: A4; margin: 22mm 20mm 22mm 20mm; }
body { font-family: 'Times New Roman', Georgia, serif; font-size: 10.5pt; line-height: 1.38; color: #111; text-align: justify; hyphens: auto; }
h1 { font-size: 17pt; text-align: center; line-height: 1.2; margin: 0 0 8pt; }
h2 { font-size: 12pt; text-transform: uppercase; letter-spacing: .03em; margin: 16pt 0 5pt; border-bottom: 0.6pt solid #888; padding-bottom: 2pt; page-break-after: avoid; }
h3 { font-size: 11pt; margin: 11pt 0 3pt; page-break-after: avoid; }
h4 { font-size: 10.5pt; font-style: italic; margin: 8pt 0 2pt; page-break-after: avoid; }
p { margin: 0 0 6pt; orphans: 3; widows: 3; }
table { border-collapse: collapse; margin: 8pt auto; font-size: 8.8pt; width: 100%; page-break-inside: avoid; }
th, td { border-top: 0.5pt solid #444; border-bottom: 0.5pt solid #444; padding: 2.5pt 5pt; text-align: left; vertical-align: top; }
th { background: #eee; font-weight: bold; }
code { font-family: Consolas, 'Courier New', monospace; font-size: 8.8pt; background: #f3f3f3; padding: 0 1.5pt; word-break: break-word; }
pre { background: #f3f3f3; padding: 5pt; font-size: 8.5pt; white-space: pre-wrap; }
hr { border: 0; border-top: 0.5pt solid #aaa; margin: 10pt 0; }
em { font-style: italic; }
ul, ol { margin: 0 0 6pt 0; padding-left: 18pt; } li { margin-bottom: 2pt; }
.banner { border: 0.8pt solid #a33; color: #a33; font-size: 9pt; padding: 4pt 6pt; margin-bottom: 10pt; text-align: center; }
"""

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
text = src.read_text(encoding="utf-8")
html = markdown.markdown(text, extensions=["tables", "sane_lists"])
html = html.replace("<hr />", "<hr>")
doc = f"<!doctype html><html><head><meta charset='utf-8'><title>{src.stem}</title><style>{CSS}</style></head><body>{html}</body></html>"
tmp = Path(tempfile.mkdtemp()) / "paper.html"
tmp.write_text(doc, encoding="utf-8")
chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={dst.resolve()}", tmp.as_uri()], check=True, capture_output=True, timeout=120)
print("wrote", dst, dst.stat().st_size, "bytes")
