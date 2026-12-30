"""Render the manuscript Markdown to a single print-ready HTML file.

No LaTeX/pandoc is required. Open the output in a browser and use
"Print -> Save as PDF" (A4) to produce a PDF for review. This is a review
build, not the IEEE Access camera-ready (that uses the journal LaTeX template).

Run: ``python scripts/build_paper_html.py``
  -> writes ``paper/cadvapt-authz.html``
"""

from __future__ import annotations

from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "paper" / "cadvapt-authz.md"
OUT = ROOT / "paper" / "cadvapt-authz.html"

CSS = """
@page { size: A4; margin: 20mm 18mm; }
body { font-family: "Georgia", "Times New Roman", serif; font-size: 10.5pt;
       line-height: 1.45; color: #111; max-width: 820px; margin: 24px auto;
       padding: 0 16px; text-align: justify; }
h1 { font-size: 17pt; line-height: 1.25; text-align: left; }
h2 { font-size: 13pt; margin-top: 1.4em; border-bottom: 1px solid #ccc;
     padding-bottom: 2px; text-align: left; }
h3 { font-size: 11.5pt; margin-top: 1.2em; text-align: left; }
code { font-family: "Consolas", "Courier New", monospace; font-size: 9.2pt;
       background: #f4f4f4; padding: 0 2px; }
pre { background: #f4f4f4; padding: 8px; overflow-x: auto; font-size: 9pt; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 9pt; }
th, td { border: 1px solid #999; padding: 3px 6px; text-align: left;
         vertical-align: top; }
th { background: #eee; }
blockquote { border-left: 3px solid #bbb; margin: 8px 0; padding: 2px 12px;
             color: #333; }
table, pre, blockquote { page-break-inside: avoid; }
h2, h3 { page-break-after: avoid; }
"""


def main() -> None:
    text = SRC.read_text(encoding="utf-8")
    body = markdown.markdown(
        text,
        extensions=["tables", "fenced_code", "toc", "sane_lists", "attr_list"],
    )
    html = (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<title>CAD-VAPT — IEEE Access draft</title>\n"
        f"<style>{CSS}</style>\n</head>\n<body>\n{body}\n</body>\n</html>\n"
    )
    OUT.write_text(html, encoding="utf-8")
    print(f"wrote {OUT} ({len(html):,} bytes)")


if __name__ == "__main__":
    main()
