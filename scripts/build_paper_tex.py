"""Render the manuscript Markdown to an IEEEtran (IEEE Access-style) LaTeX file.

Produces ``paper/cadvapt-authz.tex``: a two-column IEEE journal document that
compiles on Overleaf (default pdfLaTeX) with no local LaTeX install. The body is
converted with pandoc; pandoc longtables are rewritten as full-width ``table*``
floats; the title, authors, abstract, keywords and bibliography are assembled by
hand so they follow IEEE conventions.

This is the review/formatting build. The camera-ready still uses the official
IEEE Access template (``ieeeaccess.cls``); this uses the widely-available
``IEEEtran`` journal class so it compiles anywhere.

Run: ``python scripts/build_paper_tex.py``
"""

from __future__ import annotations

import re
from pathlib import Path

import pypandoc

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "paper" / "cadvapt-authz.md"
OUT = ROOT / "paper" / "cadvapt-authz.tex"

# Unicode -> LaTeX for the characters the manuscript actually uses, so the file
# compiles under pdfLaTeX. Accented letters in references are left to inputenc.
UNICODE = {
    "\u2192": r"$\rightarrow$",
    "\u03ba": r"$\kappa$",
    "\u27e8": r"$\langle$",
    "\u27e9": r"$\rangle$",
    "\u00d7": r"$\times$",
    "\u2264": r"$\leq$",
    "\u2026": r"\ldots{}",
    "\u2014": "---",
    "\u2013": "--",
}

PREAMBLE = r"""\documentclass[journal]{IEEEtran}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{amsmath,amssymb}
\usepackage{textcomp}
\usepackage{booktabs}
\usepackage{array}
\usepackage{graphicx}
\usepackage{url}
\usepackage[hidelinks]{hyperref}

\begin{document}

\title{Effect-Confirmed Access-Control Matrices for Differential Authorization
Testing of Evolving REST APIs}

\author{Harshita~Nagesh, Rayyan~Shaikh, and Nithin~Krishna%
\thanks{The authors are with the Department of Computer Science and Engineering
(Cyber Security), [institution name to be confirmed]. Faculty guide: Dr.~Swetha Babu
Prasad, Department of Computer Science and Engineering. Target venue:
IEEE~Access. Corresponding-author e-mail to be added on the submission template.}}

\maketitle

\begin{abstract}
%ABSTRACT%
\end{abstract}

\begin{IEEEkeywords}
%KEYWORDS%
\end{IEEEkeywords}

\IEEEpeerreviewmaketitle

%BODY%

%BIB%

\end{document}
"""


def apply_unicode(text: str) -> str:
    for ch, rep in UNICODE.items():
        text = text.replace(ch, rep)
    return text


def _flatten(block: str) -> str:
    """Collapse pandoc's blank-line wrapping to single-line rows (``\\\\``-ended).

    Blank lines inside an l/r cell are a \\par and break tabular; flattening all
    whitespace to single spaces keeps each row on one logical line.
    """
    return re.sub(r"\s+", " ", block).strip()


def rewrite_tables(tex: str) -> str:
    """Rewrite pandoc longtables as full-width two-column table* floats."""
    pat = re.compile(
        r"(?:\{\\def\\LTcaptype\{none\}[^\n]*\n\s*)?"
        r"\\begin\{longtable\}\[\]\{@\{\}(?P<cols>[^}]*?)@\{\}\}"
        r"(?P<content>.*?)"
        r"\\end\{longtable\}"
        r"(?:\s*\})?",
        re.DOTALL,
    )

    def repl(m: re.Match[str]) -> str:
        cols = m.group("cols")
        content = m.group("content")
        header = re.search(r"\\toprule\\noalign\{\}\s*(.*?)\\midrule", content, re.DOTALL)
        data = re.search(r"\\endlastfoot\s*(.*?)\Z", content, re.DOTALL)
        header_tex = _flatten(header.group(1)) if header else ""
        data_tex = _flatten(data.group(1)) if data else ""
        ncols = sum(cols.count(c) for c in "lrc")
        tabular = (
            f"\\begin{{tabular}}{{{cols}}}\n"
            f"\\toprule\n{header_tex}\n\\midrule\n{data_tex}\n\\bottomrule\n"
            f"\\end{{tabular}}"
        )
        if ncols >= 7:
            tabular = "\\resizebox{\\textwidth}{!}{%\n" + tabular + "}"
        return "\\begin{table*}[!ht]\n\\centering\n\\footnotesize\n" + tabular + "\n\\end{table*}"

    return pat.sub(repl, tex)


def md_to_latex(md: str, shift: bool = False) -> str:
    args = ["--wrap=none"]
    if shift:
        args.append("--shift-heading-level-by=-1")
    return pypandoc.convert_text(md, "latex", format="gfm", extra_args=args).strip()


def build_bibliography(refs_md: str) -> str:
    items: list[tuple[int, str]] = []
    for para in re.split(r"\n\n+", refs_md):
        m = re.match(r"^\[(\d+)\]\s+(.*)$", para.strip(), re.DOTALL)
        if not m:
            continue
        body = re.sub(r"\s+", " ", m.group(2)).strip()
        items.append((int(m.group(1)), apply_unicode(md_to_latex(body))))
    items.sort()
    lines = [r"\begin{thebibliography}{99}"]
    lines += [f"\\bibitem{{ref{n}}} {t}" for n, t in items]
    lines.append(r"\end{thebibliography}")
    return "\n".join(lines)


def main() -> None:
    md = SRC.read_text(encoding="utf-8")
    abs_i = md.index("## Abstract")
    idx_i = md.index("**Index terms:**")
    intro_i = md.index("## I. Introduction")
    refs_i = md.index("## References")

    abstract_md = md[abs_i + len("## Abstract"):idx_i].strip()
    keywords = md[idx_i:intro_i].replace("**Index terms:**", "").strip().rstrip(".")
    keywords = re.sub(r"\s+", " ", keywords)
    body_md = md[intro_i:refs_i].strip()
    refs_md = md[refs_i + len("## References"):].strip()

    # Drop manual section/subsection numbering so IEEEtran numbers them.
    body_md = re.sub(r"^(#{2,3})\s+(?:[IVXLC]+|[A-Z])\.\s+", r"\1 ", body_md, flags=re.M)

    body_tex = apply_unicode(rewrite_tables(md_to_latex(body_md, shift=True)))
    abstract_tex = apply_unicode(md_to_latex(abstract_md))
    bib_tex = build_bibliography(refs_md)

    out = (
        PREAMBLE.replace("%ABSTRACT%", abstract_tex)
        .replace("%KEYWORDS%", apply_unicode(keywords))
        .replace("%BODY%", body_tex)
        .replace("%BIB%", bib_tex)
    )
    OUT.write_text(out, encoding="utf-8")
    print(f"wrote {OUT} ({len(out):,} bytes); longtables left: {out.count('longtable')}")


if __name__ == "__main__":
    main()
