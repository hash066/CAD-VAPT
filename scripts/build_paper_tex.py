"""Render the manuscript Markdown to an official IEEE Access LaTeX file.

Produces ``paper/cadvapt-authz.tex`` using ``\\documentclass{ieeeaccess}`` with
the IEEE Access front-matter (``\\history``, ``\\doi``, ``\\authorrefmark``,
``\\address``, ``\\corresp``, ``\\markboth``, the ``keywords`` environment and a
``\\PARstart`` drop-cap). The body is converted with pandoc; pandoc longtables
are rewritten as full-width ``table*`` floats; the title, authors, abstract,
keywords and bibliography are assembled by hand to IEEE Access conventions.

Compilation: IEEE Access needs ``ieeeaccess.cls`` and its companion files
(``IEEEtran.cls``, ``spotcolor.sty``, ``bullet.png``, ``logo.png``,
``notaglinelogo.png``), which are NOT in a blank Overleaf project. Start from the
official "IEEE Access LaTeX Template" on Overleaf (it bundles those files) and
replace its main ``.tex`` with this one, then compile with pdfLaTeX.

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

PREAMBLE = r"""\documentclass{ieeeaccess}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{amsmath,amssymb,amsfonts}
\usepackage{textcomp}
\usepackage{booktabs}
\usepackage{array}
\usepackage{graphicx}
\usepackage{xcolor}

\begin{document}

\history{Preprint, December 2026. Prepared for submission to IEEE Access.}
\doi{10.1109/ACCESS.XXXX.DOI}

\title{Effect-Confirmed Access-Control Matrices for Differential Authorization
Testing of Evolving REST APIs}

\author{\uppercase{Harshita Nagesh}\authorrefmark{1},
\uppercase{Rayyan Shaikh}\authorrefmark{1}, and
\uppercase{Nithin Krishna}\authorrefmark{1}}
\address[1]{Department of Computer Science and Engineering (Cyber Security),
R.~V. College of Engineering, Bengaluru 560059, Karnataka, India
(e-mail: nharshita.cy24@rvce.edu.in; rayyanahmeds.cy24@rvce.edu.in;
kmnitinkrishna.cy24@rvce.edu.in)}
\tfootnote{Undergraduate project under the VAPT elective. Faculty guide:
Dr.~Swetha Babu Prasad, Department of Computer Science and Engineering,
R.~V. College of Engineering (e-mail: shwetababup@rvce.edu.in).}

\markboth
{H. Nagesh \headeretal: Effect-Confirmed Access-Control Matrices for Differential Authorization Testing of Evolving REST APIs}
{H. Nagesh \headeretal: Effect-Confirmed Access-Control Matrices for Differential Authorization Testing of Evolving REST APIs}

\corresp{Corresponding author: Harshita Nagesh (e-mail: nharshita.cy24@rvce.edu.in).}

\begin{abstract}
%ABSTRACT%
\end{abstract}

\begin{keywords}
%KEYWORDS%
\end{keywords}

\titlepgskip=-15pt

\maketitle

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
    # IEEE Access drop-cap: \PARstart on the first word of the Introduction.
    body_tex = re.sub(
        r"(\\section\{Introduction\}(?:\\label\{[^}]*\})?\s*)([A-Z])([A-Za-z]+)",
        r"\1\\PARstart{\2}{\3}",
        body_tex,
        count=1,
    )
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
