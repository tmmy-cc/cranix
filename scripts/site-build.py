#!/usr/bin/env python3
"""Generate the parts of the static site in site/ that come from the code:
the manual pages of `cranix man`, rendered to HTML with mandoc, the list
of them in the manual section of site/index.html, and the release notes
section of site/index.html from the released versions in CHANGELOG.md.

Usage: python3 scripts/site-build.py [--check] CRANIX

CRANIX is the cranix binary whose pages are rendered. With --check, nothing
is written and the exit status is 1 when a generated file is out of date.
"""
import html
import os
import pathlib
import re
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent.parent
site = root / "site"

PAGE = """<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title}: {about}</title>
    <meta name="description" content="{title}: {about}">
    <link rel="canonical" href="https://cranix.cc/man/{name}.html">
    <link rel="icon" href="../favicon.svg" type="image/svg+xml">
    <link rel="stylesheet" href="../assets/style.css">
</head>
<body>
    <a class="skip-link" href="#main">Skip to content</a>

    <header class="site-header">
        <div class="container site-header-inner">
            <a class="brand" href="../" aria-label="cranix home">
                <img class="logo" src="../favicon.svg" alt="" width="36" height="36">
                cranix
            </a>
            <nav class="site-nav" aria-label="Main">
                <a href="../#manual">Manual</a>
                <a href="../#releases">Releases</a>
                <a class="button button-primary button-small" href="https://github.com/tmmy-cc/cranix">GitHub</a>
            </nav>
        </div>
    </header>

    <main id="main" class="container man-page">
{body}
    </main>

    <footer class="site-footer">
        <div class="container footer-grid">
            <div>
                <p>cranix · LGPL-2.1-or-later</p>
            </div>
            <ul class="footer-links">
                <li><a href="https://github.com/tmmy-cc/cranix">GitHub</a></li>
                <li><a href="../#manual">Manual</a></li>
                <li><a href="../#releases">Releases</a></li>
                <li><a href="../imprint.html" hreflang="de">Imprint (Impressum)</a></li>
                <li><a href="../privacy.html" hreflang="de">Privacy (Datenschutz)</a></li>
            </ul>
        </div>
    </footer>
</body>
</html>
"""


def man_pages(cranix):
    """The pages of `cranix man` as (name, section, groff source), with
    cranix(1) first and the rest by name."""
    with tempfile.TemporaryDirectory() as d:
        # The pages carry the date of SOURCE_DATE_EPOCH, which dev shells set.
        env = {k: v for k, v in os.environ.items() if k not in ("SOURCE_DATE_EPOCH", "NIX_CONFIG")}
        subprocess.run([cranix, "man", "--out", d], check=True, env=env)
        pages = []
        for f in pathlib.Path(d).glob("man*/*.*"):
            pages.append((f.stem, f.suffix[1:], f.read_text()))
    return sorted(pages, key=lambda p: (p[0] != "cranix", p[1], p[0]))


def about_of(source):
    """The one-line description from the NAME section."""
    m = re.search(r"^\.SH NAME\n(.*?)\n\.", source, re.M | re.S)
    line = " ".join(m.group(1).split()).replace("\\-", "-")
    return line.split(" - ", 1)[1]


def render(name, section, source, names):
    out = subprocess.run(
        ["mandoc", "-T", "html", "-O", "fragment"],
        input=source,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    # Cross references are bold page names followed by the section.
    out = re.sub(
        r"<b>([\w.-]+)</b>\((\d)\)",
        lambda m: f'<a href="{m[1]}.{m[2]}.html"><b>{m[1]}</b>({m[2]})</a>'
        if (m[1], m[2]) in names
        else m[0],
        out,
    )
    body = "\n".join("        " + line if line else "" for line in out.strip().split("\n"))
    title = f"{name}({section})"
    return PAGE.format(
        title=title,
        about=html.escape(about_of(source)),
        name=f"{name}.{section}",
        body=body,
    )


def manual_list(pages):
    lines = ['                    <ul class="man-list">']
    for name, section, source in pages:
        lines.append(
            f'                        <li><a href="man/{name}.{section}.html">'
            f"<code>{name}({section})</code></a> {html.escape(about_of(source))}</li>"
        )
    lines.append("                    </ul>")
    return "\n".join(lines)


ISSUES = "https://github.com/tmmy-cc/cranix/issues/"
FILES = "https://github.com/tmmy-cc/cranix/blob/main/"


def inline(text):
    """Markdown code spans, bold, links and issue references in HTML."""
    out = []
    for i, part in enumerate(re.split(r"`([^`]*)`", text)):
        if i % 2:
            out.append(f"<code>{html.escape(part)}</code>")
            continue
        part = html.escape(part, quote=False)
        part = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", part)
        # A relative link names a file of the repository.
        part = re.sub(r"(?<=\]\()(?![a-z]+:|#)", FILES, part)
        part = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r'<a href="\2">\1</a>', part)
        part = re.sub(r"(?<![\w&/])#(\d+)\b", rf'<a href="{ISSUES}\1">#\1</a>', part)
        out.append(part)
    return "".join(out)


def release_notes(changelog):
    """The released versions of CHANGELOG.md in HTML: one heading per
    version, its paragraphs, its change kinds and their bullets."""
    blocks, block = [], []
    for line in changelog.split("\n") + [""]:
        if line.startswith(("#", "- ")) or not line.strip():
            if block:
                blocks.append(" ".join(block))
            block = [line.strip()] if line.strip() else []
            if line.startswith("#"):
                blocks.append(block.pop())
        else:
            block.append(line.strip())
    indent = " " * 20
    out, released, in_list = [], False, False
    for b in blocks:
        if in_list and not b.startswith("- "):
            out.append(f"{indent}</ul>")
            in_list = False
        if b.startswith("## "):
            m = re.match(r"## \[([^\]]+)\](?: - (\S+))?", b)
            released = m[1] != "Unreleased"
            if released:
                version, date = m[1], m[2]
                out.append(
                    f'{indent}<h3 id="release-{version}">cranix {version} '
                    f'<span class="release-date"><time datetime="{date}">{date}</time></span></h3>'
                )
        elif not released or b.startswith("# ") or re.match(r"\[[^\]]+\]: ", b):
            continue
        elif b.startswith("### "):
            out.append(f'{indent}<h4>{inline(b[4:])}</h4>')
        elif b.startswith("- "):
            if not in_list:
                out.append(f"{indent}<ul>")
                in_list = True
            out.append(f"{indent}    <li>{inline(b[2:])}</li>")
        else:
            out.append(f"{indent}<p>{inline(b)}</p>")
    return "\n".join(out)


def replace_block(text, marker, content):
    """Replace what lies between <!-- begin MARKER --> and <!-- end MARKER -->."""
    begin, end = f"<!-- begin {marker} -->", f"<!-- end {marker} -->"
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return f"{head}{begin}\n{content}\n                    {end}{tail}"


def build(cranix):
    """The generated files, by path below site/."""
    pages = man_pages(cranix)
    names = {(n, s) for n, s, _ in pages}
    files = {f"man/{n}.{s}.html": render(n, s, src, names) for n, s, src in pages}
    index = (site / "index.html").read_text()
    index = replace_block(index, "manual", manual_list(pages))
    notes = release_notes((root / "CHANGELOG.md").read_text())
    files["index.html"] = replace_block(index, "releases", notes)
    return files


def main(argv):
    check = argv[:1] == ["--check"]
    args = argv[1:] if check else argv
    if len(args) != 1:
        sys.exit(__doc__.strip().split("\n\n")[1])
    files = build(args[0])
    stale = [p for p in (site / "man").glob("*.html") if f"man/{p.name}" not in files]
    changed = [
        rel for rel, text in files.items()
        if not (site / rel).is_file() or (site / rel).read_text() != text
    ]
    if check:
        for rel in changed:
            print(f"site/{rel} is out of date")
        for p in stale:
            print(f"site/man/{p.name} has no manual page")
        if changed or stale:
            print("run: python3 scripts/site-build.py CRANIX")
            return 1
        return 0
    for p in stale:
        p.unlink()
    for rel in changed:
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(files[rel])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
