#!/usr/bin/env python3
"""Check the static site in site/ and its subdirectories: internal links
and anchors resolve,
pages load no third-party resources and have no inline scripts outside the
hashes allowed by site/_headers.

Usage: python3 tests/site-links.py [SITE_DIR]
"""
import base64
import hashlib
import html.parser
import pathlib
import posixpath
import re
import sys
import urllib.parse

site = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent.parent / "site")


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.links, self.resources, self.scripts = set(), [], [], []
        self._script = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        loaded = tag == "link" and a.get("rel") not in ("canonical", "alternate")
        for attr in ("src",) + (("href",) if loaded else ()):
            if attr in a:
                self.resources.append(a[attr])
        if tag == "script" and "src" not in a:
            self._script = ""
        for name in a:
            if name.startswith("on"):
                self.scripts.append(("handler", name))

    def handle_data(self, data):
        if self._script is not None:
            self._script += data

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            self.scripts.append(("inline", self._script))
            self._script = None


headers = (site / "_headers").read_text()
allowed = set(re.findall(r"'sha256-([^']+)'", headers))
pages = {}
for f in sorted(site.rglob("*.html")):
    p = Page()
    p.feed(f.read_text())
    pages[f.relative_to(site).as_posix()] = p

errors = []
for name, p in pages.items():
    for kind, body in p.scripts:
        if kind == "handler":
            errors.append(f"{name}: inline event handler {body}")
        elif base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() not in allowed:
            errors.append(f"{name}: inline script not allowed by _headers CSP")
    for r in p.resources:
        u = urllib.parse.urlparse(r)
        if u.scheme in ("http", "https") or r.startswith("//"):
            errors.append(f"{name}: external resource {r}")
    for link in p.links:
        u = urllib.parse.urlparse(link)
        if u.scheme or link.startswith("//"):
            continue
        if not u.path:
            target = name
        elif u.path.startswith("/"):
            target = u.path.lstrip("/")
        else:
            target = posixpath.join(posixpath.dirname(name), u.path)
        if target == "" or target.endswith("/"):
            target += "index.html"
        target = posixpath.normpath(target)
        path = site / target
        if not path.is_file():
            errors.append(f"{name}: broken link {link}")
            continue
        if u.fragment and target in pages and u.fragment not in pages[target].ids:
            errors.append(f"{name}: missing anchor {link}")

for e in errors:
    print(e)
print(f"{len(pages)} pages, {sum(len(p.links) for p in pages.values())} links, {len(errors)} problems")
sys.exit(1 if errors else 0)
