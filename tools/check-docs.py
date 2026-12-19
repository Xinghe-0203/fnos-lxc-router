#!/usr/bin/env python3
"""Offline checks for this repo's inline Markdown links, ATX headings and WebP/PNG captures.

Not a general Markdown renderer. See docs/development.zh-CN.md for the supported subset.
"""

import html
import os
import re
import sys
import unicodedata
import zlib
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
CODE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
LINK = re.compile(r'(?<!\\)(!?)\[([^\]]*)\]\(\s*(?:<([^>]+)>|((?:[^\s()]|\([^()]*\))+))'
                  r'''(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)''')


def heading(text, seen):
    """GitHub-style slugs for plain Chinese/English headings used in this repo."""
    text = LINK.sub(r"\2", text)
    text = re.sub(r"(?<!\w)_+([^_]+)_+(?!\w)", r"\1", text)
    text = re.sub(r"[ \t]+#+[ \t]*$", "", text)
    text = html.unescape(re.sub(r"<[^>]+>", "", text)).strip().lower()
    base = "".join(c for c in text if c in "-_ " or unicodedata.category(c)[0] in "LMN")
    base = base.replace(" ", "-")
    slug, n = base, 0
    while slug in seen:
        n += 1
        slug = f"{base}-{n}"
    seen.add(slug)


def read_page(path):
    anchors, links = set(), []
    fence = ""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = FENCE.match(line)
        if fence:
            if match and match[1].startswith(fence) and not match[2].strip():
                fence = ""
            continue
        if match:
            fence = match[1]
            continue
        title = re.match(r"^ {0,3}#{1,6}[ \t]+(.+)", line)
        if title:
            heading(title[1], anchors)
        for link in LINK.finditer(CODE.sub("", line)):
            links.append((number, link[3] or link[4], bool(link[1])))
    return anchors, links, bool(fence)


def local_path(root, page, path):
    start = root if path.startswith("/") else page.parent
    target = Path(os.path.normpath(start / path.lstrip("/"))) if path else page
    if not target.is_relative_to(root):
        return None
    current = root
    for part in target.relative_to(root).parts:
        current /= part
        if current.is_symlink():
            return None
    return target


def complete_png(path):
    """Check framing and chunk CRCs, not pixel content. Never decompress image data."""
    with path.open("rb") as stream:
        if stream.read(8) != b"\x89PNG\r\n\x1a\n":
            return False
        first, has_data = True, False
        while True:
            header = stream.read(8)
            if len(header) != 8:
                return False
            size, tag = int.from_bytes(header[:4], "big"), header[4:]
            if first != (tag == b"IHDR") or (first and size != 13) or size >= 1 << 31:
                return False
            first = False
            if tag == b"IDAT" and size:
                has_data = True
            crc, left = zlib.crc32(tag), size
            while left:
                block = stream.read(min(left, 65536))
                if not block:
                    return False
                crc = zlib.crc32(block, crc)
                left -= len(block)
            if stream.read(4) != crc.to_bytes(4, "big"):
                return False
            if tag == b"IEND":
                return size == 0 and has_data and not stream.read(1)


def validate_target(target, fragment, image, pages):
    if target is None or not (target.is_file() or target.is_dir()):
        return "missing, linked or out-of-tree target"
    if image and (not target.is_file() or not target.stat().st_size):
        return "invalid image target"
    if target.suffix.lower() == ".png" and (not target.is_file() or not complete_png(target)):
        return "invalid or truncated PNG"
    if target.suffix.lower() == ".webp":
        if not target.is_file():
            return "invalid screenshot"
        with target.open("rb") as stream:
            header = stream.read(12)
        if (header[:4] != b"RIFF" or header[8:] != b"WEBP"
                or int.from_bytes(header[4:8], "little") + 8 != target.stat().st_size):
            return "invalid or truncated WebP"
    if fragment and target.suffix.lower() == ".md":
        if target not in pages or fragment not in pages[target][0]:
            return "unknown heading"
    return None


def scan(root):
    pages, errors, local = {}, [], 0
    for directory, folders, files in os.walk(root):
        here = Path(directory)
        folders[:] = [f for f in folders if not f.startswith(".") and f not in {"dist", "vendor", "node_modules"}
                      and (here != root or f in {"cmd", "docs", "internal", "packaging"})]
        for filename in sorted(files):
            path = here / filename
            if path.suffix.lower() != ".md":
                continue
            if path.is_symlink() or not path.is_file():
                errors.append(f"{path.relative_to(root)}: expected a regular Markdown file")
                continue
            pages[path] = read_page(path)

    for page, (_, links, unclosed) in sorted(pages.items()):
        if unclosed:
            errors.append(f"{page.relative_to(root)}: unclosed code fence")
        for line, href, image in links:
            try:
                parts = urlsplit(href)
            except ValueError:
                errors.append(f"{page.relative_to(root)}:{line}: malformed link")
                continue
            if parts.scheme in {"https", "http", "mailto"}:
                continue  # Never fetch an external URL.
            local += 1
            target = None if parts.netloc or parts.scheme else local_path(root, page, unquote(parts.path))
            reason = validate_target(target, unquote(parts.fragment), image, pages)
            if reason:
                errors.append(f"{page.relative_to(root)}:{line}: {reason}")
    if root / "README.md" not in pages:
        errors.append("missing root README.md")
    return len(pages), local, errors


if __name__ == "__main__":
    count, links, errors = scan(ROOT)
    for error in errors:
        print(error, file=sys.stderr)
    print(f"{count} Markdown files; {links} local links; {len(errors)} errors (offline)")
    sys.exit(bool(errors))
