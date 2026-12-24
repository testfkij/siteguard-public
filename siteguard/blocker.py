"""Automatic script blocker and static-site HTML sanitiser."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable

from .config import Config

DROPPED_TAGS = {
    "script", "iframe", "object", "embed", "applet", "base",
    "form", "svg", "math", "template", "portal", "style",
    "noscript", "frame", "frameset", "marquee",
}
VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}
ALLOWED_LINK_RELS = {"stylesheet", "icon"}
EVENT_ATTR = re.compile(r"^on[a-z]+$", re.IGNORECASE)
DANGEROUS_URI = re.compile(r"^\s*(javascript|vbscript|data):", re.IGNORECASE)
EXTERNAL_URI = re.compile(r"^\s*(?:[a-z][a-z0-9+.-]*:)?//", re.IGNORECASE)
CODE_PATTERNS = (
    re.compile(r"\beval\s*\(", re.IGNORECASE),
    re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"\.innerHTML\s*=", re.IGNORECASE),
    re.compile(r"insertAdjacentHTML\s*\(", re.IGNORECASE),
    re.compile(r"createElement\s*\(\s*['\"]script['\"]\s*\)", re.IGNORECASE),
    re.compile(r"@import\b", re.IGNORECASE),
)


@dataclass
class ScanResult:
    html: str
    findings: list[str] = field(default_factory=list)


class _Sanitiser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.findings: list[str] = []
        self.skip_depth = 0

    def _render_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> str:
        rendered: list[str] = []
        for key, value in attrs:
            if not key or EVENT_ATTR.match(key):
                self.findings.append(f"removed {key} attribute on <{tag}>")
                continue
            if key in ("srcdoc", "style", "formaction") or key.lower() == "http-equiv":
                self.findings.append(f"removed {key} attribute on <{tag}>")
                continue
            if value is None:
                rendered.append(key)
                continue
            image_data = (
                value[:11].lower() == "data:image/"
                and ((tag == "img" and key == "src") or (tag == "link" and key == "href"))
            )
            if DANGEROUS_URI.match(value) and not image_data:
                self.findings.append(f"removed unsafe {key} URL on <{tag}>")
                continue
            rendered.append(f'{key}="{escape(value, quote=True)}"')
        return (" " + " ".join(rendered)) if rendered else ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.skip_depth:
            if tag not in VOID_TAGS:
                self.skip_depth += 1
            return
        if tag in DROPPED_TAGS:
            self.findings.append(f"removed <{tag}> element")
            if tag not in VOID_TAGS:
                self.skip_depth = 1
            return
        if tag == "link":
            attributes = dict(attrs)
            rel = str(attributes.get("rel", "")).lower()
            href = str(attributes.get("href", ""))
            icon_data = rel == "icon" and href[:11].lower() == "data:image/"
            if rel not in ALLOWED_LINK_RELS or (
                not icon_data and (not href or EXTERNAL_URI.match(href) or DANGEROUS_URI.match(href))
            ):
                self.findings.append("removed external or unsafe <link> element")
                return
        suffix = " /" if tag in VOID_TAGS else ""
        self.parts.append(f"<{tag}{self._render_attrs(tag, attrs)}{suffix}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if self.skip_depth:
            self.skip_depth -= 1
            return
        if tag in DROPPED_TAGS or tag in VOID_TAGS:
            return
        self.parts.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if not self.skip_depth:
            self.parts.append(escape(data, quote=False))

    def handle_comment(self, data: str) -> None:
        # Comments cannot execute in modern browsers; drop them silently.
        return

    def handle_decl(self, decl: str) -> None:
        if decl.lower().startswith("doctype"):
            self.parts.append(f"<!{decl}>")
        else:
            self.findings.append("removed HTML declaration")


def sanitize(html_text: str) -> ScanResult:
    parser = _Sanitiser()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception as exc:  # malformed markup must never take the server down
        return ScanResult(escape(html_text, quote=False), [f"sanitiser recovery: {exc}"])
    return ScanResult("".join(parser.parts), parser.findings)


def scan_code(text: str) -> list[str]:
    return sorted({pattern.pattern for pattern in CODE_PATTERNS if pattern.search(text)})


def audit_site(site_dir: str | Path, config: Config) -> list[dict]:
    """Walk a site workspace and report anything the blocker would act on."""
    root = Path(site_dir)
    if not root.is_dir():
        return []
    scan_extensions = {".html", ".htm", ".js", ".mjs"}
    allowed = {item.lower() for item in config.allowed_extensions}
    report: list[dict] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        suffix = path.suffix.lower()
        if suffix not in scan_extensions and suffix not in allowed:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        findings: list[str] = []
        if suffix in (".html", ".htm"):
            findings.extend(sanitize(text).findings)
        elif suffix in (".js", ".mjs"):
            findings.extend(f"code pattern: {item}" for item in scan_code(text))
        if findings:
            report.append({"path": str(path.relative_to(root)), "findings": findings})
    return report


def iter_findings(report: Iterable[dict]) -> int:
    return sum(len(item["findings"]) for item in report)
