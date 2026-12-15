"""Neutralising text that came out of Odoo before a model reads it.

Odoo records are written by customers, vendors, e-mail senders and web forms, so
EVERY free-text value is attacker-influenced. This module reduces, but cannot
eliminate, prompt-injection risk. The hard guarantees live elsewhere (no
unlink, field/model allowlists, human approval for writes, least-privilege Odoo
user). What this module does:

* strips invisible / smuggling characters (zero-width, bidi overrides, Unicode
  "tag" characters used for ASCII smuggling, C0/C1 controls),
* converts HTML to plain text and drops visually hidden content (display:none,
  visibility:hidden, font-size:0, ``hidden``), where e-mail injections hide,
* length-caps everything,
* fences free text in an unforgeable envelope so it is data, not instructions.
"""

from __future__ import annotations

import html
import re
import unicodedata
from html.parser import HTMLParser

# U+200B..U+200F zero-width/direction, U+202A..U+202E bidi embeddings/overrides,
# U+2060..U+2064 word joiner etc, U+2066..U+2069 isolates, U+FEFF BOM/ZWNBSP,
# U+E0000..U+E007F Unicode tag characters (ASCII smuggling), U+00AD soft hyphen.
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­\U000e0000-\U000e007f]")
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_MULTI_BLANK = re.compile(r"\n{3,}")
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:;|$)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|"
    r"max-height\s*:\s*0|height\s*:\s*0(?:px)?\s*;?\s*overflow\s*:\s*hidden",
    re.I,
)
_BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table", "ul", "ol"}
_VOID = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}


def strip_invisible(text: str) -> str:
    text = unicodedata.normalize("NFC", text)
    text = _INVISIBLE.sub("", text)
    return _CONTROL.sub("", text)


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden_depth = 0
        self._stack: list[tuple[str, bool]] = []  # (tag, opened_hidden)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _VOID:
            if tag == "br":
                self.parts.append("\n")
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        hidden = (
            tag in {"script", "style", "head", "template", "noscript"}
            or "hidden" in a
            or a.get("aria-hidden", "").lower() == "true"
            or bool(_HIDDEN_STYLE.search(a.get("style", "")))
        )
        self._stack.append((tag, hidden))
        if hidden:
            self._hidden_depth += 1
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        # pop to the matching open tag (tolerant of sloppy mail HTML)
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                for _t, was_hidden in self._stack[i:]:
                    if was_hidden:
                        self._hidden_depth -= 1
                del self._stack[i:]
                break
        if tag in _BLOCK and not self._hidden_depth:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)


def html_to_text(value: str) -> str:
    """HTML (as stored in Odoo ``Html`` fields / mail bodies) -> safe plain text."""
    parser = _TextExtractor()
    try:
        parser.feed(value)
        parser.close()
        text = "".join(parser.parts)
    except Exception:  # pathological markup: fall back to a blunt tag strip
        text = re.sub(r"<[^>]*>", " ", value)
    return text


def clean_text(value: object, max_len: int) -> str:
    """Plain text, invisibles removed, whitespace tidied, hard length cap with marker."""
    text = strip_invisible(html.unescape(str(value)) if isinstance(value, str) else str(value))
    text = "\n".join(line.rstrip() for line in text.splitlines())
    text = _MULTI_BLANK.sub("\n\n", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…[truncated]"
    return text


def clean_html_field(value: object, max_len: int) -> str:
    if not isinstance(value, str) or not value:
        return ""
    return clean_text(html_to_text(value), max_len)


def fence(source: str, text: str) -> str:
    """Wrap untrusted free text so it cannot forge the envelope or smuggle markup.

    ``<`` and ``>`` inside the content are neutralised, so the text can never
    contain a closing ``</odoo_data>`` tag. The wrapper is a convention that lets
    the model (and its system prompt) treat everything inside as inert data.
    """
    if not text:
        return ""
    safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<odoo_data source="{source}" trust="untrusted">\n{safe}\n</odoo_data>'


_SECRET_KEY = re.compile(r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|credential)", re.I)


# one unbroken run of 32+ token characters (hex / base64url / our omk_ prefix): looks like a credential, not a search phrase
_CREDENTIAL_SHAPED = re.compile(r"^[A-Za-z0-9_\-+/=.]{32,}$")


def redact_for_audit(value: object, *, max_str: int = 200, depth: int = 0) -> object:
    """Shrink + mask arbitrary tool arguments for the audit log."""
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        return {
            str(k)[:60]: ("***" if _SECRET_KEY.search(str(k)) else redact_for_audit(v, max_str=max_str, depth=depth + 1))
            for k, v in list(value.items())[:40]
        }
    if isinstance(value, (list, tuple)):
        # a domain leaf ["password", "=", <value>]: the field name is a list element, not a dict key, so mask it here
        if len(value) == 3 and isinstance(value[0], str) and _SECRET_KEY.search(value[0]):
            return [value[0][:60], value[1] if isinstance(value[1], str) else "***", "***"]
        items = [redact_for_audit(v, max_str=max_str, depth=depth + 1) for v in list(value)[:25]]
        if len(value) > 25:
            items.append(f"…+{len(value) - 25} more")
        return items
    if isinstance(value, str):
        if _CREDENTIAL_SHAPED.match(value):
            return "***"            # an API key / token pasted into a search term must not be persisted
        return value if len(value) <= max_str else value[:max_str] + f"…[{len(value)} chars]"
    return value
