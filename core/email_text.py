"""Plain-text version of an HTML email."""

import re
from html import unescape

from django.utils.html import strip_tags

_INVISIBLE = re.compile(r"<(style|script|head|title)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_LINK = re.compile(
    r"<a\b[^>]*?\bhref\s*=\s*([\"'])(?P<url>.*?)\1[^>]*>(?P<label>.*?)</a\s*>",
    re.IGNORECASE | re.DOTALL,
)


def _link_with_url(match) -> str:
    """Keep the address of a button: without it a text-only reader has no link."""
    url, label = match["url"], strip_tags(match["label"]).strip()
    if not url.lower().startswith(("http://", "https://")) or url in label:
        return match["label"]
    return f"{label}: {url}"


def html_to_text(html: str) -> str:
    """``strip_tags`` alone leaves the stylesheet and entities such as ``&amp;``."""
    text = _LINK.sub(_link_with_url, _INVISIBLE.sub("", html))
    lines = (line.strip() for line in unescape(strip_tags(text)).splitlines())
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
