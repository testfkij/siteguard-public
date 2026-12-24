"""Rule-based content moderation with a review queue."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import Config

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE = re.compile(r"(?:\+?\d[\d\s().-]{7,}\d)")
URL_HOST = re.compile(r"https?://([^\s/?#]+)", re.IGNORECASE)
REPEATED = re.compile(r"(.)\1{9,}")


@dataclass
class Review:
    verdict: str  # allow | flag | block
    reasons: list[str] = field(default_factory=list)
    redacted: str = ""


class Moderator:
    def __init__(self, config: Config):
        self.keywords = [str(item).lower() for item in config.blocked_keywords if item]
        self.domains = [str(item).lower().lstrip(".") for item in config.blocked_domains if item]
        self.max_chars = int(config.moderation_max_chars)
        self.patterns: list[re.Pattern[str]] = []
        for raw in config.blocked_patterns:
            try:
                self.patterns.append(re.compile(str(raw), re.IGNORECASE))
            except re.error:
                # Invalid patterns are ignored; validate_config reports them.
                continue

    def review(self, text: str) -> Review:
        reasons: list[str] = []
        verdict = "allow"
        if not isinstance(text, str):
            return Review("block", ["content must be text"], "")

        if len(text) > self.max_chars:
            reasons.append(f"content exceeds {self.max_chars} characters")
            verdict = "flag"

        lowered = text.lower()
        for word in self.keywords:
            if word in lowered:
                reasons.append(f"blocked keyword: {word}")
                verdict = "block"

        hosts = URL_HOST.findall(text)
        if len(hosts) > 10:
            reasons.append("excessive number of links")
            if verdict == "allow":
                verdict = "flag"
        for raw_host in hosts:
            host = raw_host.lower().split("@")[-1].split(":")[0].rstrip(".,")
            for blocked in self.domains:
                if host == blocked or host.endswith("." + blocked):
                    reasons.append(f"blocked link domain: {blocked}")
                    verdict = "block"

        for pattern in self.patterns:
            if pattern.search(text):
                reasons.append(f"blocked pattern: {pattern.pattern}")
                verdict = "block"

        redacted = EMAIL.sub("[email]", text)
        if EMAIL.search(text):
            reasons.append("email address redacted")
            if verdict == "allow":
                verdict = "flag"
        if PHONE.search(redacted):
            redacted = PHONE.sub("[phone]", redacted)
            reasons.append("phone number redacted")
            if verdict == "allow":
                verdict = "flag"
        if REPEATED.search(text):
            reasons.append("repeated-character spam")
            if verdict == "allow":
                verdict = "flag"

        return Review(verdict, reasons, redacted)
