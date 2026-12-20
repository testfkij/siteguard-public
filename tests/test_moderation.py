"""Moderation verdicts and redaction."""

from siteguard.config import Config
from siteguard.moderation import Moderator


def test_blocked_keyword_and_domain(config):
    moderator = Moderator(config)
    result = moderator.review("Cheap CASINO deals at http://bit.ly/abc")
    assert result.verdict == "block"
    assert any("casino" in reason for reason in result.reasons)
    assert any("bit.ly" in reason for reason in result.reasons)


def test_personal_data_is_flagged_and_redacted(config):
    result = Moderator(config).review("Write to jane@example.com or call +14155552671")
    assert result.verdict == "flag"
    assert "[email]" in result.redacted
    assert "jane@example.com" not in result.redacted
    assert "[phone]" in result.redacted


def test_clean_text_is_allowed(config):
    result = Moderator(config).review("Hello, this is a normal page.")
    assert result.verdict == "allow"
    assert result.reasons == []
