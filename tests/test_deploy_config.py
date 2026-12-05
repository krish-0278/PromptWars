"""Deployment config tests for ScamShield ALLOW_LIVE_CHECKS & hosted privacy wording."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")


def test_allow_live_checks_false_by_default_hides_toggle_and_shows_hosted_privacy(monkeypatch):
    monkeypatch.delenv("ALLOW_LIVE_CHECKS", raising=False)
    at = AppTest.from_file(APP_PATH, default_timeout=15).run()

    assert not at.exception
    # Toggle must be completely hidden when ALLOW_LIVE_CHECKS is unset/false
    assert len(at.toggle) == 0

    info_texts = "\n".join(i.value for i in at.info)
    assert (
        "Your message is sent to this server, analyzed in memory and not stored. "
        "Live checks are disabled in this public demo."
    ) in info_texts

    caption_texts = "\n".join(c.value for c in at.caption)
    assert "Why live checks are off:" in caption_texts


def test_allow_live_checks_true_shows_toggle_default_off(monkeypatch):
    monkeypatch.setenv("ALLOW_LIVE_CHECKS", "true")
    at = AppTest.from_file(APP_PATH, default_timeout=15).run()

    assert not at.exception
    assert len(at.toggle) == 1
    assert at.toggle[0].value is False
