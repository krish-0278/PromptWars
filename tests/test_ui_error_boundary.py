"""UI error boundary test for ScamShield (Step 11 follow-up)."""

from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")


def test_ui_error_boundary_shows_caution_and_never_safe_on_exception():
    at = AppTest.from_file(APP_PATH, default_timeout=15).run()
    at.selectbox("demo_selector").select("1. Fake BESCOM Electricity Bill Link").run()
    with patch("src.risk_engine.score_risk", side_effect=RuntimeError("simulated crash")):
        at.button[0].click().run()

    assert not at.exception
    error_texts = [e.value for e in at.error]
    assert any("Couldn't analyze this. Treat it with caution" in msg for msg in error_texts)
    rendered_md = "\n".join(m.value for m in at.markdown)
    assert "Safe" not in rendered_md
    assert "Risk Score:" not in rendered_md
