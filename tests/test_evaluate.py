"""Unit tests for ScamShield evaluation freeze & cleanliness guards (Step 10)."""

from unittest.mock import patch

import pytest

from src.evaluate import assert_git_clean, run_frozen_evaluation, wilson_interval


def test_refuses_to_run_when_git_has_uncommitted_changes():
    with patch("src.evaluate.subprocess.check_output", return_value=" M src/risk_engine.py\n"):
        with pytest.raises(RuntimeError, match="uncommitted git changes"):
            assert_git_clean()

    with patch("src.evaluate.subprocess.check_output", return_value="?? data/temp.csv\n"):
        with pytest.raises(RuntimeError, match="uncommitted git changes"):
            run_frozen_evaluation()


def test_allows_run_when_git_working_tree_is_clean():
    with patch("src.evaluate.subprocess.check_output", return_value=""):
        assert_git_clean()


def test_wilson_interval_zero_fp_upper_bound():
    low, high = wilson_interval(0, 20)
    assert low == 0.0
    assert 0.15 < high < 0.18  # 95% Wilson upper bound for 0/20 is ~0.1611
