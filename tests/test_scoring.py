"""
tests/test_scoring.py

Phase 8: automated tests for risk_scorer.py's mathematical formula.

These tests run against the REAL Phase 2 mock dataset (not synthetic
stand-ins), so they double as regression tests: if any of these numbers
ever change after a future edit, that's either an intentional formula
change (update the assertion) or a real bug (the assertion just caught
it). Every expected value below has already been independently verified
multiple times earlier in this project: by manual calculation, by the
risk_scorer.py CLI run, and by the live Streamlit dashboard's CSV export.
"""

import math
from datetime import datetime, timedelta, timezone

import pytest

from risk_scorer import RiskScorer


# ---------------------------------------------------------------------------
# Unit tests: individual formula components in isolation
# ---------------------------------------------------------------------------

class TestPrivilegeWeight:
    def test_known_role_returns_matrix_value(self, weights_config):
        scorer = RiskScorer(weights_config)
        assert scorer.calculate_privilege_weight(["Reader"]) == 2.0
        assert scorer.calculate_privilege_weight(["Global Administrator"]) == 10.0

    def test_unlisted_permission_falls_back_to_base(self, weights_config):
        scorer = RiskScorer(weights_config)
        # Application.ReadWrite.All is a Graph permission, not in the
        # ARM-role privilegeWeightMatrix -- must not KeyError or be
        # silently dropped.
        assert scorer.calculate_privilege_weight(["Application.ReadWrite.All"]) == 1.0

    def test_multiple_permissions_returns_the_maximum(self, weights_config):
        scorer = RiskScorer(weights_config)
        # sp-id-08's real permission set: Reader (2.0) + an unlisted Graph
        # grant (1.0 base) -- must return the higher of the two, not the
        # last one evaluated or the sum.
        assert scorer.calculate_privilege_weight(["Reader", "Application.ReadWrite.All"]) == 2.0

    def test_empty_permissions_returns_base_weight(self, weights_config):
        scorer = RiskScorer(weights_config)
        assert scorer.calculate_privilege_weight([]) == 1.0


class TestHygienePenalty:
    def test_no_credentials_means_zero_penalty(self, weights_config):
        scorer = RiskScorer(weights_config)
        assert scorer.calculate_hygiene_penalty({"password_credentials": []}) == 0.0

    def test_fresh_credential_gets_under_90_day_penalty(self, weights_config):
        scorer = RiskScorer(weights_config)
        fresh_start = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        far_future_end = (datetime.now(timezone.utc) + timedelta(days=300)).strftime("%Y-%m-%dT%H:%M:%SZ")
        creds = {"password_credentials": [{"start_datetime": fresh_start, "end_datetime": far_future_end}]}
        assert scorer.calculate_hygiene_penalty(creds) == 15.0

    def test_stale_credential_gets_over_90_day_penalty(self, weights_config):
        scorer = RiskScorer(weights_config)
        stale_start = (datetime.now(timezone.utc) - timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        far_future_end = (datetime.now(timezone.utc) + timedelta(days=100)).strftime("%Y-%m-%dT%H:%M:%SZ")
        creds = {"password_credentials": [{"start_datetime": stale_start, "end_datetime": far_future_end}]}
        assert scorer.calculate_hygiene_penalty(creds) == 40.0

    def test_expired_credential_stacks_both_penalties(self, weights_config):
        scorer = RiskScorer(weights_config)
        old_start = (datetime.now(timezone.utc) - timedelta(days=500)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past_end = (datetime.now(timezone.utc) - timedelta(days=100)).strftime("%Y-%m-%dT%H:%M:%SZ")
        creds = {"password_credentials": [{"start_datetime": old_start, "end_datetime": past_end}]}
        # ageOver90Days (40) + expiredStatus (50) = 90, matching sp-id-11's
        # real result from Phase 4.
        assert scorer.calculate_hygiene_penalty(creds) == 90.0

    def test_timezone_aware_parsing_does_not_crash_on_z_suffix(self, weights_config):
        """Regression test for the exact bug fixed during Phase 3/4: a
        'Z'-suffixed ISO timestamp must parse into a timezone-AWARE
        datetime, not raise TypeError when compared against
        datetime.now(timezone.utc)."""
        scorer = RiskScorer(weights_config)
        creds = {"password_credentials": [{
            "start_datetime": "2026-01-15T00:00:00Z",
            "end_datetime": "2027-01-15T00:00:00Z",
        }]}
        scorer.calculate_hygiene_penalty(creds)  # must not raise


# ---------------------------------------------------------------------------
# Regression tests: full composite formula against the real Phase 4 dataset
# ---------------------------------------------------------------------------

class TestCompositeScoreRegression:
    """Every value here was independently verified earlier in this
    project: by hand calculation, by the risk_scorer.py CLI, and by the
    live Streamlit dashboard's CSV export (Phase 6 verification
    screenshots)."""

    @pytest.mark.parametrize("node_id,expected_score,expected_tier", [
        ("sp-id-11", 46.81, "Medium"),   # sp-decommissioned-app: expired + stale
        ("sp-id-08", 35.20, "Medium"),   # sp-reporting-svc: the lateral-movement pivot
        ("sp-id-18", 40.82, "Medium"),   # sp-orphaned-legacy-app: Global Admin, no creds
        ("sp-id-20", 8.81, "Low"),       # sp-unused-service-principal: lowest score
    ])
    def test_known_identity_scores_exactly(self, scores_manifest, node_id, expected_score, expected_tier):
        result = scores_manifest[node_id]
        assert math.isclose(result["score"], expected_score, abs_tol=0.01)
        assert result["tier"] == expected_tier

    def test_every_score_is_within_bounds(self, scores_manifest):
        for node_id, result in scores_manifest.items():
            assert 0.0 <= result["score"] <= 100.0, f"{node_id} score out of bounds: {result['score']}"

    def test_all_twenty_identities_are_scored(self, scores_manifest):
        assert len(scores_manifest) == 20

    def test_tier_classification_matches_score_thresholds(self, scores_manifest, weights_config):
        tiers = weights_config["riskTiers"]
        for node_id, result in scores_manifest.items():
            score, tier = result["score"], result["tier"]
            if score >= tiers["Critical"]:
                assert tier == "Critical"
            elif score >= tiers["High"]:
                assert tier == "High"
            elif score >= tiers["Medium"]:
                assert tier == "Medium"
            else:
                assert tier == "Low"
