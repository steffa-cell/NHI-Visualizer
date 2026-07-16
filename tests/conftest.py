"""
tests/conftest.py

Phase 8: shared pytest fixtures for test_scoring.py and test_simulation.py.

Adds src/engine to sys.path (mirroring the same fix applied to app.py in
Phase 6) so the flat sibling imports inside graph_builder.py / risk_scorer.py
/ simulator.py resolve correctly when pytest collects tests from the
project root rather than from inside src/engine itself.

All fixtures here build the REAL attack graph from the actual Phase 2
mock cache files on disk -- not synthetic stand-ins -- so every test in
this suite doubles as a regression test against values already
independently verified earlier in this project.
"""

import sys
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parents[1]
ENGINE_DIR = BASE_DIR / "src" / "engine"

if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from graph_builder import load_json_cache, build_graph, GRAPH_CACHE_PATH, ARM_CACHE_PATH  # noqa: E402
from risk_scorer import RiskScorer, WEIGHTS_CONFIG_PATH, load_json  # noqa: E402


@pytest.fixture(scope="session")
def compiled_graph():
    """Build the attack graph directly from the Phase 2 mock caches on
    disk, exactly as graph_builder.py does. Session-scoped because it's
    read-only and rebuilding it for every test would be wasteful."""
    graph_cache = load_json_cache(GRAPH_CACHE_PATH)
    arm_cache = load_json_cache(ARM_CACHE_PATH)
    return build_graph(graph_cache, arm_cache)


@pytest.fixture(scope="session")
def weights_config():
    return load_json(WEIGHTS_CONFIG_PATH)


@pytest.fixture(scope="session")
def scores_manifest(compiled_graph, weights_config):
    scorer = RiskScorer(weights_config)
    return scorer.execute_scoring_pipeline(compiled_graph)
