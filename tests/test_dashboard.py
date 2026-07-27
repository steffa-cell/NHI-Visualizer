"""
tests/test_dashboard.py

Phase 8 (updated for navbar redesign): automated tests for the
Streamlit dashboard (src/ui/app.py).

The navbar redesign moved the identity selector from the sidebar into
each individual page (Attack Graph / Simulation), and replaced the
tab bar with query-param routing. These tests are updated to match
that new structure while verifying the same functional behaviour.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"


def _metric_value(at, label):
    for m in at.metric:
        if m.label == label:
            return m.value
    raise AssertionError(f"No metric found with label '{label}'")


# ---------------------------------------------------------------------------
# Home page tests (default page = home, no query param needed)
# ---------------------------------------------------------------------------

def test_dashboard_loads_with_no_exceptions():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert not at.exception


def test_kpi_row_matches_known_baseline():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert _metric_value(at, "Total Identities") == "20"
    assert _metric_value(at, "Average Risk Score") == "31.52"
    assert _metric_value(at, "Medium") == "8"
    assert _metric_value(at, "Low") == "12"


# ---------------------------------------------------------------------------
# Simulation page tests (query param: page=simulation)
# ---------------------------------------------------------------------------

def _load_simulation_page():
    """Load the app on the simulation page where the identity selector
    and what-if buttons live."""
    at = AppTest.from_file(str(APP_PATH))
    at.query_params["page"] = "simulation"
    at.run()
    return at


def test_selecting_sp_reporting_svc_shows_correct_blast_radius():
    at = _load_simulation_page()
    # Identity selector is the first selectbox on this page (not sidebar)
    at.selectbox[0].set_value("sp-reporting-svc").run()
    assert not at.exception
    assert _metric_value(at, "Current Risk Score") == "35.2"
    assert _metric_value(at, "Blast Radius (today)") == "24 nodes"


def test_permission_revocation_button_produces_correct_projected_score():
    at = _load_simulation_page()
    at.selectbox[0].set_value("sp-reporting-svc").run()

    edge_multiselect = next(m for m in at.multiselect if m.label == "Edges to revoke")
    credential_control_edges = [o for o in edge_multiselect.options if "CredentialControl" in o]
    edge_multiselect.set_value(credential_control_edges).run()

    revoke_button = next(b for b in at.button if b.label == "Run Permission Revocation Simulation")
    revoke_button.click().run()

    assert not at.exception
    assert _metric_value(at, "Blast radius after") == "1 nodes"
    assert _metric_value(at, "Nodes eliminated") == "23"
    assert _metric_value(at, "sp-reporting-svc's projected risk score") == "16.8"


def test_credential_rotation_button_zeroes_hygiene_penalty():
    at = _load_simulation_page()
    at.selectbox[0].set_value("sp-reporting-svc").run()

    rotate_button = next(b for b in at.button if b.label == "Run Credential Rotation Simulation")
    rotate_button.click().run()

    assert not at.exception
    assert _metric_value(at, "Hygiene penalty before") == "40.0"
    assert _metric_value(at, "Hygiene penalty after") == "0.0"


# ---------------------------------------------------------------------------
# Attack Graph page tests (query param: page=graph)
# ---------------------------------------------------------------------------

def test_attack_graph_layout_toggle_switches_without_exception():
    at = AppTest.from_file(str(APP_PATH))
    at.query_params["page"] = "graph"
    at.run()
    assert not at.exception

    layout_radio = next(r for r in at.radio if r.label == "Layout")
    assert layout_radio.options == ["Force-directed", "Hierarchical tree"]

    layout_radio.set_value("Hierarchical tree").run()
    assert not at.exception

    layout_radio.set_value("Force-directed").run()
    assert not at.exception
