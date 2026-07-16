"""
tests/test_dashboard.py

Phase 8 (extension): automated tests for the Streamlit dashboard itself
(src/ui/app.py), using Streamlit's official AppTest framework. This is
the missing piece test_scoring.py and test_simulation.py don't cover --
those validate the ENGINE; this validates that app.py wires the engine
into the UI correctly: that selecting an identity, clicking a button,
and reading a metric on screen actually produces the right number.

AppTest runs the real app.py script headlessly (no browser needed) and
lets us interact with widgets exactly as a user would.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"


def _metric_value(at, label):
    for m in at.metric:
        if m.label == label:
            return m.value
    raise AssertionError(f"No metric found with label '{label}'")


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


def test_selecting_sp_reporting_svc_shows_correct_blast_radius():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    at.sidebar.selectbox[0].set_value("sp-reporting-svc").run()

    assert _metric_value(at, "Current Risk Score") == "35.2"
    assert _metric_value(at, "Blast Radius (today)") == "24 nodes"


def test_permission_revocation_button_produces_correct_projected_score():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    at.sidebar.selectbox[0].set_value("sp-reporting-svc").run()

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
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    at.sidebar.selectbox[0].set_value("sp-reporting-svc").run()

    rotate_button = next(b for b in at.button if b.label == "Run Credential Rotation Simulation")
    rotate_button.click().run()

    assert not at.exception
    assert _metric_value(at, "Hygiene penalty before") == "40.0"
    assert _metric_value(at, "Hygiene penalty after") == "0.0"


def test_attack_graph_layout_toggle_switches_without_exception():
    at = AppTest.from_file(str(APP_PATH))
    at.run()

    layout_radio = next(r for r in at.radio if r.label == "Layout")
    assert layout_radio.options == ["Force-directed", "Hierarchical tree"]

    layout_radio.set_value("Hierarchical tree").run()
    assert not at.exception

    layout_radio.set_value("Force-directed").run()
    assert not at.exception
