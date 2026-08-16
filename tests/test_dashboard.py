from pathlib import Path
from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parents[1] / "src" / "ui" / "app.py"


def _metric_value(at, label):
    for m in at.metric:
        if m.label == label:
            return m.value
    raise AssertionError(f"No metric found: {label}. Available: {[m.label for m in at.metric]}")


def test_dashboard_loads_with_no_exceptions():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert not at.exception


def test_home_page_has_identity_selectors():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert not at.exception
    assert len(at.selectbox) >= 2


def _load_simulation_page(identity="sp-automation-deploy-prod"):
    at = AppTest.from_file(str(APP_PATH))
    at.query_params["page"] = "simulation"
    at.run()
    if identity != "sp-automation-deploy-prod":
        at.selectbox[0].set_value(identity).run()
    return at


def test_selecting_sp_reporting_svc_shows_correct_blast_radius():
    at = _load_simulation_page("sp-reporting-svc")
    assert not at.exception
    assert _metric_value(at, "Current Risk Score") == "35.2"
    assert _metric_value(at, "Blast Radius (today)") == "24 nodes"


def test_permission_revocation_button_produces_correct_projected_score():
    at = _load_simulation_page("sp-reporting-svc")
    edge_ms = next(m for m in at.multiselect if m.label == "Edges to revoke")
    cc_edges = [o for o in edge_ms.options if "CredentialControl" in o]
    edge_ms.set_value(cc_edges).run()
    btn = next(b for b in at.button if b.label == "Run Permission Revocation Simulation")
    btn.click().run()
    assert not at.exception
    assert _metric_value(at, "Blast radius after") == "1 nodes"
    assert _metric_value(at, "Nodes eliminated") == "23"


def test_credential_rotation_button_zeroes_hygiene_penalty():
    at = _load_simulation_page("sp-reporting-svc")
    btn = next(b for b in at.button if b.label == "Run Credential Rotation Simulation")
    btn.click().run()
    assert not at.exception
    assert _metric_value(at, "Hygiene penalty before") == "40.0"
    assert _metric_value(at, "Hygiene penalty after") == "0.0"


def test_attack_graph_page_loads_with_only_hierarchical_layout():
    # Force-directed was intentionally removed -- Hierarchical is now the
    # only layout mode, so there's nothing left to "toggle." This confirms
    # the Attack Graph page still renders cleanly on its own, and locks in
    # the removal by asserting the old "Layout" radio doesn't silently
    # reappear.
    at = AppTest.from_file(str(APP_PATH))
    at.query_params["page"] = "graph"
    at.run()
    assert not at.exception
    assert not any(r.label == "Layout" for r in at.radio)