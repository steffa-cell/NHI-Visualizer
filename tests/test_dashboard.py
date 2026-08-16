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


# ---------------------------------------------------------------------------
# Phase 4b-1: Phase 1's node-click -> identity-selection sync
# ---------------------------------------------------------------------------
#
# A real click on the vis.js canvas is a frontend/JS event that AppTest has
# no way to simulate -- there's no headless browser here, just a Python
# script re-run. What CAN be tested directly is the actual code that
# consumes a click: app.py stashes the clicked node's id under
# st.session_state["pending_selected_sp"] and reruns; a block at the very
# top of the script (before any selectbox is instantiated) consumes that
# key and applies it to home_identity/graph_identity/sim_identity. These
# tests set "pending_selected_sp" directly -- exactly what the click
# handler itself does -- and verify that consuming logic end to end.

def test_pending_click_syncs_all_three_identity_selectors():
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert not at.exception

    # Simulate what clicking the sp-reporting-svc node on any canvas would
    # stash in session state.
    at.session_state["pending_selected_sp"] = "sp-id-08"
    at.run()
    assert not at.exception

    assert at.session_state["home_identity"] == "sp-reporting-svc"
    assert at.session_state["graph_identity"] == "sp-reporting-svc"
    assert at.session_state["sim_identity"] == "sp-reporting-svc"
    # The pending flag must be consumed (popped), not left lying around --
    # otherwise it would keep re-applying on every subsequent rerun.
    assert "pending_selected_sp" not in at.session_state


def test_pending_click_with_unknown_node_id_is_a_safe_no_op():
    # If pending_selected_sp ever contains something that isn't a known
    # service_principal (e.g. a resource node id, or stale/corrupted
    # state), the sync block should silently do nothing rather than
    # crash or corrupt the identity selectboxes.
    at = AppTest.from_file(str(APP_PATH))
    at.run()
    assert not at.exception
    default_home_identity = at.session_state["home_identity"]

    at.session_state["pending_selected_sp"] = "entra-id-tenant-root"  # a resource, not an SP
    at.run()
    assert not at.exception
    assert at.session_state["home_identity"] == default_home_identity


def test_pending_click_sync_works_across_multiple_selections():
    # Confirms the mechanism is reusable click after click, not a
    # one-shot sync that only works the first time.
    at = AppTest.from_file(str(APP_PATH))
    at.run()

    at.session_state["pending_selected_sp"] = "sp-id-08"
    at.run()
    assert at.session_state["home_identity"] == "sp-reporting-svc"

    at.session_state["pending_selected_sp"] = "sp-id-20"
    at.run()
    assert not at.exception
    assert at.session_state["home_identity"] == "sp-unused-service-principal"
    assert at.session_state["graph_identity"] == "sp-unused-service-principal"
    assert at.session_state["sim_identity"] == "sp-unused-service-principal"