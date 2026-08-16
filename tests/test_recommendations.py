import sys
from pathlib import Path
import pytest
import networkx as nx
from streamlit.testing.v1 import AppTest

# Ensure engine path is in sys.path
BASE_DIR = Path(__file__).resolve().parents[1]
ENGINE_DIR = BASE_DIR / "src" / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from graph_builder import _add_or_merge_edge

APP_PATH = BASE_DIR / "src" / "ui" / "app.py"


def test_add_or_merge_edge_aggregates_attributes():
    g = nx.DiGraph()
    g.add_node("SP_A")
    g.add_node("KV_B")
    
    # 1. Add first relationship
    _add_or_merge_edge(
        g,
        "SP_A",
        "KV_B",
        relationship="RoleAssignment",
        role="Reader"
    )
    assert g.has_edge("SP_A", "KV_B")
    assert g["SP_A"]["KV_B"]["relationship"] == "RoleAssignment"
    assert g["SP_A"]["KV_B"]["role"] == "Reader"
    
    # 2. Merge second relationship (parallel edge)
    _add_or_merge_edge(
        g,
        "SP_A",
        "KV_B",
        relationship="AccessPolicy",
        secrets_permissions=["get", "list"]
    )
    # Check that relationship is concatenated and attributes are merged
    assert g["SP_A"]["KV_B"]["relationship"] == "RoleAssignment & AccessPolicy"
    assert g["SP_A"]["KV_B"]["role"] == "Reader"
    assert g["SP_A"]["KV_B"]["secrets_permissions"] == ["get", "list"]
    
    # 3. Merge duplicate relationship with new role value
    _add_or_merge_edge(
        g,
        "SP_A",
        "KV_B",
        relationship="RoleAssignment",
        role="Contributor"
    )
    # Role values should concatenate
    assert g["SP_A"]["KV_B"]["role"] == "Reader, Contributor"


def test_recommendation_system_loads_on_simulation_page():
    at = AppTest.from_file(str(APP_PATH))
    at.query_params["page"] = "simulation"
    at.run()
    assert not at.exception
    
    # Select sp-reporting-svc (the high-impact lateral movement pivot):
    # recommend_remediation() (Phase 4a-1/4a-2) should identify its
    # CredentialControl grant (Application.ReadWrite.All) as the
    # highest-impact thing to revoke, matching the known baseline from
    # simulation_report.json (92.0% blast-radius reduction).
    at.selectbox[0].set_value("sp-reporting-svc").run()
    assert not at.exception
    
    # Check that the info box contains the recommended remediation for sp-reporting-svc
    info_boxes = [info.value for info in at.info]
    assert len(info_boxes) > 0
    rec_text = info_boxes[0]
    assert "Recommended Remediation" in rec_text
    assert "CredentialControl" in rec_text
    assert "92.0%" in rec_text