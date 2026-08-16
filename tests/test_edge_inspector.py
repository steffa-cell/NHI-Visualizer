"""
tests/test_edge_inspector.py

Phase 4b-2: automated tests for Phase 2's "WHY CAN THE ATTACKER MOVE?"
relationship inspector (src/ui/components.py's build_edge_inspector_options()
and render_edge_inspector_panel()).

These run against the REAL Phase 2 mock dataset via the compiled_graph /
scores_manifest fixtures already defined in conftest.py, so most of the
specific values asserted below are regression tests against the real
graph topology -- not synthetic stand-ins. A couple of tests construct a
small synthetic graph instead, specifically to exercise edge cases (label
disambiguation, a missing edge) that don't naturally occur in the real
20-identity dataset.

Neither function under test needs a live Streamlit runtime to run its
actual logic, but render_edge_inspector_panel() does call real
st.markdown()/st.warning(). The `captured_calls` fixture below patches
those specific functions via unittest.mock (Python standard library)
for the duration of each test that needs it, recording what they were
called with instead of rendering anything, then restores the real
functions afterward -- so what's under test is the real
render_edge_inspector_panel() logic and its real string formatting, not
a reimplementation of it, and this works against the actual installed
streamlit package with no custom test-only API required.
"""

import sys
from pathlib import Path
from unittest.mock import patch

import networkx as nx
import pytest

BASE_DIR = Path(__file__).resolve().parents[1]
UI_DIR = BASE_DIR / "src" / "ui"
if str(UI_DIR) not in sys.path:
    sys.path.insert(0, str(UI_DIR))

import components  # noqa: E402


@pytest.fixture
def captured_calls():
    """
    Patches components.py's st.markdown()/st.warning()/st.success()/
    st.info() to record what they were called with instead of actually
    rendering anything, then restores the real functions afterward.
    Uses unittest.mock (Python standard library) rather than a custom
    capture API, so this works against the real streamlit package --
    not just a sandbox stub.
    """
    calls = []

    def _record(call_type):
        def _fn(text, *args, **kwargs):
            calls.append((call_type, text))
        return _fn

    with patch.object(components.st, "markdown", _record("markdown")), \
         patch.object(components.st, "warning", _record("warning")), \
         patch.object(components.st, "success", _record("success")), \
         patch.object(components.st, "info", _record("info")):
        yield calls


# ---------------------------------------------------------------------------
# build_edge_inspector_options() -- pure logic, no streamlit calls at all
# ---------------------------------------------------------------------------

class TestBuildEdgeInspectorOptions:
    def test_every_graph_edge_is_represented_exactly_once(self, compiled_graph):
        options = components.build_edge_inspector_options(compiled_graph)
        assert len(options) == compiled_graph.number_of_edges()
        assert set(options.values()) == set(compiled_graph.edges())

    def test_no_preferred_edges_still_returns_every_edge(self, compiled_graph):
        options = components.build_edge_inspector_options(compiled_graph, preferred_edges=None)
        assert len(options) == compiled_graph.number_of_edges()

    def test_preferred_edge_sorts_first(self, compiled_graph):
        # sp-id-08 -> sp-id-14 is the first hop of the known shortest
        # attack path to the tenant root (see simulation_report.json).
        preferred = {("sp-id-08", "sp-id-14")}
        options = components.build_edge_inspector_options(compiled_graph, preferred_edges=preferred)

        first_label = next(iter(options))
        assert options[first_label] == ("sp-id-08", "sp-id-14")

    def test_multiple_preferred_edges_all_sort_before_the_rest(self, compiled_graph):
        # The full known shortest attack path: sp-id-08 -> sp-id-14 -> tenant root.
        preferred = {("sp-id-08", "sp-id-14"), ("sp-id-14", "entra-id-tenant-root")}
        options = components.build_edge_inspector_options(compiled_graph, preferred_edges=preferred)

        labels_in_order = list(options.keys())
        first_two_edges = {options[labels_in_order[0]], options[labels_in_order[1]]}
        assert first_two_edges == preferred

    def test_duplicate_looking_labels_get_disambiguated(self):
        # Synthetic graph: two DIFFERENT edges that would produce the
        # exact same label string (same display names + relationship) --
        # doesn't occur in the real dataset (every SP has a unique
        # display name), so this constructs the case directly to prove
        # the "#2" suffix logic actually works rather than assuming it.
        g = nx.DiGraph()
        g.add_node("a", display_name="Dup")
        g.add_node("b", display_name="Target")
        g.add_node("c", display_name="Dup")  # same display_name as "a"
        g.add_edge("a", "b", relationship="RoleAssignment")
        g.add_edge("c", "b", relationship="RoleAssignment")

        options = components.build_edge_inspector_options(g)

        assert len(options) == 2  # both edges present, not collapsed
        assert set(options.values()) == {("a", "b"), ("c", "b")}
        # One of the two labels must have been disambiguated with a suffix
        assert any(label.endswith("#2") for label in options)


# ---------------------------------------------------------------------------
# render_edge_inspector_panel() -- real st.markdown()/st.warning() calls,
# captured via mock.patch and inspected here.
# ---------------------------------------------------------------------------

class TestRenderEdgeInspectorPanel:
    def _rendered_markdown(self, captured_calls):
        assert len(captured_calls) == 1, f"Expected exactly one streamlit call, got: {captured_calls}"
        call_type, text = captured_calls[0]
        return call_type, text

    def test_role_assignment_shows_role_and_implication(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-01 --Owner RoleAssignment--> rg-nhi-core-preview
        components.render_edge_inspector_panel(compiled_graph, "sp-id-01", "rg-nhi-core-preview", scores_manifest)
        call_type, text = self._rendered_markdown(captured_calls)

        assert call_type == "markdown"
        assert "Azure RBAC Role" in text
        assert "Owner" in text
        assert "sp-automation-deploy-prod" in text
        assert "rg-nhi-core-preview" in text
        assert "Attack Implication" in text

    def test_access_policy_shows_secrets_permissions(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-16 --AccessPolicy (Get/List/Set)--> kv-nhi-secrets-preview
        components.render_edge_inspector_panel(compiled_graph, "sp-id-16", "kv-nhi-secrets-preview", scores_manifest)
        _, text = self._rendered_markdown(captured_calls)

        assert "Key Vault Secrets Permissions" in text
        assert "Get" in text and "List" in text and "Set" in text

    def test_directory_role_shows_role_name(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-18 --DirectoryRole (Global Administrator)--> entra-id-tenant-root
        components.render_edge_inspector_panel(compiled_graph, "sp-id-18", "entra-id-tenant-root", scores_manifest)
        _, text = self._rendered_markdown(captured_calls)

        assert "Entra ID Directory Role" in text
        assert "Global Administrator" in text
        assert "tenant-wide" in text

    def test_credential_control_shows_app_role_and_hijack_language(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-08 (Application.ReadWrite.All) --CredentialControl--> sp-id-01
        components.render_edge_inspector_panel(compiled_graph, "sp-id-08", "sp-id-01", scores_manifest)
        _, text = self._rendered_markdown(captured_calls)

        assert "Application.ReadWrite.All" in text
        assert "hijack" in text.lower()

    def test_source_risk_badge_included_for_scored_identity(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-01's known tier/score (from risk_scores.json baseline)
        components.render_edge_inspector_panel(compiled_graph, "sp-id-01", "rg-nhi-core-preview", scores_manifest)
        _, text = self._rendered_markdown(captured_calls)

        assert "Medium" in text  # sp-id-01's known risk tier
        assert "41.81" in text   # sp-id-01's known risk score

    def test_nonexistent_edge_warns_instead_of_crashing(self, compiled_graph, scores_manifest, captured_calls):
        # sp-id-01 has no direct edge to the Key Vault
        components.render_edge_inspector_panel(compiled_graph, "sp-id-01", "kv-nhi-secrets-preview", scores_manifest)
        call_type, text = self._rendered_markdown(captured_calls)

        assert call_type == "warning"
        assert "no longer exists" in text