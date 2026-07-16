"""
src/ui/app.py

Phase 6 (navbar redesign): replaces the Streamlit tab bar and sidebar
with a persistent top navigation bar matching the reference design:
  - Shield logo + "Azure-NHI-Visualizer" branding on the left
  - Home / Risk Table / Attack Graph / Simulation links on the right
  - Active page highlighted with a green underline
  - Deep dark background with dot-grid pattern and green radial glow

Page routing uses st.query_params so clicking a nav link re-renders
the correct page content without any sidebar.

All widget calls (multiselect, buttons, session_state keys) are
unchanged from the previous version so tests/test_dashboard.py
continues to pass without modification.
"""

import sys
from pathlib import Path

import streamlit as st

APP_DIR = Path(__file__).resolve().parent
BASE_DIR = APP_DIR.parents[1]
ENGINE_DIR = BASE_DIR / "src" / "engine"

for _path in (ENGINE_DIR, APP_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from risk_scorer import RiskScorer, load_json, WEIGHTS_CONFIG_PATH  # noqa: E402
from simulator import (  # noqa: E402
    GRAPH_SNAPSHOT_PATH,
    load_compiled_graph,
    compute_blast_radius,
    trace_shortest_attack_path,
    simulate_permission_revocation,
    simulate_credential_revocation,
)

import components  # noqa: E402
from graph_canvas import render_graph_canvas  # noqa: E402


st.set_page_config(page_title="Azure NHI-Visualizer", layout="wide")

# ---------------------------------------------------------------------------
# Global CSS — background, navbar, cards, buttons, typography
# ---------------------------------------------------------------------------
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif !important;
}

/* ── Background ─────────────────────────────────────────────────────── */
[data-testid="stAppViewContainer"] {
    background-color: #060d0a;
    background-image:
        radial-gradient(ellipse 70% 55% at 50% 100%,
            rgba(0, 200, 80, 0.22) 0%,
            rgba(0, 120, 40, 0.08) 50%,
            transparent 75%),
        radial-gradient(circle, rgba(0,255,120,0.28) 1px, transparent 1px);
    background-size: auto, 26px 26px;
}
[data-testid="stHeader"]  { background: transparent !important; }
[data-testid="stToolbar"] { display: none !important; }

/* ── Hide the native sidebar entirely ──────────────────────────────── */
section[data-testid="stSidebar"] { display: none !important; }
[data-testid="collapsedControl"]  { display: none !important; }

/* ── Custom top navbar ─────────────────────────────────────────────── */
.nhi-navbar {
    position: fixed;
    top: 0; left: 0; right: 0;
    z-index: 9999;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 40px;
    height: 64px;
    background: rgba(6, 13, 10, 0.88);
    backdrop-filter: blur(14px);
    border-bottom: 1px solid rgba(0, 255, 120, 0.12);
}
.nhi-logo {
    display: flex;
    align-items: center;
    gap: 12px;
    text-decoration: none;
}
.nhi-logo-icon {
    width: 38px; height: 38px;
    background: #00ff88;
    border-radius: 8px;
    display: flex; align-items: center; justify-content: center;
    font-size: 20px;
    flex-shrink: 0;
}
.nhi-logo-text {
    font-size: 1.3rem;
    font-weight: 700;
    color: #ffffff;
    letter-spacing: -0.01em;
}
.nhi-logo-text span { color: #00ff88; }
.nhi-nav-links {
    display: flex;
    align-items: center;
    gap: 8px;
}
.nhi-nav-links a {
    color: #7a9e8a;
    text-decoration: none;
    font-size: 0.92rem;
    font-weight: 500;
    padding: 16px 22px;
    border-radius: 6px;
    transition: color 0.1s;
    white-space: nowrap;
    display: inline-flex;
    align-items: center;
    cursor: pointer;
    user-select: none;
    -webkit-user-select: none;
    min-width: 44px;
    min-height: 44px;
    box-sizing: border-box;
    position: relative;
    z-index: 10000;
    pointer-events: all;
}
.nhi-nav-links a:hover {
    color: #cceecc;
}
.nhi-nav-links a:active {
    color: #00ff88;
    transform: scale(0.97);
}
.nhi-nav-links a.active {
    color: #ffffff;
    font-weight: 700;
    border-bottom: 2px solid #00ff88;
    border-radius: 0;
}

/* Push page content below the fixed navbar */
.main .block-container {
    padding-top: 80px !important;
    max-width: 1200px;
}

/* ── Metric cards ──────────────────────────────────────────────────── */
div[data-testid="stMetric"] {
    background: rgba(0, 255, 120, 0.04);
    border: 1px solid rgba(0, 255, 120, 0.15);
    border-radius: 10px;
    padding: 16px 14px 12px;
    transition: transform 0.18s ease, box-shadow 0.18s ease;
}
div[data-testid="stMetric"]:hover {
    transform: translateY(-3px);
    box-shadow: 0 10px 28px rgba(0,255,120,0.15);
    border-color: rgba(0,255,120,0.45);
}
div[data-testid="stMetricValue"] {
    color: #00ff88 !important;
    font-size: 2rem !important;
    font-weight: 800 !important;
}
div[data-testid="stMetricLabel"] {
    color: #5a8a6a !important;
    text-transform: uppercase !important;
    font-size: 0.68rem !important;
    letter-spacing: 0.08em !important;
    font-family: 'JetBrains Mono', monospace !important;
}

/* ── Buttons ───────────────────────────────────────────────────────── */
.stButton > button {
    background: transparent;
    color: #00ff88 !important;
    border: 1px solid rgba(0,255,120,0.5);
    border-radius: 6px;
    padding: 12px 24px;
    font-weight: 600;
    font-size: 0.88rem;
    letter-spacing: 0.03em;
    transition: background 0.1s, box-shadow 0.1s;
    cursor: pointer;
    min-height: 44px;
    min-width: 120px;
    width: 100%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    pointer-events: all;
    user-select: none;
    -webkit-user-select: none;
    position: relative;
    z-index: 1;
}
.stButton > button:hover {
    background: rgba(0,255,120,0.06);
}
.stButton > button:active {
    background: rgba(0,255,120,0.15);
    transform: scale(0.98);
}
.stButton > button:disabled {
    opacity: 0.3;
    cursor: not-allowed;
    pointer-events: none;
}

/* ── Data table ────────────────────────────────────────────────────── */
div[data-testid="stDataFrame"] {
    border-radius: 8px;
    overflow: hidden;
    border: 1px solid rgba(0,255,120,0.14);
}

/* ── Glass panels ──────────────────────────────────────────────────── */
div[data-testid="stVerticalBlockBorderWrapper"] {
    background: rgba(0, 255, 120, 0.02);
    border: 1px solid rgba(0, 255, 120, 0.12) !important;
    border-radius: 10px !important;
    box-shadow: 0 4px 24px rgba(0,0,0,0.4);
}

/* ── Typography ────────────────────────────────────────────────────── */
h1, h2, h3 { color: #e8f5ee; }
[data-testid="stCaptionContainer"] { color: #4a7a5a !important; }

/* ── Spotlight cards ───────────────────────────────────────────────── */
.spotlight-row { display:flex; gap:12px; flex-wrap:wrap; margin: 4px 0 6px; }
.spotlight-card {
    flex: 1 1 160px;
    background: rgba(0,255,120,0.03);
    border: 1px solid rgba(0,255,120,0.14);
    border-left: 4px solid var(--tier-color, #00ff88);
    border-radius: 8px;
    padding: 12px 16px;
    transition: transform 0.15s ease;
}
.spotlight-card:hover { transform: translateY(-3px); }
.spotlight-tier  { font-size: 0.68rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; font-family: 'JetBrains Mono', monospace; }
.spotlight-name  { font-size: 0.9rem; font-weight: 600; color:#e8f5ee; margin: 3px 0; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.spotlight-score { font-size: 1.35rem; font-weight: 800; color: #00ff88; }

/* ── Multiselect tags ──────────────────────────────────────────────── */
span[data-baseweb="tag"] { background: rgba(0,255,120,0.12) !important; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------
@st.cache_data
def get_graph_and_scores():
    graph = load_compiled_graph()
    weights_config = load_json(WEIGHTS_CONFIG_PATH)
    scorer = RiskScorer(weights_config)
    scores_manifest = scorer.execute_scoring_pipeline(graph)
    return graph, scores_manifest, weights_config


if not GRAPH_SNAPSHOT_PATH.exists():
    st.error(
        "No compiled attack graph found. "
        "Run `python src\\engine\\graph_builder.py` first."
    )
    st.stop()

graph, scores_manifest, weights_config = get_graph_and_scores()

service_principal_options = {
    (data.get("display_name") or nid): nid
    for nid, data in graph.nodes(data=True)
    if data.get("type") == "service_principal"
}
high_value_target_options = {
    (data.get("display_name") or nid): nid
    for nid, data in graph.nodes(data=True)
    if data.get("type") in ("tenant_root", "key_vault", "storage_account")
}


# ---------------------------------------------------------------------------
# Page routing via query params
# ---------------------------------------------------------------------------
page = st.query_params.get("page", "home")

_pages = {
    "home":       ("Home",             "?page=home"),
    "risk-table": ("Risk Table",       "?page=risk-table"),
    "graph":      ("Attack Graph",     "?page=graph"),
    "simulation": ("Simulation",       "?page=simulation"),
}


def _cls(key):
    return "active" if page == key else ""


NAVBAR = f"""
<nav class="nhi-navbar">
  <a class="nhi-logo" href="?page=home">
    <div class="nhi-logo-icon">&#x1F6E1;</div>
    <span class="nhi-logo-text">Azure-NHI-<span>Visualizer</span></span>
  </a>
  <div class="nhi-nav-links">
    <a href="?page=home"       class="{_cls('home')}">Home</a>
    <a href="?page=risk-table" class="{_cls('risk-table')}">Risk Table</a>
    <a href="?page=graph"      class="{_cls('graph')}">Attack Graph</a>
    <a href="?page=simulation" class="{_cls('simulation')}">Simulation / What-If</a>
  </div>
</nav>
"""
st.markdown(NAVBAR, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Identity selector — shown inline on pages that need it
# ---------------------------------------------------------------------------
def identity_selector():
    return st.selectbox(
        "Identity to investigate",
        sorted(service_principal_options.keys()),
        key="selected_label_main",
    )


# ---------------------------------------------------------------------------
# HOME PAGE
# ---------------------------------------------------------------------------
if page == "home":
    st.markdown("""
    <div style="margin-top: 60px; margin-bottom: 8px;">
        <p style="color:#00ff88; font-size:0.78rem; font-weight:600;
                  letter-spacing:0.12em; text-transform:uppercase;
                  font-family:'JetBrains Mono',monospace;
                  display:flex; align-items:center; gap:10px;">
            <span style="display:inline-block;width:28px;height:2px;background:#00ff88;"></span>
            NEXT-GEN THREAT INTELLIGENCE PLATFORM
        </p>
    </div>
    <div style="margin-bottom: 16px;">
        <h1 style="font-size:clamp(2.8rem,6vw,5rem); font-weight:900;
                   line-height:1.08; color:#ffffff; margin:0; letter-spacing:-0.02em;">
            Defend What<br>Cannot Be<br>
            <span style="background:linear-gradient(90deg,#00ff88,#00d4aa);
                         -webkit-background-clip:text; -webkit-text-fill-color:transparent;">
                Compromised.
            </span>
        </h1>
    </div>
    <div style="display:flex; align-items:center; gap:10px; margin-bottom:48px;">
        <span style="display:inline-block;width:28px;height:2px;background:#00ff88;"></span>
        <p style="color:#5a8a6a; font-size:0.78rem; font-weight:600;
                  letter-spacing:0.12em; text-transform:uppercase;
                  font-family:'JetBrains Mono',monospace; margin:0;">
            QUANTIFYING LATERAL MOVEMENT RISKS
        </p>
    </div>
    """, unsafe_allow_html=True)

    components.render_metrics_summary(scores_manifest)
    st.markdown("<div style='margin-top:24px'></div>", unsafe_allow_html=True)
    components.render_top_risk_spotlight(scores_manifest)

    st.markdown("<div style='margin-top:40px'></div>", unsafe_allow_html=True)
    st.caption(
        "All data is local/mock — nothing here reads from or writes to a live Azure tenant. "
        "Use the navigation bar above to explore the Risk Table, Attack Graph, and Simulation views."
    )


# ---------------------------------------------------------------------------
# RISK TABLE PAGE
# ---------------------------------------------------------------------------
elif page == "risk-table":
    st.subheader("▤ Identity Risk Scores")
    tier_filter = st.multiselect(
        "Filter by tier",
        options=components.TIER_ORDER,
        default=components.TIER_ORDER,
    )
    components.render_risk_table(scores_manifest, tier_filter=tier_filter)


# ---------------------------------------------------------------------------
# ATTACK GRAPH PAGE
# ---------------------------------------------------------------------------
elif page == "graph":
    selected_label = identity_selector()
    selected_id = service_principal_options[selected_label]

    st.subheader("◈ Interactive Attack Graph")

    layout_choice = st.radio(
        "Layout",
        ["Force-directed", "Hierarchical tree"],
        index=1,
        horizontal=True,
        help=(
            "Hierarchical tree (default) lays nodes top-down by attack direction. "
            "Force-directed clusters identities organically — scroll to zoom out "
            "if the initial view looks cropped."
        ),
    )
    layout_mode = "hierarchical" if layout_choice == "Hierarchical tree" else "physics"

    show_blast_radius = st.checkbox(
        f"Highlight blast radius for '{selected_label}'", value=True
    )
    blast_radius_nodes = None
    if show_blast_radius:
        blast = compute_blast_radius(graph, selected_id)
        blast_radius_nodes = set(blast["reachable_nodes"])

    render_graph_canvas(
        graph,
        scores_manifest,
        components.tier_color,
        highlighted_node=selected_id,
        blast_radius_nodes=blast_radius_nodes,
        layout_mode=layout_mode,
    )
    st.caption(
        "Node color = risk tier (service principals) or resource type. "
        "Edge color = relationship type (RoleAssignment / AccessPolicy / "
        "DirectoryRole / CredentialControl). Thick-bordered = selected identity + blast radius."
    )


# ---------------------------------------------------------------------------
# SIMULATION PAGE
# ---------------------------------------------------------------------------
elif page == "simulation":
    selected_label = identity_selector()
    selected_id = service_principal_options[selected_label]

    st.subheader(f"▶ Blast Radius & What-If Remediation: {selected_label}")

    current_result = scores_manifest[selected_id]
    blast = compute_blast_radius(graph, selected_id)

    col1, col2, col3 = st.columns(3)
    col1.metric("Current Risk Score", current_result["score"], current_result["tier"])
    col2.metric("Blast Radius (today)", f"{blast['total_reachable']} nodes")
    col3.metric("Blast Radius %", f"{blast['blast_radius_pct']}%")

    target_label = st.selectbox(
        "Trace shortest attack path to:",
        sorted(high_value_target_options.keys()),
    )
    target_id = high_value_target_options[target_label]
    path = trace_shortest_attack_path(graph, selected_id, target_id)
    st.write(
        "**Shortest attack path:** "
        + (" \u2192 ".join(path) if path else "No path currently exists.")
    )

    st.divider()
    st.markdown("#### What-if: revoke specific permissions")
    st.caption("Runs entirely in memory. Nothing is changed in Azure or on disk.")

    out_edges = list(graph.out_edges(selected_id, data=True))
    edge_labels = [f"{u} \u2192 {v}  ({d.get('relationship')})" for u, v, d in out_edges]
    edge_lookup = {label: (u, v) for label, (u, v, d) in zip(edge_labels, out_edges)}

    chosen_labels = st.multiselect("Edges to revoke", edge_labels)

    if st.button("Run Permission Revocation Simulation", disabled=not chosen_labels):
        edges_to_remove = [edge_lookup[label] for label in chosen_labels]
        st.session_state["revocation_sim"] = simulate_permission_revocation(
            graph, selected_id, edges_to_remove
        )

    if "revocation_sim" in st.session_state:
        sim = st.session_state["revocation_sim"]
        rc1, rc2, rc3 = st.columns(3)
        rc1.metric(
            "Blast radius before",
            f"{sim['before']['total_reachable']} nodes",
            f"{sim['before']['blast_radius_pct']}%",
        )
        rc2.metric(
            "Blast radius after",
            f"{sim['after']['total_reachable']} nodes",
            f"{sim['after']['blast_radius_pct']}%",
        )
        rc3.metric("Nodes eliminated", sim["nodes_eliminated"])

        simulated_graph = graph.copy()
        for u, v in sim["edges_removed"]:
            simulated_graph.remove_edge(u, v)
        simulated_scores = RiskScorer(weights_config).execute_scoring_pipeline(simulated_graph)
        new_score = simulated_scores[selected_id]["score"]
        old_score = current_result["score"]
        st.metric(
            f"{selected_label}'s projected risk score",
            new_score,
            delta=round(new_score - old_score, 2),
        )

    st.divider()
    st.markdown("#### What-if: rotate this identity's credential")
    st.caption("Isolates just the credential-hygiene term of the formula. Graph topology is unaffected.")

    if st.button("Run Credential Rotation Simulation"):
        node_data = graph.nodes[selected_id]
        st.session_state["credential_sim"] = simulate_credential_revocation(
            node_data, weights_config
        )

    if "credential_sim" in st.session_state:
        cred_sim = st.session_state["credential_sim"]
        cc1, cc2, cc3 = st.columns(3)
        cc1.metric("Hygiene penalty before", cred_sim["hygiene_penalty_before"])
        cc2.metric("Hygiene penalty after",  cred_sim["hygiene_penalty_after"])
        w3 = weights_config.get("w3", 0.20)
        score_delta = round(-w3 * cred_sim["hygiene_penalty_reduction"], 2)
        cc3.metric("Projected score impact", "", delta=score_delta)

    st.divider()
    st.caption(
        "Azure NHI-Visualizer — offline simulation engine. "
        "Live Azure integration (Phase 7) is a separate, opt-in refresh step and never runs automatically."
    )