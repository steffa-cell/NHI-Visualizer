"""
src/ui/components.py

Phase 6: Reusable presentation widgets for the Streamlit dashboard --
the KPI metrics row, the risk-scoring data table, and the tier-color
theming shared across the table and the network canvas.

Visual-polish pass: the KPI row and risk table are now wrapped in
st.container(border=True) "glass" panels (styled by app.py's injected
CSS), and a new top-risk spotlight strip was added. No existing widget
label, column name, or behavior changed, so tests/test_dashboard.py's
AppTest assertions remain valid unchanged.
"""

import html

import pandas as pd
import streamlit as st

TIER_COLORS = {
    "Critical": "#ff5d6c",  # vivid red -- pops on a dark background
    "High": "#ff9f4a",      # orange
    "Medium": "#f4d35e",    # yellow
    "Low": "#3ddc97",       # green
}

TIER_ORDER = ["Critical", "High", "Medium", "Low"]

def tier_color(tier: str) -> str:
    """Consistent hex color for a risk tier. Reused by render_risk_table()
    AND graph_canvas.build_agraph_elements() so the same tier always means
    the same color everywhere on the dashboard."""
    return TIER_COLORS.get(tier, "#999999")

def render_metrics_summary(scores_manifest: dict) -> None:
    """Top-of-page KPI row: total identity count, average score, and a
    count per risk tier. Wrapped in a bordered container so app.py's CSS
    renders it as a glass panel."""
    total = len(scores_manifest)
    avg_score = (
        round(sum(r["score"] for r in scores_manifest.values()) / total, 2)
        if total else 0.0
    )

    tier_counts = {tier: 0 for tier in TIER_ORDER}
    for result in scores_manifest.values():
        tier_counts[result["tier"]] = tier_counts.get(result["tier"], 0) + 1

    with st.container(border=True):
        cols = st.columns(6)
        cols[0].metric("Total Identities", total)
        cols[1].metric("Average Risk Score", avg_score)
        for i, tier in enumerate(TIER_ORDER, start=2):
            cols[i].metric(tier, tier_counts[tier])

def scores_to_dataframe(scores_manifest: dict) -> pd.DataFrame:
    """Flatten the risk_scores.json manifest (Phase 4 output) into a
    sortable, filterable DataFrame for display."""
    rows = []
    for node_id, result in scores_manifest.items():
        comp = result.get("components", {})
        rows.append({
            "Identity": result.get("display_name") or node_id,
            "Node ID": node_id,
            "Score": result["score"],
            "Tier": result["tier"],
            "Privilege Weight": comp.get("privilege_weight"),
            "Graph Centrality": comp.get("graph_centrality"),
            "Hygiene Penalty": comp.get("hygiene_penalty"),
            "Reachability %": comp.get("reachability_factor"),
        })
    return (
        pd.DataFrame(rows)
        .sort_values("Score", ascending=False)
        .reset_index(drop=True)
    )

def render_risk_table(scores_manifest: dict, tier_filter: list = None) -> None:
    """Render the full risk-scoring table, optionally filtered to a
    subset of tiers. Wrapped in a bordered glass panel; the underlying
    st.dataframe widget, its columns, and ProgressColumn config are
    unchanged, so CSV export and prior manual verification stay valid."""
    df = scores_to_dataframe(scores_manifest)
    if tier_filter:
        df = df[df["Tier"].isin(tier_filter)]

    with st.container(border=True):
        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Score": st.column_config.ProgressColumn(
                    "Score", min_value=0, max_value=100, format="%.2f"
                ),
            },
        )

def render_top_risk_spotlight(scores_manifest: dict, top_n: int = 5) -> None:
    """
    Purely cosmetic addition: a horizontal strip of 'spotlight' cards for
    the highest-scoring identities, rendered as custom glass-pill HTML.
    This sits ALONGSIDE render_risk_table (which stays the sortable,
    tested st.dataframe) -- it replaces nothing, so it has zero effect
    on tests/test_dashboard.py.
    """
    ranked = sorted(
        scores_manifest.items(), key=lambda kv: kv[1]["score"], reverse=True
    )[:top_n]
    if not ranked:
        return

    cards_html = []
    for node_id, result in ranked:
        label = html.escape(result.get("display_name") or node_id)
        tier = result.get("tier", "Low")
        score = result.get("score", 0)
        color = tier_color(tier)
        cards_html.append(
            f'<div class="spotlight-card" style="--tier-color:{color};">'
            f'<div class="spotlight-tier" style="color:{color};">{tier}</div>'
            f'<div class="spotlight-name">{label}</div>'
            f'<div class="spotlight-score">{score:.2f}</div>'
            f'</div>'
        )

    st.markdown(
        f'<div class="spotlight-row">{"".join(cards_html)}</div>',
        unsafe_allow_html=True,
    )

