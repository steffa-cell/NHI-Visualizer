"""
src/ui/components.py
Phase 6: Reusable presentation widgets for the Streamlit dashboard --
the KPI metrics row, the risk-scoring data table, and the tier-color
theming shared across the table and the network canvas.

Visual-polish pass: updated tier colors to match SOC-standard dark palette,
enhanced glass panel containers, and preserved all dataframe column configs,
exports, and function signatures.
"""

import html
import pandas as pd
import streamlit as st

# Enterprise SOC Risk Tier Color Palette
TIER_COLORS = {
    "Critical": "#ef4444",  # Vivid Red
    "High": "#f97316",      # Vivid Orange
    "Medium": "#eab308",    # Vivid Yellow
    "Low": "#22c55e",       # Vivid Green
}

TIER_ORDER = ["Critical", "High", "Medium", "Low"]


def tier_color(tier: str) -> str:
    """Consistent hex color for a risk tier. Reused by render_risk_table()
    AND graph_canvas.build_agraph_elements() so the same tier always means
    the same color everywhere on the dashboard."""
    return TIER_COLORS.get(tier, "#94a3b8")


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
    subset of tiers. Wrapped in a bordered glass panel with a panel-title
    header matching the convention used across every other panel on the
    dashboard (SELECTED IDENTITY DETAILS, RISK SCORE BREAKDOWN, etc.);
    the underlying st.dataframe widget, its columns, and ProgressColumn
    config are unchanged, so CSV export and prior manual verification
    stay valid."""
    df = scores_to_dataframe(scores_manifest)
    if tier_filter:
        df = df[df["Tier"].isin(tier_filter)]

    st.markdown(
        '<div class="panel"><div class="panel-title">📋 IDENTITY RISK SCORES</div>',
        unsafe_allow_html=True,
    )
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
    st.markdown("</div>", unsafe_allow_html=True)


def render_top_risk_spotlight(scores_manifest: dict, top_n: int = 5) -> None:
    """
    Purely cosmetic addition: a horizontal strip of 'spotlight' cards for
    the highest-scoring identities, rendered as custom glass-pill HTML.
    This sits ALONGSIDE render_risk_table (which stays the sortable,
    tested st.dataframe) -- it replaces nothing, so it has zero effect
    on underlying data or logic.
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
            f'<div class="spotlight-card" style="border-left: 3px solid {color}; background: #0f1629; padding: 10px 14px; border-radius: 8px; border-top: 1px solid rgba(255,255,255,0.06); border-right: 1px solid rgba(255,255,255,0.06); border-bottom: 1px solid rgba(255,255,255,0.06); margin-right: 10px;">'
            f'<div class="spotlight-tier" style="color:{color}; font-size: 0.68rem; font-weight: 700; text-transform: uppercase;">{tier}</div>'
            f'<div class="spotlight-name" style="color:#e2e8f0; font-size: 0.82rem; font-weight: 600; margin: 2px 0;">{label}</div>'
            f'<div class="spotlight-score" style="color:#ffffff; font-size: 1.1rem; font-weight: 800;">{score:.2f} <span style="font-size:0.68rem; color:#64748b;">/ 100</span></div>'
            f'</div>'
        )

    st.markdown(
        f'<div style="display:flex; flex-wrap:nowrap; overflow-x:auto; padding-bottom:12px; margin-bottom:16px;">{"".join(cards_html)}</div>',
        unsafe_allow_html=True,
    )