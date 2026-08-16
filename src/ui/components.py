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

from graph_canvas import RELATIONSHIP_COLORS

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


def build_edge_inspector_options(graph, preferred_edges: set = None) -> dict:
    """
    Phase 2: label -> (u, v) mapping for every edge currently in `graph`,
    ordered so edges on the active shortest-attack-path (`preferred_edges`)
    sort first. Those are almost always the edge the analyst wants to
    inspect first ("why can THIS specific step happen?"), so they become
    the default (index-0) selectbox choice without the analyst having to
    hunt for them among every edge on screen.
    """
    preferred_edges = preferred_edges or set()
    prioritized, rest = [], []

    for u, v, data in graph.edges(data=True):
        u_name = graph.nodes[u].get("display_name") or u
        v_name = graph.nodes[v].get("display_name") or v
        relationship = data.get("relationship", "Relationship")
        label = f"{u_name}  →  {v_name}   ({relationship})"
        bucket = prioritized if (u, v) in preferred_edges else rest
        bucket.append((label, u, v))

    options = {}
    for label, u, v in prioritized + rest:
        final_label, suffix = label, 2
        while final_label in options:
            final_label = f"{label} #{suffix}"
            suffix += 1
        options[final_label] = (u, v)

    return options


def render_edge_inspector_panel(graph, source_id: str, target_id: str, scores_manifest: dict) -> None:
    """
    Phase 2: the "WHY CAN THE ATTACKER MOVE?" detail card for a single
    edge -- source, target, relationship type, the specific
    permission/role granting it, and a plain-English attack-implication
    sentence. This is the panel the graph audit flagged as completely
    missing: analysts could see edges but never inspect what any single
    one of them actually means.
    """
    if not graph.has_edge(source_id, target_id):
        st.warning("This relationship no longer exists in the current graph.")
        return

    edge_data = graph[source_id][target_id]
    relationship = edge_data.get("relationship", "Relationship")

    source_data = graph.nodes[source_id]
    target_data = graph.nodes[target_id]
    source_name = html.escape(source_data.get("display_name") or source_id)
    target_name = html.escape(target_data.get("display_name") or target_id)
    target_type = (target_data.get("type") or "resource").replace("_", " ").title()

    rel_color = RELATIONSHIP_COLORS.get(relationship, "#94a3b8")

    source_badge = ""
    source_result = scores_manifest.get(source_id)
    if source_result:
        tcolor = tier_color(source_result.get("tier", "Low"))
        source_badge = (
            f'<span style="background:{tcolor}22; color:{tcolor}; border:1px solid {tcolor}55; '
            f'padding:2px 8px; border-radius:4px; font-size:0.68rem; font-weight:700; margin-left:8px;">'
            f'{source_result.get("tier")} · {source_result.get("score")}</span>'
        )

    if relationship == "RoleAssignment":
        role = html.escape(edge_data.get("role", "Contributor"))
        detail_label, detail_value = "Azure RBAC Role", role
        implication = (
            f"<b>{source_name}</b> holds the <b>{role}</b> role on <b>{target_name}</b>. "
            f"Depending on that role's permissions, the attacker may be able to read, modify, "
            f"or fully control resources in that scope."
        )
    elif relationship == "AccessPolicy":
        perms = edge_data.get("secrets_permissions") or []
        perm_str = html.escape(", ".join(perms) if perms else "no listed")
        detail_label, detail_value = "Key Vault Secrets Permissions", perm_str
        implication = (
            f"<b>{source_name}</b> has a Key Vault access policy on <b>{target_name}</b> with "
            f"secrets permissions: <b>{perm_str}</b>. An attacker holding this identity could "
            f"read or manage every secret stored in that vault."
        )
    elif relationship == "DirectoryRole":
        role = html.escape(edge_data.get("role", "Directory Role"))
        detail_label, detail_value = "Entra ID Directory Role", role
        implication = (
            f"<b>{source_name}</b> holds the <b>{role}</b> directory role, granting tenant-wide "
            f"administrative capability over Entra ID -- reaching this edge means the attacker "
            f"effectively controls the whole directory."
        )
    elif relationship == "CredentialControl":
        detail_label, detail_value = "Microsoft Graph App Role", "Application.ReadWrite.All"
        implication = (
            f"<b>{source_name}</b> holds <b>Application.ReadWrite.All</b>, which lets it add a "
            f"new password credential to <b>{target_name}</b>'s app registration. That new secret "
            f"lets the attacker authenticate AS <b>{target_name}</b> -- a full identity hijack, "
            f"inheriting every permission that identity holds."
        )
    else:
        detail_label, detail_value = "Relationship", html.escape(relationship)
        implication = f"<b>{source_name}</b> can reach <b>{target_name}</b> via a {html.escape(relationship)} relationship."

    header_row = (
        f'<div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:10px; flex-wrap:wrap; gap:8px;">'
        f'<div style="font-size:0.85rem; font-weight:700; color:#e2e8f0;">'
        f'{source_name}{source_badge}'
        f'<span style="color:{rel_color}; font-weight:800; margin:0 6px;">─── {html.escape(relationship)} ───▶</span>'
        f'{target_name}'
        f'</div>'
        f'<span style="background:{rel_color}22; color:{rel_color}; border:1px solid {rel_color}55; padding:3px 10px; border-radius:4px; font-size:0.68rem; font-weight:700; text-transform:uppercase;">{html.escape(relationship)}</span>'
        f'</div>'
    )
    detail_row = f'<div class="id-detail-label"><span>{detail_label}</span><span class="id-detail-value">{detail_value}</span></div>'
    type_row = f'<div class="id-detail-label" style="border-bottom:none;"><span>Target Type</span><span class="id-detail-value">{target_type}</span></div>'
    implication_block = (
        f'<div style="margin-top:12px; padding-top:12px; border-top:1px solid rgba(255,255,255,0.06); color:#cbd5e1; font-size:0.8rem; line-height:1.55;">'
        f'<span style="color:#64748b; font-size:0.68rem; font-weight:700; text-transform:uppercase; letter-spacing:0.05em;">Attack Implication</span><br>'
        f'{implication}'
        f'</div>'
    )

    st.markdown(
        f'<div style="background:#080c14; border:1px solid rgba(255,255,255,0.08); border-radius:10px; padding:16px; margin-top:4px;">'
        f'{header_row}{detail_row}{type_row}{implication_block}'
        f'</div>',
        unsafe_allow_html=True,
    )