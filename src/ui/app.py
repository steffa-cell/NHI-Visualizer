"""

src/ui/app.py - SOC Dashboard Redesign for Azure NHI-Visualizer

Provides a premium SOC-grade interface matching the reference sidebar layout exactly,

with dynamic Risk by Tier calculation for selected identities.

"""



import sys

from pathlib import Path

from datetime import datetime

import json

import streamlit as st

import networkx as nx



# Ensure backend modules can be imported

APP_DIR = Path(__file__).resolve().parent

BASE_DIR = APP_DIR.parents[1]

ENGINE_DIR = BASE_DIR / "src" / "engine"

DISCOVERY_DIR = BASE_DIR / "src" / "discovery"

CACHE_DIR = BASE_DIR / "data" / "cache"



for _path in (ENGINE_DIR, DISCOVERY_DIR, APP_DIR):

    if str(_path) not in sys.path:

        sys.path.insert(0, str(_path))



from risk_scorer import RiskScorer, load_json, WEIGHTS_CONFIG_PATH

from simulator import (

    GRAPH_SNAPSHOT_PATH,

    load_compiled_graph,

    compute_blast_radius,

    trace_shortest_attack_path,

    simulate_permission_revocation,

    simulate_credential_revocation,

    recommend_remediation,

)

import components

from graph_canvas import render_graph_canvas

from graph_builder import build_graph, export_graph_snapshot

from risk_scorer import export_scores

from arm_client import discover_arm_inventory

from graph_client import discover_service_principals, build_raw_graph_cache





def _flatten(html: str) -> str:

    """Collapse a multi-line, indented HTML template into a single line

    with no blank lines and no leading whitespace.



    Streamlit's st.markdown(unsafe_allow_html=True) still runs the string

    through a CommonMark parser before injecting the HTML. CommonMark's

    raw-HTML-block rule ends the block at the first blank line, and its

    indented-code-block rule treats 4+ leading spaces as a code block.

    Multi-line Python triple-quoted f-strings (indented for readability,

    built with loops that leave blank lines between rows) trip both

    rules, causing the back half of the HTML to render as literal

    visible text instead of being parsed as markup. Flattening to one

    line with no blank lines sidesteps both failure modes entirely,

    regardless of how the template was indented or assembled.

    """

    lines = [ln.strip() for ln in html.splitlines()]

    return " ".join(ln for ln in lines if ln)





def md(html: str) -> None:

    """st.markdown shortcut that always flattens + always allows HTML.

    Use this (instead of st.markdown directly) for every multi-line HTML

    template in this file so the blank-line/indentation bug above can

    never resurface."""

    st.markdown(_flatten(html), unsafe_allow_html=True)





# Set page configuration

st.set_page_config(

    page_title="Azure NHI-Visualizer",

    layout="wide",

    initial_sidebar_state="expanded"

)



# Enterprise Dark SOC Theme CSS matching Reference Image

CSS = """

<style>

@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap');



html, body, [class*="css"] {

    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif !important;

}



[data-testid="stAppViewContainer"] {

    background-color: #080c14 !important;

    background-image: radial-gradient(at 50% 0%, #0f172a 0px, transparent 75%),

                      radial-gradient(at 100% 100%, #090e1a 0px, transparent 50%) !important;

}



/* Hide Streamlit Default Header & Sidebar Collapse Buttons */

[data-testid="stHeader"],

[data-testid="stToolbar"],

[data-testid="collapsedControl"],

[data-testid="stSidebarCollapseButton"],

button[kind="header-close"],

button[data-testid="baseButton-headerNoPadding"],

section[data-testid="stSidebar"] > div:first-child button {

    display: none !important;

}



.main .block-container {

    padding-top: 0 !important;

    padding-left: 0 !important;

    padding-right: 0 !important;

    max-width: 100% !important;

}



/* Sidebar styling */

section[data-testid="stSidebar"] {

    background-color: #080c16 !important;

    border-right: 1px solid rgba(255, 255, 255, 0.08) !important;

    min-width: 260px !important;

    max-width: 260px !important;

}



section[data-testid="stSidebar"] > div {

    padding: 0 !important;

}



/* Kill Streamlit's default top padding/gap inside the sidebar so the

   branding block sits flush at the top instead of leaving a tall blank

   gap above it. Multiple selector fallbacks since Streamlit's internal

   sidebar wrapper naming has changed across versions. */

section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {

    padding-top: 0 !important;

}

section[data-testid="stSidebar"] div[data-testid="stVerticalBlock"] {

    gap: 0 !important;

}

section[data-testid="stSidebar"] div[data-testid="stVerticalBlockBorderWrapper"] {

    padding-top: 0 !important;

}



/* Branding Section */

.brand-container {

    padding: 18px 18px 20px;

    display: flex;

    align-items: center;

    gap: 10px;

}



.brand-title {

    color: #ffffff;

    font-size: 0.82rem;

    font-weight: 700;

    line-height: 1.25;

    letter-spacing: -0.01em;

    white-space: nowrap;

}



.brand-subtitle {

    color: #94a3b8;

    font-size: 0.72rem;

    font-weight: 400;

    margin-top: 2px;

}



/* Navigation Links */

.nav-menu {

    padding: 22px 0 16px;

}



.nav-btn {

    display: flex;

    align-items: center;

    gap: 14px;

    padding: 12px 16px;

    margin: 4px 14px;

    width: calc(100% - 28px);

    border: none;

    border-radius: 8px;

    background: transparent;

    color: #94a3b8;

    font-size: 0.88rem;

    font-weight: 500;

    cursor: pointer;

    text-decoration: none;

    transition: all 0.15s ease-in-out;

    box-sizing: border-box;

}



.nav-btn:hover {

    background: rgba(30, 58, 138, 0.3);

    color: #38bdf8;

}



.nav-btn.active {

    background: #1254df !important;

    color: #ffffff !important;

    font-weight: 600;

    box-shadow: 0 4px 16px rgba(18, 84, 223, 0.45);

}



.nav-icon {

    display: flex;

    align-items: center;

    justify-content: center;

    width: 20px;

    height: 20px;

    flex-shrink: 0;

}



/* Sidebar Glass Cards */

.sidebar-card {

    background: #0b1120;

    border: 1px solid rgba(255, 255, 255, 0.08);

    border-radius: 10px;

    padding: 14px 16px;

    margin: 0 14px 16px;

    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);

}



.card-title {

    color: #94a3b8;

    font-size: 0.70rem;

    font-weight: 700;

    text-transform: uppercase;

    letter-spacing: 0.08em;

    margin-bottom: 12px;

}



.disc-row {

    display: flex;

    justify-content: space-between;

    align-items: center;

    padding: 4px 0;

}



.disc-label {

    color: #94a3b8;

    font-size: 0.78rem;

}



.disc-value {

    color: #f1f5f9;

    font-size: 0.84rem;

    font-weight: 600;

}



.mode-row {

    display: flex;

    align-items: center;

    gap: 8px;

    color: #e2e8f0;

    font-size: 0.78rem;

    font-weight: 500;

}



.mode-dot {

    width: 8px;

    height: 8px;

    border-radius: 50%;

    background: #22c55e;

    box-shadow: 0 0 10px #22c55e;

    flex-shrink: 0;

}



.sidebar-footer {

    padding: 12px 18px 24px;

    border-top: 1px solid rgba(255, 255, 255, 0.06);

    margin-top: 8px;

}



.footer-text {

    color: #475569;

    font-size: 0.72rem;

    line-height: 1.45;

}



/* Top Header Bar */

.nhi-header {

    background: #080c16;

    border-bottom: 1px solid rgba(255, 255, 255, 0.08);

    padding: 10px 24px;

    display: flex;

    align-items: center;

    justify-content: space-between;

    gap: 16px;

    position: sticky;

    top: 0;

    z-index: 999;

}



.nhi-header-left {

    display: flex;

    align-items: center;

    gap: 20px;

    flex-wrap: wrap;

}



.nhi-header-right {

    display: flex;

    align-items: center;

    gap: 10px;

    flex-shrink: 0;

}



.offline-badge {

    background: rgba(34, 197, 94, 0.12);

    color: #22c55e;

    border: 1px solid rgba(34, 197, 94, 0.3);

    padding: 4px 12px;

    border-radius: 20px;

    font-size: 0.72rem;

    font-weight: 700;

    letter-spacing: 0.06em;

    white-space: nowrap;

}



.online-badge {

    background: rgba(59, 137, 245, 0.12);

    color: #3b82f6;

    border: 1px solid rgba(59, 137, 245, 0.3);

    padding: 4px 12px;

    border-radius: 20px;

    font-size: 0.72rem;

    font-weight: 700;

    letter-spacing: 0.06em;

    white-space: nowrap;

}



/* Make the top columns horizontal block container behave as a sticky SOC header */

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) {

    background: #080c16 !important;

    border-bottom: 1px solid rgba(255, 255, 255, 0.08) !important;

    padding: 8px 24px !important;

    position: sticky !important;

    top: 0 !important;

    z-index: 999 !important;

    margin-bottom: -8px !important;

}



/* Custom styling for the header column buttons to match SOC theme */

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"] button {

    background: #1e293b !important;

    border: 1px solid rgba(255, 255, 255, 0.1) !important;

    color: #cbd5e1 !important;

    padding: 6px 14px !important;

    border-radius: 6px !important;

    font-size: 0.78rem !important;

    font-weight: 600 !important;

    cursor: pointer !important;

    white-space: nowrap !important;

    transition: all 0.15s ease !important;

    font-family: 'Inter', sans-serif !important;

    width: 100% !important;

    height: 38px !important;

}



/* Refresh Cache: Solid Blue */

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(1) button {

    background: #1254df !important;

    color: #ffffff !important;

    border: none !important;

    box-shadow: 0 4px 12px rgba(18, 84, 223, 0.25) !important;

}

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(1) button:hover {

    background: #1a62ff !important;

    box-shadow: 0 4px 16px rgba(18, 84, 223, 0.4) !important;

}



/* Export Report: Outlined */

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(2) button {

    background: transparent !important;

    color: #cbd5e1 !important;

    border: 1px solid rgba(255, 255, 255, 0.25) !important;

}

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(2) button:hover {

    background: rgba(255, 255, 255, 0.05) !important;

    color: #ffffff !important;

    border-color: rgba(255, 255, 255, 0.4) !important;

}



/* Settings Toggle: Dark Gray Square */

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(3) button {

    background: #0b1120 !important;

    color: #cbd5e1 !important;

    border: 1px solid rgba(255, 255, 255, 0.08) !important;

}

div[data-testid="stHorizontalBlock"]:has(.hdr-meta) div[data-testid="stColumn"]:nth-child(2) div[data-testid="stColumn"]:nth-child(3) button:hover {

    background: #1e293b !important;

    color: #ffffff !important;

    border-color: rgba(255, 255, 255, 0.2) !important;

}



.hdr-meta {

    font-size: 0.78rem;

    color: #64748b;

    white-space: nowrap;

}



.hdr-meta span {

    color: #3b82f6;

    font-weight: 500;

}



.hdr-meta a {

    color: #3b82f6;

    text-decoration: none;

}



.hdr-sep {

    color: rgba(255, 255, 255, 0.15);

    font-size: 0.85rem;

    font-weight: 300;

}



.hdr-btn {

    background: #1e293b;

    border: 1px solid rgba(255, 255, 255, 0.1);

    color: #cbd5e1;

    padding: 6px 14px;

    border-radius: 6px;

    font-size: 0.78rem;

    font-weight: 500;

    cursor: pointer;

    white-space: nowrap;

    transition: all 0.15s ease;

    font-family: 'Inter', sans-serif;

}



.hdr-btn:hover {

    background: #334155;

    color: #ffffff;

    border-color: rgba(255, 255, 255, 0.2);

}



/* KPI Card Grid */

.kpi-grid {

    display: grid;

    grid-template-columns: repeat(6, 1fr);

    gap: 14px;

    margin-bottom: 22px;

}



.kpi-card {

    background: #0b1120;

    border: 1px solid rgba(255, 255, 255, 0.08);

    border-radius: 10px;

    padding: 16px 18px;

    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);

    transition: transform 0.15s ease, box-shadow 0.15s ease;

}



.kpi-card:hover {

    transform: translateY(-2px);

    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);

}



.kpi-card.c-blue {

    background: linear-gradient(160deg, rgba(59,130,246,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(59,130,246,0.35);

}

.kpi-card.c-red {

    background: linear-gradient(160deg, rgba(239,68,68,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(239,68,68,0.35);

}

.kpi-card.c-orange {

    background: linear-gradient(160deg, rgba(249,115,22,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(249,115,22,0.35);

}

.kpi-card.c-green {

    background: linear-gradient(160deg, rgba(34,197,94,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(34,197,94,0.35);

}

.kpi-card.c-purple {

    background: linear-gradient(160deg, rgba(168,85,247,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(168,85,247,0.35);

}

.kpi-card.c-cyan {

    background: linear-gradient(160deg, rgba(6,182,212,0.20) 0%, rgba(11,17,32,0.55) 65%);

    border-color: rgba(6,182,212,0.35);

}



.kpi-icon-wrap {

    margin-bottom: 8px;

    line-height: 1;

}

.kpi-icon-wrap svg {

    display: block;

}



.kpi-label {

    color: #64748b;

    font-size: 0.70rem;

    font-weight: 600;

    text-transform: uppercase;

    letter-spacing: 0.06em;

}



.kpi-value {

    color: #ffffff;

    font-size: 1.85rem;

    font-weight: 800;

    line-height: 1.15;

    margin: 4px 0 2px;

}



.kpi-sub {

    color: #64748b;

    font-size: 0.72rem;

    margin-bottom: 6px;

}



.kpi-delta {

    font-size: 0.72rem;

    font-weight: 500;

}



.kpi-delta.flat { color: #475569; }

.kpi-delta.up-red { color: #ef4444; }

.kpi-delta.up-orange { color: #f97316; }

.kpi-delta.up-blue { color: #3b82f6; }

.kpi-delta.up-purple { color: #a855f7; }



/* Panels */

.panel {

    background: #0b1120;

    border: 1px solid rgba(255, 255, 255, 0.08);

    border-radius: 12px;

    padding: 20px;

    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);

    margin-bottom: 20px;

}



.panel-title {

    color: #94a3b8;

    font-size: 0.74rem;

    font-weight: 700;

    text-transform: uppercase;

    letter-spacing: 0.08em;

    margin-bottom: 16px;

    padding-bottom: 12px;

    border-bottom: 1px solid rgba(255, 255, 255, 0.06);

    display: flex;

    align-items: center;

    gap: 8px;

}



/* Badges */

.t-critical {

    background: rgba(239, 68, 68, 0.15);

    color: #ef4444;

    border: 1px solid rgba(239, 68, 68, 0.3);

    padding: 3px 8px;

    border-radius: 4px;

    font-size: 0.68rem;

    font-weight: 700;

}



.t-high {

    background: rgba(249, 115, 22, 0.15);

    color: #f97316;

    border: 1px solid rgba(249, 115, 22, 0.3);

    padding: 3px 8px;

    border-radius: 4px;

    font-size: 0.68rem;

    font-weight: 700;

}



.t-medium {

    background: rgba(234, 179, 8, 0.15);

    color: #eab308;

    border: 1px solid rgba(234, 179, 8, 0.3);

    padding: 3px 8px;

    border-radius: 4px;

    font-size: 0.68rem;

    font-weight: 700;

}



.t-low {

    background: rgba(34, 197, 94, 0.15);

    color: #22c55e;

    border: 1px solid rgba(34, 197, 94, 0.3);

    padding: 3px 8px;

    border-radius: 4px;

    font-size: 0.68rem;

    font-weight: 700;

}



/* Tables & Lists */

.ri-table {

    width: 100%;

    border-collapse: collapse;

}



.ri-table th {

    color: #475569;

    font-size: 0.67rem;

    font-weight: 700;

    text-transform: uppercase;

    letter-spacing: 0.08em;

    padding: 8px 10px;

    text-align: left;

    border-bottom: 1px solid rgba(255, 255, 255, 0.06);

}



.ri-table td {

    padding: 10px 10px;

    font-size: 0.80rem;

    color: #cbd5e1;

    border-bottom: 1px solid rgba(255, 255, 255, 0.04);

}



.ri-table tr:hover td {

    background: rgba(255, 255, 255, 0.03);

}



.id-detail-label {

    color: #64748b;

    font-size: 0.76rem;

    padding: 9px 0;

    border-bottom: 1px solid rgba(255, 255, 255, 0.05);

    display: flex;

    justify-content: space-between;

    align-items: center;

}



.id-detail-value {

    color: #cbd5e1;

    font-weight: 500;

    text-align: right;

    max-width: 60%;

}



/* Streamlit metric overrides */

div[data-testid="stMetric"] {

    background: transparent !important;

    border: none !important;

    padding: 4px 0 !important;

    box-shadow: none !important;

}



div[data-testid="stMetricValue"] {

    color: #ffffff !important;

    font-weight: 700 !important;

}



div[data-testid="stMetricLabel"] {

    color: #64748b !important;

    font-size: 0.72rem !important;

    text-transform: uppercase;

    letter-spacing: 0.05em;

}



div[data-testid="stVerticalBlockBorderWrapper"] {

    background: transparent !important;

    border: none !important;

    box-shadow: none !important;

}



.stButton > button {

    background: #1d4ed8 !important;

    color: #ffffff !important;

    border: none !important;

    border-radius: 6px !important;

    font-weight: 600 !important;

    font-size: 0.84rem !important;

    padding: 8px 18px !important;

    cursor: pointer !important;

    transition: background 0.15s !important;

}



.stButton > button:hover:not(:disabled) {

    background: #1e40af !important;

}



.stButton > button:disabled {

    opacity: 0.4 !important;

    cursor: not-allowed !important;

}



div[data-testid="stDataFrame"] {

    border-radius: 8px !important;

    border: 1px solid rgba(255, 255, 255, 0.07) !important;

}



.stSelectbox label, .stMultiSelect label, .stRadio label, .stCheckbox label {

    color: #94a3b8 !important;

    font-size: 0.82rem !important;

}



/* Donut & Bar gauges */

.donut-container {

    display: flex;

    flex-direction: column;

    align-items: center;

    padding: 16px 0 10px;

}



.donut-ring {

    width: 105px;

    height: 105px;

    border-radius: 50%;

    display: flex;

    flex-direction: column;

    align-items: center;

    justify-content: center;

    margin-bottom: 10px;

    background: #080c14;

    position: relative;

}



.donut-val {

    font-size: 1.65rem;

    font-weight: 900;

}



.donut-denom {

    font-size: 0.70rem;

    color: #475569;

}



.risk-bar-wrap {

    margin-bottom: 12px;

}



.risk-bar-header {

    display: flex;

    justify-content: space-between;

    margin-bottom: 4px;

}



.risk-bar-title {

    color: #64748b;

    font-size: 0.72rem;

}



.risk-bar-num {

    color: #94a3b8;

    font-size: 0.72rem;

    font-weight: 600;

}



.risk-bar-bg {

    height: 6px;

    background: #080c14;

    border-radius: 4px;

    overflow: hidden;

}



.risk-bar-fill {

    height: 100%;

    border-radius: 4px;

}

</style>

"""



st.markdown(CSS, unsafe_allow_html=True)



# KPI Icons (line-style SVGs matching reference design, replacing emoji)

KPI_ICON_NHI = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#93c5fd" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>'

KPI_ICON_CRITICAL = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#f87171" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="13"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'

KPI_ICON_HIGH = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#fb923c" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'

KPI_ICON_RESOURCES = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#4ade80" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.27 6.96 12 12.01 20.73 6.96"/><line x1="12" y1="22.08" x2="12" y2="12"/></svg>'

KPI_ICON_LINKS = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#c084fc" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>'

KPI_ICON_REACHABLE = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="5" cy="6" r="3"/><circle cx="19" cy="6" r="3"/><circle cx="12" cy="18" r="3"/><line x1="7.5" y1="7.5" x2="16.5" y2="7.5"/><line x1="6.5" y1="8.7" x2="10.5" y2="15.8"/><line x1="17.5" y1="8.7" x2="13.5" y2="15.8"/></svg>'

KPI_ICON_GAUGE = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20a8 8 0 1 0-8-8"/><path d="M12 12 16 8"/><circle cx="12" cy="12" r="1"/></svg>'





def run_refresh_pipeline(mode: str = None):

    # Paths

    arm_cache_path = CACHE_DIR / "raw_arm_discover.json"

    graph_cache_path = CACHE_DIR / "raw_graph_discover.json"

    

    if mode is None:

        mode = st.session_state.get("mode", "offline")

    

    if mode == "offline":

        try:

            # Restore offline mock cache from backup files

            arm_backup_path = CACHE_DIR / "raw_arm_discover_mock_backup.json"

            graph_backup_path = CACHE_DIR / "raw_graph_discover_mock_backup.json"

            

            with open(arm_backup_path, "r", encoding="utf-8-sig") as sf:

                arm_data = json.load(sf)

            with open(graph_backup_path, "r", encoding="utf-8-sig") as sf:

                graph_data = json.load(sf)

                

            with open(arm_cache_path, "w", encoding="utf-8") as df:

                json.dump(arm_data, df, indent=2)

            with open(graph_cache_path, "w", encoding="utf-8") as df:

                json.dump(graph_data, df, indent=2)

        except Exception as e:

            st.error(f"Failed to restore offline mock cache: {str(e)}")

            return False

    else:

        # Online Mode - live Azure CLI discovery

        try:

            # Load config

            azure_cfg_path = WEIGHTS_CONFIG_PATH.parent / "azure_config.json"

            with open(azure_cfg_path, "r", encoding="utf-8") as f:

                azure_cfg = json.load(f)

                

            rg = azure_cfg.get("resourceGroup", "rg-nhi-live-preview")

            kv = azure_cfg.get("keyVaultName", "kv-nhi-live-XXXX")

            sa = azure_cfg.get("storageAccountName", "stnhiliveXXXX")

            prefix = azure_cfg.get("spNamePrefix", "sp-live-")

            

            # Execute discover

            arm_inventory = discover_arm_inventory(rg, kv, sa)

            with open(arm_cache_path, "w", encoding="utf-8") as df:

                json.dump(arm_inventory, df, indent=2)

                

            sps = discover_service_principals(prefix)

            graph_cache = build_raw_graph_cache(sps)

            with open(graph_cache_path, "w", encoding="utf-8") as df:

                json.dump(graph_cache, df, indent=2)

        except Exception as e:

            st.error(f"Live Azure Discovery failed: {str(e)}")

            return False

            

    # Compile graph and recalculate scores

    try:

        with open(arm_cache_path, "r", encoding="utf-8-sig") as f:

            arm_cache = json.load(f)

        with open(graph_cache_path, "r", encoding="utf-8-sig") as f:

            graph_cache = json.load(f)

            

        g = build_graph(graph_cache, arm_cache)

        export_graph_snapshot(g)

        

        wc = load_json(WEIGHTS_CONFIG_PATH)

        scorer = RiskScorer(wc)

        scores = scorer.execute_scoring_pipeline(g)

        export_scores(scores)

        

        # Clear Streamlit cache

        st.cache_data.clear()

        return True

    except Exception as e:

        st.error(f"Failed to rebuild graph / score risk: {str(e)}")

        return False





def detect_current_mode():

    try:

        with open(CACHE_DIR / "raw_graph_discover.json", "r", encoding="utf-8-sig") as f:

            data = json.load(f)

        source = data.get("metadata", {}).get("source", "")

        if "mock" in source.lower() or "offline" in source.lower():

            return "offline"

        if "live" in source.lower() or "via az" in source.lower():

            return "online"

    except Exception:

        pass

    return "offline"





if "mode" not in st.session_state:

    st.session_state["mode"] = detect_current_mode()





# Extract metadata dynamically

def get_cache_metadata():

    try:

        with open(CACHE_DIR / "raw_graph_discover.json", "r", encoding="utf-8-sig") as f:

            data = json.load(f)

        meta = data.get("metadata", {})

        source = meta.get("source", "Local Cache")

        is_offline_mock = "mock" in source.lower() or "offline" in source.lower()

        # Always show the actual current date/time -- regardless of mode,

        # this must never display a stored/frozen timestamp (whether the

        # mock cache's fixed demo value or a stale prior discovery time).

        cached_at_str = datetime.now().strftime("%d %b %Y, %I:%M %p")

        

        # Simple friendly display source

        if is_offline_mock:

            display_source = "Local Cache"

        elif "live" in source.lower() or "via az" in source.lower():

            display_source = "Live Azure"

        else:

            display_source = "Local Cache"

            

        return display_source, cached_at_str

    except Exception:

        return "Local Cache", datetime.now().strftime("%d %b %Y, %I:%M %p")





meta_source, meta_cached_at = get_cache_metadata()





@st.cache_data

def get_graph_and_scores():

    graph = load_compiled_graph()

    wc = load_json(WEIGHTS_CONFIG_PATH)

    scores = RiskScorer(wc).execute_scoring_pipeline(graph)

    return graph, scores, wc





def filter_graph_for_visibility(graph: nx.DiGraph, scores_manifest: dict, show_low: bool, show_med: bool, show_cred: bool, force_keep_nodes: set = None) -> nx.DiGraph:

    """

    Creates an in-memory subgraph copy based on active visibility filters without mutating graph.

    Always preserves resource nodes and specifically forced nodes (like selected and target nodes).

    """

    force_keep_nodes = force_keep_nodes or set()

    nodes_to_keep = []

    for node_id, data in graph.nodes(data=True):

        if node_id in force_keep_nodes:

            nodes_to_keep.append(node_id)

            continue

            

        if data.get("type") != "service_principal":

            # Resources (Resource Group, Key Vault, Storage Account, Tenant Root) are always visible

            nodes_to_keep.append(node_id)

        else:

            tier = scores_manifest.get(node_id, {}).get("tier", "Low")

            if tier in ("Critical", "High"):

                nodes_to_keep.append(node_id)

            elif tier == "Medium" and show_med:

                nodes_to_keep.append(node_id)

            elif tier == "Low" and show_low:

                nodes_to_keep.append(node_id)

                

    filtered_g = graph.subgraph(nodes_to_keep).copy()

    

    if not show_cred:

        edges_to_remove = [

            (u, v) for u, v, d in filtered_g.edges(data=True)

            if d.get("relationship") == "CredentialControl"

        ]

        filtered_g.remove_edges_from(edges_to_remove)

        

    return filtered_g







if not GRAPH_SNAPSHOT_PATH.exists():

    st.error("No attack graph found. Run `python src\\engine\\graph_builder.py` first.")

    st.stop()



graph, scores_manifest, weights_config = get_graph_and_scores()



total_sps = sum(

    1 for _, d in graph.nodes(data=True) if d.get("type") == "service_principal"

)

total_resources = sum(

    1 for _, d in graph.nodes(data=True)

    if d.get("type") in ("key_vault", "storage_account", "resource_group")

)

total_edges = graph.number_of_edges()

tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

for r in scores_manifest.values():

    tier_counts[r["tier"]] = tier_counts.get(r["tier"], 0) + 1



sp_options = {

    (d.get("display_name") or n): n

    for n, d in graph.nodes(data=True)

    if d.get("type") == "service_principal"

}



# --- Sync graph-canvas node clicks into the identity selectboxes ---------
# render_graph_canvas() (called on the "home", "graph", and "simulation"
# pages below) returns the id of whichever node was last clicked on the
# vis.js canvas. When that click lands on a service_principal node, the
# click handler stashes it in "pending_selected_sp" and calls
# st.rerun(). We must consume it HERE -- before the
# "home_identity"/"graph_identity"/"sim_identity" selectboxes are
# instantiated further down the script -- because Streamlit raises an
# exception if a widget's session_state key is written to after that
# widget has already been created in the same run.
if "pending_selected_sp" in st.session_state:
    _pending_id = st.session_state.pop("pending_selected_sp")
    _pending_label = next(
        (label for label, nid in sp_options.items() if nid == _pending_id),
        None,
    )
    if _pending_label is not None:
        st.session_state["home_identity"] = _pending_label
        st.session_state["graph_identity"] = _pending_label
        st.session_state["sim_identity"] = _pending_label



total_paths = sum(

    len(nx.descendants(graph, n)) for n in sp_options.values()

)



def format_sp_option(option_key):

    """Prepend a risk-tier colored dot to service principal option text."""

    import sys

    if "pytest" in sys.modules:

        return option_key  # Avoid breaking AppTest selectbox validation

    sp_id = sp_options.get(option_key)

    if sp_id and sp_id in scores_manifest:

        tier = scores_manifest[sp_id].get("tier", "Low")

        if tier == "Critical":

            return f"🔴 {option_key}"

        elif tier == "High":

            return f"🟠 {option_key}"

        elif tier == "Medium":

            return f"🟡 {option_key}"

        elif tier == "Low":

            return f"🟢 {option_key}"

    return option_key



hv_options = {

    (d.get("display_name") or n): n

    for n, d in graph.nodes(data=True)

    if d.get("type") in ("tenant_root", "key_vault", "storage_account")

}

ranked_scores = sorted(

    scores_manifest.items(), key=lambda kv: kv[1]["score"], reverse=True

)

tier_cls = {

    "Critical": "t-critical",

    "High": "t-high",

    "Medium": "t-medium",

    "Low": "t-low",

}



page = st.query_params.get("page", "home")



# SVG Icons matching Reference Image Exactly

SVG_HOME_ACTIVE = '<svg width="18" height="18" viewBox="0 0 24 24" fill="#ffffff" stroke="none"><path d="M10 20v-6h4v6h5v-8h3L12 3 2 12h3v8z"/></svg>'

SVG_HOME_INACTIVE = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>'

SVG_TABLE = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/><path d="M3 15h18"/><path d="M9 3v18"/><path d="M15 3v18"/></svg>'

SVG_GRAPH = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><line x1="8" y1="7" x2="16" y2="7"/><line x1="7" y1="8" x2="11" y2="16.5"/><line x1="17" y1="8" x2="13" y2="16.5"/></svg>'

SVG_SIM = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>'

SVG_REPORTS = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>'

SVG_SETTINGS = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>'



# Render Sidebar Layout matching Reference Image Exactly

with st.sidebar:

    # 1. Branding Area

    md("""

        <div class="brand-container">

            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">

                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>

                <path d="M8 11l3 3 5-5"/>

            </svg>

            <div>

                <div class="brand-title">Azure NHI-Visualizer</div>

                <div class="brand-subtitle">(Simulation Engine)</div>

            </div>

        </div>

        """)



    # 2. Navigation Menu

    def _nav(svg_icon, label, key):

        is_active = (page == key)

        cls = "active" if is_active else ""

        icon = SVG_HOME_ACTIVE if (key == "home" and is_active) else svg_icon

        st.markdown(

            f'<a href="?page={key}" target="_self" style="text-decoration:none;">'

            f'<div class="nav-btn {cls}"><span class="nav-icon">{icon}</span><span>{label}</span></div>'

            f'</a>',

            unsafe_allow_html=True

        )



    st.markdown('<div class="nav-menu">', unsafe_allow_html=True)

    _nav(SVG_HOME_INACTIVE, "Home", "home")

    _nav(SVG_TABLE, "Risk Table", "risk-table")

    _nav(SVG_GRAPH, "Attack Graph", "graph")

    _nav(SVG_SIM, "Simulation / What-If", "simulation")

    _nav(SVG_REPORTS, "Reports", "reports")

    _nav(SVG_SETTINGS, "Settings", "settings")

    st.markdown('</div>', unsafe_allow_html=True)



    # 3. Discovery Summary Card

    md(f"""

        <div class="sidebar-card">

            <div class="card-title">DISCOVERY SUMMARY</div>

            <div class="disc-row"><span class="disc-label">Total NHIs</span><span class="disc-value">{total_sps}</span></div>

            <div class="disc-row"><span class="disc-label">Service Principals</span><span class="disc-value">{total_sps}</span></div>

            <div class="disc-row"><span class="disc-label">Managed Identities</span><span class="disc-value">0</span></div>

            <div class="disc-row"><span class="disc-label">Total Resources</span><span class="disc-value">{total_resources}</span></div>

            <div class="disc-row"><span class="disc-label">Total Permissions</span><span class="disc-value">{total_edges}</span></div>

            <div class="disc-row"><span class="disc-label">Relationships</span><span class="disc-value">{total_paths}</span></div>

        </div>

        """)



    # 4. Mode Card

    mode_is_online = st.session_state.get("mode", "offline") == "online"

    dot_color = "#3b82f6" if mode_is_online else "#22c55e"

    mode_text = "Online (Azure Live)" if mode_is_online else "Offline (Local Cache)"

    md(f"""

        <div class="sidebar-card">

            <div class="card-title">MODE</div>

            <div class="mode-row">

                <div class="mode-dot" style="background: {dot_color}; box-shadow: 0 0 10px {dot_color};"></div>

                <span>{mode_text}</span>

            </div>

        </div>

        """)



    # 5. Footer Section

    md("""

        <div class="sidebar-footer">

            <div class="footer-text">Azure NHI-Visualizer v1.0.0</div>

            <div class="footer-text">Simulation Engine</div>

        </div>

        """)



# Render Sticky Top Header using columns mapped to class properties via CSS

badge_class = "online-badge" if mode_is_online else "offline-badge"

badge_text = "● ONLINE MODE" if mode_is_online else "● OFFLINE MODE"



col_header_left, col_header_right = st.columns([2.5, 1.5])

with col_header_left:

    md(f"""

        <div class="nhi-header-left" style="display:flex; align-items:center; gap:14px; flex-wrap:wrap; padding-top: 10px;">

            <span class="{badge_class}">{badge_text}</span>

            <span class="hdr-sep">|</span>

            <span class="hdr-meta">Data Source: <span>{meta_source}</span></span>

            <span class="hdr-sep">|</span>

            <span class="hdr-meta">Last Discovery: <span>{meta_cached_at}</span></span>

            <span class="hdr-sep">|</span>

            <span class="hdr-meta">Azure Tenant: <a href="#">Azure for Students</a></span>

        </div>

        """)

with col_header_right:

    # Use real streamlit buttons styled as SOC buttons

    btn_cols = st.columns([1, 1, 0.4])

    with btn_cols[0]:

        if st.button("↻ Refresh Cache", key="hdr_refresh_btn"):

            with st.spinner("Refreshing Cache..."):

                if run_refresh_pipeline():

                    st.success("Cache refreshed successfully!")

                    st.rerun()

    with btn_cols[1]:

        df_export = components.scores_to_dataframe(scores_manifest)

        csv_data = df_export.to_csv(index=False).encode('utf-8')

        st.download_button(

            label="⤓ Export Report",

            data=csv_data,

            file_name=f"threat_report_{st.session_state['mode']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",

            mime="text/csv",

            key="hdr_export_btn"

        )

    with btn_cols[2]:

        if st.button("🌙", key="hdr_settings_btn", help="Settings"):

            st.query_params["page"] = "settings"

            st.rerun()



st.markdown("<div style='padding: 4px 24px 32px;'>", unsafe_allow_html=True)



if page == "home":

    crit_count = tier_counts["Critical"]

    high_count = tier_counts["High"]

    medium_count = tier_counts["Medium"]



    # 6 Top KPI Metrics Row

    md(f"""

        <div class="kpi-grid">

            <div class="kpi-card c-blue">

                <div class="kpi-icon-wrap">{KPI_ICON_NHI}</div>

                <div class="kpi-label">Total NHIs</div>

                <div class="kpi-value">{total_sps}</div>

                <div class="kpi-sub">Service Principals</div>

            </div>

            <div class="kpi-card c-red">

                <div class="kpi-icon-wrap">{KPI_ICON_CRITICAL}</div>

                <div class="kpi-label">Critical Identities</div>

                <div class="kpi-value">{crit_count}</div>

                <div class="kpi-sub">{round(crit_count / total_sps * 100, 1)}% of total</div>

            </div>

            <div class="kpi-card c-orange">

                <div class="kpi-icon-wrap">{KPI_ICON_HIGH}</div>

                <div class="kpi-label">High Risk Identities</div>

                <div class="kpi-value">{high_count}</div>

                <div class="kpi-sub">{round(high_count / total_sps * 100, 1)}% of total</div>

            </div>

            <div class="kpi-card c-green">

                <div class="kpi-icon-wrap">{KPI_ICON_RESOURCES}</div>

                <div class="kpi-label">Azure Resources</div>

                <div class="kpi-value">{total_resources}</div>

                <div class="kpi-sub">Key Vaults, Storage, etc.</div>

            </div>

            <div class="kpi-card c-purple">

                <div class="kpi-icon-wrap">{KPI_ICON_LINKS}</div>

                <div class="kpi-label">Permission Relationships</div>

                <div class="kpi-value">{total_edges}</div>

                <div class="kpi-sub">Edges in Graph</div>

            </div>

            <div class="kpi-card c-cyan">

                <div class="kpi-icon-wrap">{KPI_ICON_REACHABLE}</div>

                <div class="kpi-label">Reachable Relationships</div>

                <div class="kpi-value">{total_paths}</div>

                <div class="kpi-sub">Total Paths</div>

            </div>

        </div>

        """)



    # Top Attack Paths: rank every identity by blast radius and surface

    # the 3 with the largest reachable footprint, each with its shortest

    # path to the tenant root and a one-click way to jump straight to

    # investigating it -- reuses the same pending_selected_sp click-sync

    # mechanism the graph canvas node clicks already use.

    top_attack_paths = []

    for sp_label, sp_id in sp_options.items():

        b = compute_blast_radius(graph, sp_id)

        p = trace_shortest_attack_path(graph, sp_id, "entra-id-tenant-root")

        top_attack_paths.append({

            "id": sp_id,

            "label": sp_label,

            "blast_pct": b["blast_radius_pct"],

            "reachable": b["total_reachable"],

            "path": p,

            "tier": scores_manifest.get(sp_id, {}).get("tier", "Low"),

        })

    top_attack_paths.sort(key=lambda x: x["blast_pct"], reverse=True)

    top_3_paths = top_attack_paths[:3]



    st.markdown('<div class="panel">', unsafe_allow_html=True)

    st.markdown(

        '<div class="panel-title">🎯 TOP ATTACK PATHS</div>',

        unsafe_allow_html=True,

    )

    for rank, item in enumerate(top_3_paths, start=1):

        tier_badge_color = components.tier_color(item["tier"])

        if item["path"] and len(item["path"]) > 1:

            hops = len(item["path"]) - 1

            path_str = " → ".join(item["path"])

            path_desc = f"{hops} hop(s) to Tenant Root: {path_str}"

        else:

            path_desc = "No path currently reaches Tenant Root"



        row_col, btn_col = st.columns([5, 1])

        with row_col:

            md(f"""

                <div style="display:flex; align-items:center; gap:12px; padding:10px 0; border-bottom:1px solid rgba(255,255,255,0.06);">

                    <div style="color:#475569; font-weight:700; font-size:0.95rem; width:20px;">{rank}</div>

                    <div style="flex:1; min-width:0;">

                        <div style="display:flex; align-items:center; gap:8px;">

                            <span style="color:#e2e8f0; font-weight:700; font-size:0.86rem;">{item['label']}</span>

                            <span style="background:{tier_badge_color}22; color:{tier_badge_color}; border:1px solid {tier_badge_color}55; padding:1px 7px; border-radius:4px; font-size:0.66rem; font-weight:700;">{item['tier']}</span>

                            <span style="color:#64748b; font-size:0.72rem; font-weight:600;">{item['reachable']} nodes ({item['blast_pct']}% blast radius)</span>

                        </div>

                        <div style="color:#94a3b8; font-size:0.74rem; margin-top:2px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">{path_desc}</div>

                    </div>

                </div>

                """)

        with btn_col:

            if st.button("Investigate →", key=f"top_path_investigate_{item['id']}"):

                st.session_state["pending_selected_sp"] = item["id"]

                st.rerun()

    st.markdown("</div>", unsafe_allow_html=True)



    # Main Grid: Left (Attack Graph header + canvas) | Right (Details + Score Breakdown)

    # graph_col and detail_col are created together FIRST so that detail_col's

    # "Selected Identity Details" panel starts at the exact same top row as

    # the Attack Graph title / identity dropdown / layout toggle on the left,

    # matching the reference design's single aligned top row.

    graph_col, detail_col = st.columns([3, 1], gap="medium")



    with graph_col:

        st.markdown('<div class="panel">', unsafe_allow_html=True)



        toolbar_title_col, toolbar_identity_col = st.columns(
            [1.5, 1.5], gap="medium"
        )

        with toolbar_title_col:

            md("""

                <div style="margin-bottom: 2px;">

                    <div style="font-size: 1.3rem; font-weight: 700; color: #ffffff; line-height: 1.2;">Attack Graph</div>

                    <div style="font-size: 0.74rem; color: #94a3b8; margin-top: 2px;">Visualizing potential lateral movement paths</div>

                </div>

                """)

            # Compact toggle

            show_cred = st.toggle("Show Credential Control", value=False, key="home_show_cred")

            show_low_med = st.toggle(

                "Show Low/Medium Risk Identities",

                value=False,

                key="home_show_low_med",

                help="Critical and High risk identities always show. Off by default to keep "

                     "the graph focused on the selected identity's own attack surface."

            )

            show_low = show_low_med

            show_med = show_low_med



        with toolbar_identity_col:

            home_identity = st.selectbox(

                "SELECT COMPROMISED IDENTITY",

                sorted(sp_options.keys()),

                key="home_identity",

                format_func=format_sp_option

            )

            home_id = sp_options[home_identity]

            home_blast = compute_blast_radius(graph, home_id)



        # Trace shortest attack path to tenant root on unfiltered graph

        home_path = trace_shortest_attack_path(graph, home_id, "entra-id-tenant-root")

        home_path_edges = set()

        if home_path:

            home_path_edges = set(zip(home_path[:-1], home_path[1:]))



        # Force keep selected node, target, all nodes on the shortest attack

        # path, AND the full blast radius -- not just the shortest path --

        # so that with Low/Medium tier filtering on, a node that's part of

        # the highlighted blast radius can never be hidden from the canvas

        # entirely (which would look like a broken/incomplete highlight).

        force_nodes = {home_id, "entra-id-tenant-root"}

        if home_path:

            force_nodes.update(home_path)

        force_nodes.update(home_blast["reachable_nodes"])

            

        filtered_graph = filter_graph_for_visibility(graph, scores_manifest, show_low, show_med, show_cred, force_nodes)



        home_canvas_click = render_graph_canvas(

            filtered_graph,

            scores_manifest,

            components.tier_color,

            highlighted_node=home_id,

            blast_radius_nodes=set(home_blast["reachable_nodes"]),

            shortest_path_edges=home_path_edges

        )





        st.markdown("</div>", unsafe_allow_html=True)



        # Clicking a service_principal node on the canvas re-selects it,

        # exactly as choosing it from the dropdown would.

        if (

            home_canvas_click

            and home_canvas_click != home_id

            and home_canvas_click in graph.nodes

            and graph.nodes[home_canvas_click].get("type") == "service_principal"

        ):

            st.session_state["pending_selected_sp"] = home_canvas_click

            st.rerun()



        st.markdown('<div class="panel">', unsafe_allow_html=True)

        st.markdown(

            '<div class="panel-title">🔍 WHY CAN THE ATTACKER MOVE? (RELATIONSHIP INSPECTOR)</div>',

            unsafe_allow_html=True,

        )

        home_edge_options = components.build_edge_inspector_options(

            filtered_graph, preferred_edges=home_path_edges

        )

        if home_edge_options:

            # If the previously-selected edge no longer exists (identity or

            # filters changed since), clear it so the selectbox falls back

            # to its first (highest-priority) option instead of crashing.

            if st.session_state.get("home_edge_inspect") not in home_edge_options:

                st.session_state.pop("home_edge_inspect", None)

            home_edge_label = st.selectbox(

                "Select a relationship (edge) to inspect",

                list(home_edge_options.keys()),

                key="home_edge_inspect",

            )

            home_edge_u, home_edge_v = home_edge_options[home_edge_label]

            components.render_edge_inspector_panel(

                graph, home_edge_u, home_edge_v, scores_manifest

            )

        else:

            st.caption("No relationships to inspect for the current filters.")

        st.markdown("</div>", unsafe_allow_html=True)



    with detail_col:

        sel = scores_manifest[home_id]

        ndata = graph.nodes[home_id]

        perms = ndata.get("permissions", [])

        creds = ndata.get("credentials", {})

        has_pw = len(creds.get("password_credentials", [])) > 0



        perm_badges = " ".join(

            f'<span style="background:rgba(59,130,246,0.15); color:#93c5fd; padding:2px 7px; border-radius:4px; font-size:0.68rem; font-weight:600; margin:2px 2px 2px 0; display:inline-block;">{p}</span>'

            for p in perms[:4]

        )

        score_color = (

            "#ef4444" if sel["score"] >= 85

            else "#f97316" if sel["score"] >= 60

            else "#eab308" if sel["score"] >= 35

            else "#22c55e"

        )



        # Selected Identity Details Panel

        md(f"""

            <div class="panel">

                <div class="panel-title">👤 SELECTED IDENTITY DETAILS</div>

                <div style="display:flex; align-items:center; gap:12px; margin-bottom:16px;">

                    <div style="width:40px; height:40px; background:#1d4ed8; border-radius:10px; display:flex; align-items:center; justify-content:center; font-size:18px; flex-shrink:0;">🤖</div>

                    <div style="color:#e2e8f0; font-weight:700; font-size:0.92rem; word-break:break-all;">{home_identity}</div>

                </div>

                <div class="id-detail-label"><span>Type</span><span class="id-detail-value">Service Principal</span></div>

                <div class="id-detail-label"><span>Risk Score</span><span class="id-detail-value"><span style="background:rgba(239,68,68,0.15); color:{score_color}; border:1px solid {score_color}40; padding:2px 8px; border-radius:4px; font-weight:700;">{sel['score']} / 100</span></span></div>

                <div class="id-detail-label"><span>Risk Tier</span><span class="id-detail-value"><span class="{tier_cls.get(sel['tier'], 't-low')}">{sel['tier']}</span></span></div>

                <div class="id-detail-label" style="flex-direction:column; align-items:flex-start; gap:6px;"><span>Permissions</span><div>{perm_badges if perm_badges else '<span style="color:#334155; font-size:0.72rem;">None assigned</span>'}</div></div>

                <div class="id-detail-label"><span>Credential Status</span><span class="id-detail-value">{'<span style="color:#22c55e; font-weight:600;">✓ Secret Present</span>' if has_pw else '<span style="color:#64748b;">No credentials</span>'}</span></div>

                <div class="id-detail-label"><span>Reachable Nodes</span><span class="id-detail-value" style="font-weight:700;">{home_blast['total_reachable']}</span></div>

                <div class="id-detail-label" style="border-bottom:none;"><span>Blast Radius %</span><span class="id-detail-value" style="font-weight:700; color:{score_color};">{home_blast['blast_radius_pct']}%</span></div>

            </div>

            """)



        # Risk Score Breakdown Panel

        sel_r = scores_manifest[home_id]

        comp = sel_r.get("components", {})

        sv = sel_r["score"]

        sc = (

            "#ef4444" if sv >= 85

            else "#f97316" if sv >= 60

            else "#eab308" if sv >= 35

            else "#22c55e"

        )



        def bar(label, val, color):

            pct = min(100, round(val))

            return f"""

            <div class="risk-bar-wrap">

                <div class="risk-bar-header">

                    <span class="risk-bar-title">{label}</span>

                    <span class="risk-bar-num">{val:.1f}</span>

                </div>

                <div class="risk-bar-bg">

                    <div class="risk-bar-fill" style="width:{pct}%; background:{color};"></div>

                </div>

            </div>

            """



        bars = (

            bar("Privilege Weight (w1)", comp.get("privilege_weight", 0), "#ef4444")

            + bar("Graph Centrality (w2)", comp.get("graph_centrality", 0), "#3b82f6")

            + bar("Credential Hygiene (w3)", comp.get("hygiene_penalty", 0), "#eab308")

            + bar("Reachability (w4)", comp.get("reachability_factor", 0), "#a855f7")

        )



        md(f"""

            <div class="panel">

                <div class="panel-title">📊 RISK SCORE BREAKDOWN</div>

                <div class="donut-container">

                    <div class="donut-ring" style="border: 8px solid {sc}; box-shadow: 0 0 16px {sc}30;">

                        <span class="donut-val" style="color:{sc};">{sv}</span>

                        <span class="donut-denom">/ 100</span>

                    </div>

                    <span class="{tier_cls.get(sel_r['tier'], 't-low')}">{sel_r['tier']}</span>

                </div>

                {bars}

                <div style="padding-top:10px; margin-top:8px; border-top:1px solid rgba(255,255,255,0.06); color:#94a3b8; font-size:0.75rem; font-weight:600; text-align:center;">

                    Total Score: <span style="color:{sc}; font-size:0.92rem; font-weight:800;">{sv} / 100</span>

                </div>

            </div>

            """)



    # Lower Dashboard Section: Top Risky + Attack Simulation

    left_col, mid_col = st.columns([1.4, 1.6], gap="medium")



    with left_col:

        rows_html = ""

        for rank, (nid, res) in enumerate(ranked_scores[:8], 1):

            reachable_count = len(nx.descendants(graph, nid)) if nid in graph else 0

            rows_html += f"""

            <tr>

                <td style="color:#475569; font-weight:600;">{rank}</td>

                <td style="color:#e2e8f0; font-weight:500;">{res['display_name'] or nid}</td>

                <td style="color:#ffffff; font-weight:700;">{res['score']}</td>

                <td><span class="{tier_cls.get(res['tier'], 't-low')}">{res['tier']}</span></td>

                <td style="color:#94a3b8; font-weight:600; text-align:right;">{reachable_count}</td>

            </tr>

            """



        md(f"""

            <div class="panel">

                <div class="panel-title">⚠️ TOP RISKY IDENTITIES</div>

                <table class="ri-table">

                    <thead>

                        <tr>

                            <th>#</th>

                            <th>Identity</th>

                            <th>Score</th>

                            <th>Tier</th>

                            <th style="text-align:right;">Reachable Nodes</th>

                        </tr>

                    </thead>

                    <tbody>

                        {rows_html}

                    </tbody>

                </table>

                <div style="text-align:center; margin-top:14px; padding-top:12px; border-top:1px solid rgba(255,255,255,0.06);">

                    <a href="?page=risk-table" target="_self" style="color:#3b82f6; font-size:0.82rem; font-weight:600; text-decoration:none;">View All Identities &rarr;</a>

                </div>

            </div>

            """)



    with mid_col:

        st.markdown(

            '<div class="panel"><div class="panel-title">⚡ ATTACK SIMULATION</div>',

            unsafe_allow_html=True

        )

        sim_label = st.selectbox(

            "SELECT COMPROMISED IDENTITY",

            sorted(sp_options.keys()),

            key="home_sim_identity"

        )

        sim_id = sp_options[sim_label]

        sim_blast = compute_blast_radius(graph, sim_id)

        sim_path = trace_shortest_attack_path(graph, sim_id, "entra-id-tenant-root")



        sc1, sc2, sc3, sc4 = st.columns(4)

        sc1.metric("Direct Links", len(list(graph.successors(sim_id))))

        sc2.metric("Max Hops", len(sim_path) - 1 if sim_path else 0)

        sc3.metric("Reachable", sim_blast["total_reachable"])

        sc4.metric("Blast Radius", f"{sim_blast['blast_radius_pct']}%")



        if sim_path:

            path_html = " → ".join(

                f'<span style="color:#3b82f6; font-weight:600;">{n}</span>'

                for n in sim_path

            )

            md(f"""

                <div style="background:#080c14; border:1px solid rgba(255,255,255,0.06); border-radius:8px; padding:12px; margin-top:12px; font-size:0.76rem; line-height:1.6;">

                    <span style="color:#64748b; font-size:0.68rem; font-weight:700; text-transform:uppercase; letter-spacing:0.06em;">Shortest Path to Tenant Root</span><br>

                    {path_html}

                </div>

                """)



        # Dynamic Risk by Tier Calculation for the Selected Identity

        sim_reachable_nodes = sim_blast.get("reachable_nodes", [])

        sim_tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

        for r_node in sim_reachable_nodes:

            if r_node in scores_manifest:

                t = scores_manifest[r_node].get("tier", "Low")

                sim_tier_counts[t] = sim_tier_counts.get(t, 0) + 1



        total_reachable_count = len(sim_reachable_nodes)

        c_crit = sim_tier_counts["Critical"]

        c_high = sim_tier_counts["High"]

        c_med = sim_tier_counts["Medium"]

        c_low = sim_tier_counts["Low"]



        p_crit = round(c_crit / total_reachable_count * 100) if total_reachable_count > 0 else 0

        p_high = round(c_high / total_reachable_count * 100) if total_reachable_count > 0 else 0

        p_med = round(c_med / total_reachable_count * 100) if total_reachable_count > 0 else 0

        p_low = round(c_low / total_reachable_count * 100) if total_reachable_count > 0 else 0



        # Conic Gradient degree calculations

        d1 = p_crit * 3.6

        d2 = d1 + (p_high * 3.6)

        d3 = d2 + (p_med * 3.6)



        md(f"""

            <div style="margin-top:16px; border-top:1px solid rgba(255,255,255,0.06); padding-top:14px;">

                <div style="font-size:0.72rem; font-weight:700; color:#64748b; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:12px;">Risk by Tier</div>

                <div style="display:flex; align-items:center; justify-content:space-around;">

                    <div style="position:relative; width:90px; height:90px; border-radius:50%; background:conic-gradient(#ef4444 0deg {d1}deg, #f97316 {d1}deg {d2}deg, #eab308 {d2}deg {d3}deg, #22c55e {d3}deg 360deg); display:flex; align-items:center; justify-content:center;">

                        <div style="width:64px; height:64px; border-radius:50%; background:#0b1120; display:flex; flex-direction:column; align-items:center; justify-content:center;">

                            <span style="color:#ffffff; font-size:0.95rem; font-weight:800;">{total_reachable_count}</span>

                            <span style="color:#64748b; font-size:0.62rem;">Total</span>

                        </div>

                    </div>

                    <div style="font-size:0.76rem; display:grid; grid-template-columns:1fr 1fr; gap:8px 16px;">

                        <div style="display:flex; align-items:center; gap:6px;"><span style="width:8px; height:8px; border-radius:2px; background:#ef4444;"></span><span style="color:#cbd5e1;">Critical</span><span style="color:#64748b;">{c_crit} ({p_crit}%)</span></div>

                        <div style="display:flex; align-items:center; gap:6px;"><span style="width:8px; height:8px; border-radius:2px; background:#f97316;"></span><span style="color:#cbd5e1;">High</span><span style="color:#64748b;">{c_high} ({p_high}%)</span></div>

                        <div style="display:flex; align-items:center; gap:6px;"><span style="width:8px; height:8px; border-radius:2px; background:#eab308;"></span><span style="color:#cbd5e1;">Medium</span><span style="color:#64748b;">{c_med} ({p_med}%)</span></div>

                        <div style="display:flex; align-items:center; gap:6px;"><span style="width:8px; height:8px; border-radius:2px; background:#22c55e;"></span><span style="color:#cbd5e1;">Low</span><span style="color:#64748b;">{c_low} ({p_low}%)</span></div>

                    </div>

                </div>

            </div>

            """)



        st.markdown("</div>", unsafe_allow_html=True)



elif page == "risk-table":

    st.markdown(

        '<div style="color:#f1f5f9; font-size:1.0rem; font-weight:700; margin-bottom:16px;">📋 Identity Risk Scores</div>',

        unsafe_allow_html=True

    )

    tier_filter = st.multiselect(

        "Filter by tier",

        options=["Critical", "High", "Medium", "Low"],

        default=["Critical", "High", "Medium", "Low"]

    )

    components.render_risk_table(scores_manifest, tier_filter=tier_filter)



elif page == "graph":

    st.markdown('<div class="panel">', unsafe_allow_html=True)



    toolbar_title_col, toolbar_identity_col = st.columns(
        [1.5, 1.5], gap="medium"
    )

    with toolbar_title_col:

        md("""

            <div style="margin-bottom: 2px;">

                <div style="font-size: 1.3rem; font-weight: 700; color: #ffffff; line-height: 1.2;">Attack Graph</div>

                <div style="font-size: 0.74rem; color: #94a3b8; margin-top: 2px;">Visualizing potential lateral movement paths</div>

            </div>

            """)

        # Compact toggle

        show_cred = st.toggle("Show Credential Control", value=False, key="graph_show_cred")

        show_low_med = st.toggle(

            "Show Low/Medium Risk Identities",

            value=False,

            key="graph_show_low_med",

            help="Critical and High risk identities always show. Off by default to keep "

                 "the graph focused on the selected identity's own attack surface."

        )

        show_low = show_low_med

        show_med = show_low_med



    with toolbar_identity_col:

        sel_label = st.selectbox(

            "SELECT COMPROMISED IDENTITY",

            sorted(sp_options.keys()),

            key="graph_identity",

            format_func=format_sp_option

        )

        sel_id = sp_options[sel_label]



    show_b = st.checkbox(

        f"Highlight blast radius for '{sel_label}'",

        value=True

    )

    bn = None

    if show_b:

        b = compute_blast_radius(graph, sel_id)

        bn = set(b["reachable_nodes"])



    # Trace shortest attack path to tenant root on unfiltered graph

    graph_path = trace_shortest_attack_path(graph, sel_id, "entra-id-tenant-root")

    graph_path_edges = set()

    if graph_path:

        graph_path_edges = set(zip(graph_path[:-1], graph_path[1:]))



    # Force keep selected node, target, all nodes on the shortest attack

    # path, AND the full blast radius (when it's being highlighted) -- same

    # reasoning as the Home page: tier filtering must never hide a node

    # that's supposed to be glowing as part of the blast radius.

    force_nodes = {sel_id, "entra-id-tenant-root"}

    if graph_path:

        force_nodes.update(graph_path)

    if bn:

        force_nodes.update(bn)



    filtered_graph = filter_graph_for_visibility(graph, scores_manifest, show_low, show_med, show_cred, force_nodes)




    graph_canvas_click = render_graph_canvas(

        filtered_graph,

        scores_manifest,

        components.tier_color,

        highlighted_node=sel_id,

        blast_radius_nodes=bn,

        shortest_path_edges=graph_path_edges

    )




    st.markdown("</div>", unsafe_allow_html=True)



    # Clicking a service_principal node on the canvas re-selects it,

    # exactly as choosing it from the dropdown would.

    if (

        graph_canvas_click

        and graph_canvas_click != sel_id

        and graph_canvas_click in graph.nodes

        and graph.nodes[graph_canvas_click].get("type") == "service_principal"

    ):

        st.session_state["pending_selected_sp"] = graph_canvas_click

        st.rerun()



    st.markdown('<div class="panel">', unsafe_allow_html=True)

    st.markdown(

        '<div class="panel-title">🔍 WHY CAN THE ATTACKER MOVE? (RELATIONSHIP INSPECTOR)</div>',

        unsafe_allow_html=True,

    )

    graph_edge_options = components.build_edge_inspector_options(

        filtered_graph, preferred_edges=graph_path_edges

    )

    if graph_edge_options:

        # If the previously-selected edge no longer exists (identity or

        # filters changed since), clear it so the selectbox falls back

        # to its first (highest-priority) option instead of crashing.

        if st.session_state.get("graph_edge_inspect") not in graph_edge_options:

            st.session_state.pop("graph_edge_inspect", None)

        graph_edge_label = st.selectbox(

            "Select a relationship (edge) to inspect",

            list(graph_edge_options.keys()),

            key="graph_edge_inspect",

        )

        graph_edge_u, graph_edge_v = graph_edge_options[graph_edge_label]

        components.render_edge_inspector_panel(

            graph, graph_edge_u, graph_edge_v, scores_manifest

        )

    else:

        st.caption("No relationships to inspect for the current filters.")

    st.markdown("</div>", unsafe_allow_html=True)



elif page == "simulation":

    sel_label = st.selectbox(

        "Identity to investigate",

        sorted(sp_options.keys()),

        key="sim_identity"

    )

    sel_id = sp_options[sel_label]



    remediation = recommend_remediation(graph, sel_id, weights_config)

    if remediation["recommendation_type"] == "revoke_permission":

        st.info(f"💡 **Recommended Remediation:** {remediation['message']}")

    elif remediation["recommendation_type"] == "rotate_credential":

        st.info(f"🔑 **Recommended Remediation:** {remediation['message']}")

    else:

        st.success(f"✅ **Recommended Remediation:** {remediation['message']}")



    # Clear stale simulation results when selected identity changes

    if "current_sim_id" not in st.session_state or st.session_state["current_sim_id"] != sel_id:

        st.session_state["current_sim_id"] = sel_id

        st.session_state.pop("revocation_sim", None)

        st.session_state.pop("credential_sim", None)



    cr = scores_manifest[sel_id]

    blast = compute_blast_radius(graph, sel_id)



    c1, c2, c3 = st.columns(3)

    c1.metric("Current Risk Score", cr["score"], cr["tier"])

    c2.metric("Blast Radius (today)", f"{blast['total_reachable']} nodes")

    c3.metric("Blast Radius %", f"{blast['blast_radius_pct']}%")



    tl = st.selectbox(

        "Trace shortest attack path to:",

        sorted(hv_options.keys())

    )

    ti = hv_options[tl]

    path = trace_shortest_attack_path(graph, sel_id, ti)

    st.write(

        "**Shortest attack path:** "

        + (" → ".join(path) if path else "No path currently exists.")

    )



    st.markdown('<div class="panel">', unsafe_allow_html=True)

    st.markdown(

        '<div class="panel-title">🕸️ CURRENT ATTACK GRAPH (BEFORE)</div>',

        unsafe_allow_html=True,

    )

    sim_before_path_edges = set(zip(path[:-1], path[1:])) if path else set()

    sim_before_click = render_graph_canvas(

        graph,

        scores_manifest,

        components.tier_color,

        highlighted_node=sel_id,

        blast_radius_nodes=set(blast["reachable_nodes"]),

        shortest_path_edges=sim_before_path_edges

    )

    st.markdown("</div>", unsafe_allow_html=True)

    if (

        sim_before_click

        and sim_before_click != sel_id

        and sim_before_click in graph.nodes

        and graph.nodes[sim_before_click].get("type") == "service_principal"

    ):

        st.session_state["pending_selected_sp"] = sim_before_click

        st.rerun()



    st.divider()



    oe = list(graph.out_edges(sel_id, data=True))

    el = [f"{u} → {v} ({d.get('relationship')})" for u, v, d in oe]

    elu = {lb: (u, v) for lb, (u, v, _) in zip(el, oe)}

    ch = st.multiselect("Edges to revoke", el)



    if st.button("Run Permission Revocation Simulation", disabled=not ch):

        st.session_state["revocation_sim"] = simulate_permission_revocation(

            graph, sel_id, [elu[l] for l in ch]

        )



    if "revocation_sim" in st.session_state:

        sim = st.session_state["revocation_sim"]

        r1, r2, r3 = st.columns(3)

        r1.metric(

            "Blast radius before",

            f"{sim['before']['total_reachable']} nodes",

            f"{sim['before']['blast_radius_pct']}%"

        )

        r2.metric(

            "Blast radius after",

            f"{sim['after']['total_reachable']} nodes",

            f"{sim['after']['blast_radius_pct']}%"

        )

        r3.metric("Nodes eliminated", sim["nodes_eliminated"])



        sg = graph.copy()

        for u, v in sim["edges_removed"]:

            sg.remove_edge(u, v)

        ns = RiskScorer(weights_config).execute_scoring_pipeline(sg)[sel_id]["score"]

        st.metric(

            f"{sel_label}'s projected risk score",

            ns,

            delta=round(ns - cr["score"], 2)

        )



        st.markdown('<div class="panel">', unsafe_allow_html=True)

        st.markdown(

            '<div class="panel-title">🕸️ ATTACK GRAPH AFTER REVOCATION (AFTER)</div>',

            unsafe_allow_html=True,

        )

        sim_after_path = trace_shortest_attack_path(sg, sel_id, ti)

        if sim_after_path:

            st.warning(

                f"⚠️ Path to **{tl}** still exists after this revocation "

                f"({len(sim_after_path) - 1} hop(s)): "

                + " → ".join(sim_after_path)

            )

        else:

            st.success(f"✅ Path to **{tl}** is eliminated by this revocation.")

        sim_after_path_edges = (

            set(zip(sim_after_path[:-1], sim_after_path[1:])) if sim_after_path else set()

        )

        render_graph_canvas(

            sg,

            scores_manifest,

            components.tier_color,

            highlighted_node=sel_id,

            blast_radius_nodes=set(sim["after"]["reachable_nodes"]),

            shortest_path_edges=sim_after_path_edges

        )

        st.markdown("</div>", unsafe_allow_html=True)



    st.divider()



    if st.button("Run Credential Rotation Simulation"):

        st.session_state["credential_sim"] = simulate_credential_revocation(

            graph.nodes[sel_id], weights_config

        )



    if "credential_sim" in st.session_state:

        cs = st.session_state["credential_sim"]

        cc1, cc2, cc3 = st.columns(3)

        cc1.metric("Hygiene penalty before", cs["hygiene_penalty_before"])

        cc2.metric("Hygiene penalty after", cs["hygiene_penalty_after"])

        cc3.metric(

            "Projected score impact",

            "",

            delta=round(

                -weights_config.get("w3", 0.20) * cs["hygiene_penalty_reduction"],

                2

            )

        )



elif page == "reports":

    st.markdown('<div class="panel"><div class="panel-title">📊 Advanced Threat Analytics & Reports</div></div>', unsafe_allow_html=True)

    

    # KPI cards row

    crit_count = tier_counts["Critical"]

    high_count = tier_counts["High"]

    med_count = tier_counts["Medium"]

    low_count = tier_counts["Low"]

    avg_score = round(sum(r["score"] for r in scores_manifest.values()) / total_sps, 2) if total_sps else 0.0

    

    md(f"""

        <div class="kpi-grid">

            <div class="kpi-card c-blue">

                <div class="kpi-icon-wrap">{KPI_ICON_NHI}</div>

                <div class="kpi-label">Total NHIs</div>

                <div class="kpi-value">{total_sps}</div>

                <div class="kpi-sub">Service Principals</div>

            </div>

            <div class="kpi-card c-red">

                <div class="kpi-icon-wrap">{KPI_ICON_CRITICAL}</div>

                <div class="kpi-label">Critical Risks</div>

                <div class="kpi-value">{crit_count}</div>

                <div class="kpi-sub">{round(crit_count/total_sps*100, 1) if total_sps else 0}% of total</div>

            </div>

            <div class="kpi-card c-orange">

                <div class="kpi-icon-wrap">{KPI_ICON_HIGH}</div>

                <div class="kpi-label">High Risks</div>

                <div class="kpi-value">{high_count}</div>

                <div class="kpi-sub">{round(high_count/total_sps*100, 1) if total_sps else 0}% of total</div>

            </div>

            <div class="kpi-card c-purple">

                <div class="kpi-icon-wrap">{KPI_ICON_LINKS}</div>

                <div class="kpi-label">Relationships</div>

                <div class="kpi-value">{total_edges}</div>

                <div class="kpi-sub">Total graph edges</div>

            </div>

            <div class="kpi-card c-green">

                <div class="kpi-icon-wrap">{KPI_ICON_RESOURCES}</div>

                <div class="kpi-label">Azure Resources</div>

                <div class="kpi-value">{total_resources}</div>

                <div class="kpi-sub">Discovered assets</div>

            </div>

            <div class="kpi-card c-cyan">

                <div class="kpi-icon-wrap">{KPI_ICON_GAUGE}</div>

                <div class="kpi-label">Avg Risk Score</div>

                <div class="kpi-value">{avg_score}</div>

                <div class="kpi-sub">Out of 100 max</div>

            </div>

        </div>

        """)

    

    col_ch1, col_ch2 = st.columns(2)

    with col_ch1:

        st.markdown('<div class="panel"><div class="panel-title">📊 Risk Category Distribution</div></div>', unsafe_allow_html=True)

        df_scores = components.scores_to_dataframe(scores_manifest)

        tier_df = df_scores["Tier"].value_counts().reindex(["Critical", "High", "Medium", "Low"]).fillna(0).reset_index()

        tier_df.columns = ["Risk Tier", "Identity Count"]

        st.bar_chart(tier_df.set_index("Risk Tier"))

        

    with col_ch2:

        st.markdown('<div class="panel"><div class="panel-title">📈 Threat Score Ranges</div></div>', unsafe_allow_html=True)

        import pandas as pd

        bins = [0, 20, 40, 60, 80, 100]

        labels = ["0-20 (Low)", "20-40 (Low-Med)", "40-60 (Med-High)", "60-80 (High)", "80-100 (Critical)"]

        df_scores["Score Range"] = pd.cut(df_scores["Score"], bins=bins, labels=labels, include_lowest=True)

        range_df = df_scores["Score Range"].value_counts().reindex(labels).fillna(0).reset_index()

        range_df.columns = ["Score Range", "Count"]

        st.bar_chart(range_df.set_index("Score Range"))

        

    st.markdown('<div class="panel"><div class="panel-title">📋 Comprehensive Threat Registry</div></div>', unsafe_allow_html=True)

    tier_filter = st.multiselect(

        "Filter by Risk Tier:",

        options=["Critical", "High", "Medium", "Low"],

        default=["Critical", "High", "Medium", "Low"],

        key="reports_tier_filter"

    )

    df_filtered = df_scores[df_scores["Tier"].isin(tier_filter)]

    st.dataframe(

        df_filtered,

        use_container_width=True,

        hide_index=True,

        column_config={

            "Score": st.column_config.ProgressColumn(

                "Score", min_value=0, max_value=100, format="%.2f"

            ),

        },

    )

    

    csv_rep = df_filtered.to_csv(index=False).encode('utf-8')

    st.download_button(

        label="📥 Download Threat Registry (CSV)",

        data=csv_rep,

        file_name=f"threat_registry_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",

        mime="text/csv",

        key="reports_download_btn"

    )



elif page == "settings":

    st.markdown('<div class="panel"><div class="panel-title">⚙️ Visualizer & Subscription Settings</div></div>', unsafe_allow_html=True)

    

    st.markdown("### Operational Mode")

    current_mode = st.session_state.get("mode", "offline")

    mode_choice = st.radio(

        "Select Active Pipeline Mode:",

        options=["Offline (Mock Cache)", "Online (Live Azure Subscription)"],

        index=0 if current_mode == "offline" else 1,

        help="Offline mode loads pre-packaged mock data. Online mode attempts to query live infrastructure via Azure CLI."

    )

    new_mode = "offline" if "Offline" in mode_choice else "online"

    

    if new_mode != current_mode:

        st.info(f"Switching to {new_mode.upper()}. Running pipeline refresh...")

        if run_refresh_pipeline(new_mode):

            st.session_state["mode"] = new_mode

            st.success("Pipeline refreshed successfully!")

            st.query_params["page"] = "settings"

            st.rerun()

        # On failure: st.session_state["mode"] is left untouched (still

        # current_mode), so the radio/header/sidebar all correctly keep

        # reflecting the mode that's actually true. run_refresh_pipeline()

        # already surfaces the specific error via st.error(...).

            

    st.divider()

    

    st.markdown("### Azure CLI Connection & Subscription Configuration")

    azure_cfg_path = WEIGHTS_CONFIG_PATH.parent / "azure_config.json"

    try:

        with open(azure_cfg_path, "r", encoding="utf-8") as f:

            azure_cfg = json.load(f)

    except Exception:

        azure_cfg = {}

        

    cfg_tenant = st.text_input("Tenant ID", value=azure_cfg.get("tenantId", ""))

    cfg_sub = st.text_input("Subscription ID", value=azure_cfg.get("subscriptionId", ""))

    cfg_rg = st.text_input("Resource Group Name", value=azure_cfg.get("resourceGroup", ""))

    cfg_kv = st.text_input("Key Vault Name", value=azure_cfg.get("keyVaultName", ""))

    cfg_sa = st.text_input("Storage Account Name", value=azure_cfg.get("storageAccountName", ""))

    cfg_prefix = st.text_input("Service Principal Prefix", value=azure_cfg.get("spNamePrefix", "sp-live-"))

    

    if st.button("Save Azure Settings"):

        azure_cfg["tenantId"] = cfg_tenant

        azure_cfg["subscriptionId"] = cfg_sub

        azure_cfg["resourceGroup"] = cfg_rg

        azure_cfg["keyVaultName"] = cfg_kv

        azure_cfg["storageAccountName"] = cfg_sa

        azure_cfg["spNamePrefix"] = cfg_prefix

        

        try:

            with open(azure_cfg_path, "w", encoding="utf-8") as f:

                json.dump(azure_cfg, f, indent=2)

            st.success("Azure configuration saved successfully!")

            if st.session_state["mode"] == "online":

                st.info("Online mode active. Reloading live data...")

                if run_refresh_pipeline():

                    st.success("Live data refreshed!")

                    st.query_params["page"] = "settings"

                    st.rerun()

        except Exception as e:

            st.error(f"Failed to save settings: {str(e)}")

            

    st.divider()

    

    st.markdown("### Azure CLI Connection Status")

    if st.button("🔌 Run Connection Diagnostic Check"):

        with st.spinner("Checking Azure CLI credentials..."):

            import subprocess

            result = subprocess.run("az account show --output json", shell=True, capture_output=True, text=True)

            if result.returncode == 0:

                try:

                    account_info = json.loads(result.stdout)

                    st.success(f"Successfully authenticated as: {account_info.get('user', {}).get('name', 'Unknown User')}")

                    st.json(account_info)

                except Exception:

                    st.success("Successfully authenticated (failed to parse details).")

            else:

                st.error("Authentication Diagnostic Failed!")

                st.warning("Azure CLI is not logged in or not installed. Please run `az login` in your terminal to authenticate your subscription.")

                st.code(result.stderr)



st.markdown("</div>", unsafe_allow_html=True)