"""
src/ui/app.py - SOC Dashboard redesign
"""

import sys
from pathlib import Path
from datetime import datetime

import streamlit as st

APP_DIR = Path(__file__).resolve().parent
BASE_DIR = APP_DIR.parents[1]
ENGINE_DIR = BASE_DIR / "src" / "engine"

for _path in (ENGINE_DIR, APP_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from risk_scorer import RiskScorer, load_json, WEIGHTS_CONFIG_PATH
from simulator import (
    GRAPH_SNAPSHOT_PATH, load_compiled_graph, compute_blast_radius,
    trace_shortest_attack_path, simulate_permission_revocation,
    simulate_credential_revocation,
)
import components
from graph_canvas import render_graph_canvas

st.set_page_config(page_title="Azure NHI-Visualizer", layout="wide",
                   initial_sidebar_state="expanded")

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');
html,body,[class*="css"]{font-family:'Inter',sans-serif!important;}
[data-testid="stAppViewContainer"]{background:#0b0f1a!important;}
[data-testid="stHeader"]{background:transparent!important;display:none!important;}
[data-testid="stToolbar"]{display:none!important;}
.main .block-container{padding-top:0!important;padding-left:0!important;padding-right:0!important;max-width:100%!important;}
section[data-testid="stSidebar"]{background:#131929!important;border-right:1px solid rgba(255,255,255,0.06)!important;min-width:220px!important;max-width:220px!important;}
section[data-testid="stSidebar"]>div{padding:0!important;}
[data-testid="collapsedControl"]{display:none!important;}
.nav-btn{display:flex;align-items:center;gap:10px;padding:10px 14px;margin:1px 8px;width:calc(100% - 16px);border:none;border-radius:7px;background:transparent;color:#64748b;font-size:.855rem;font-weight:500;cursor:pointer;text-decoration:none;transition:background .12s,color .12s;font-family:'Inter',sans-serif;box-sizing:border-box;}
.nav-btn:hover{background:rgba(255,255,255,0.05);color:#cbd5e1;}
.nav-btn.active{background:#1d4ed8;color:#ffffff!important;}
.nav-icon{width:18px;text-align:center;font-size:.95rem;}
.disc-section{padding:14px 16px;border-top:1px solid rgba(255,255,255,0.05);}
.disc-title{color:#334155;font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.1em;margin-bottom:10px;}
.disc-row{display:flex;justify-content:space-between;align-items:center;padding:3px 0;}
.disc-label{color:#475569;font-size:.76rem;}
.disc-value{color:#cbd5e1;font-size:.80rem;font-weight:600;}
.mode-section{padding:12px 16px 16px;border-top:1px solid rgba(255,255,255,0.05);}
.mode-row{display:flex;align-items:center;gap:8px;color:#64748b;font-size:.77rem;}
.mode-dot{width:7px;height:7px;border-radius:50%;background:#22c55e;box-shadow:0 0 5px #22c55e;flex-shrink:0;}
.ver-text{color:#293548;font-size:.67rem;margin-top:10px;}
.nhi-header{background:#131929;border-bottom:1px solid rgba(255,255,255,0.06);padding:9px 24px;display:flex;align-items:center;justify-content:space-between;gap:12px;position:sticky;top:0;z-index:999;}
.nhi-header-left{display:flex;align-items:center;gap:18px;flex-wrap:wrap;}
.nhi-header-right{display:flex;align-items:center;gap:8px;flex-shrink:0;}
.offline-badge{background:rgba(34,197,94,0.12);color:#22c55e;border:1px solid rgba(34,197,94,0.28);padding:3px 10px;border-radius:20px;font-size:.70rem;font-weight:700;letter-spacing:.07em;white-space:nowrap;}
.hdr-meta{font-size:.76rem;color:#475569;white-space:nowrap;}
.hdr-meta span{color:#94a3b8;}
.hdr-meta a{color:#3b82f6;text-decoration:none;}
.hdr-btn{background:#1e293b;border:1px solid rgba(255,255,255,0.09);color:#cbd5e1;padding:5px 13px;border-radius:6px;font-size:.78rem;font-weight:500;cursor:pointer;white-space:nowrap;transition:background .12s;font-family:'Inter',sans-serif;}
.hdr-btn:hover{background:#263548;color:#e2e8f0;}
.kpi-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:20px;}
.kpi-card{background:#1c2338;border:1px solid rgba(255,255,255,0.07);border-radius:10px;padding:16px 18px;border-left:3px solid #334155;}
.kpi-card.c-blue{border-left-color:#3b82f6;}
.kpi-card.c-red{border-left-color:#ef4444;}
.kpi-card.c-orange{border-left-color:#f97316;}
.kpi-card.c-green{border-left-color:#22c55e;}
.kpi-card.c-purple{border-left-color:#a855f7;}
.kpi-card.c-cyan{border-left-color:#06b6d4;}
.kpi-icon-wrap{font-size:1.3rem;margin-bottom:8px;}
.kpi-label{color:#64748b;font-size:.70rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;}
.kpi-value{color:#ffffff;font-size:1.85rem;font-weight:800;line-height:1.1;margin:4px 0 2px;}
.kpi-sub{color:#475569;font-size:.71rem;margin-bottom:6px;}
.kpi-delta{font-size:.71rem;}
.kpi-delta.flat{color:#475569;}
.panel{background:#1c2338;border:1px solid rgba(255,255,255,0.07);border-radius:10px;padding:18px;}
.panel-title{color:#94a3b8;font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em;margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid rgba(255,255,255,0.05);}
.t-critical{background:rgba(239,68,68,.15);color:#ef4444;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:700;}
.t-high{background:rgba(249,115,22,.15);color:#f97316;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:700;}
.t-medium{background:rgba(234,179,8,.15);color:#eab308;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:700;}
.t-low{background:rgba(34,197,94,.15);color:#22c55e;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:700;}
.ri-table{width:100%;border-collapse:collapse;}
.ri-table th{color:#334155;font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;padding:6px 8px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.05);}
.ri-table td{padding:9px 8px;font-size:.80rem;color:#cbd5e1;border-bottom:1px solid rgba(255,255,255,0.03);}
.ri-table tr:hover td{background:rgba(255,255,255,0.02);}
.id-detail-label{color:#475569;font-size:.73rem;padding:7px 0;border-bottom:1px solid rgba(255,255,255,0.04);display:flex;justify-content:space-between;align-items:center;}
.id-detail-value{color:#cbd5e1;font-weight:500;text-align:right;max-width:60%;}
div[data-testid="stMetric"]{background:transparent!important;border:none!important;padding:4px 0!important;box-shadow:none!important;}
div[data-testid="stMetricValue"]{color:#ffffff!important;font-weight:700!important;}
div[data-testid="stMetricLabel"]{color:#64748b!important;font-size:0.72rem!important;text-transform:uppercase;letter-spacing:.05em;}
div[data-testid="stVerticalBlockBorderWrapper"]{background:transparent!important;border:none!important;box-shadow:none!important;}
.stButton>button{background:#1d4ed8!important;color:#ffffff!important;border:none!important;border-radius:6px!important;font-weight:600!important;font-size:.84rem!important;padding:8px 18px!important;cursor:pointer!important;transition:background .12s!important;}
.stButton>button:hover:not(:disabled){background:#1e40af!important;}
.stButton>button:disabled{opacity:.4!important;cursor:not-allowed!important;}
div[data-testid="stDataFrame"]{border-radius:8px!important;border:1px solid rgba(255,255,255,0.07)!important;}
.stSelectbox label,.stMultiSelect label,.stRadio label,.stCheckbox label{color:#94a3b8!important;font-size:.82rem!important;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

@st.cache_data
def get_graph_and_scores():
    graph = load_compiled_graph()
    wc    = load_json(WEIGHTS_CONFIG_PATH)
    scores = RiskScorer(wc).execute_scoring_pipeline(graph)
    return graph, scores, wc

if not GRAPH_SNAPSHOT_PATH.exists():
    st.error("No attack graph found. Run `python src\\engine\\graph_builder.py` first.")
    st.stop()

graph, scores_manifest, weights_config = get_graph_and_scores()

total_sps       = sum(1 for _,d in graph.nodes(data=True) if d.get("type")=="service_principal")
total_resources = sum(1 for _,d in graph.nodes(data=True) if d.get("type") in ("key_vault","storage_account","resource_group"))
total_edges     = graph.number_of_edges()
tier_counts     = {"Critical":0,"High":0,"Medium":0,"Low":0}
for r in scores_manifest.values():
    tier_counts[r["tier"]] = tier_counts.get(r["tier"],0)+1

sp_options = {(d.get("display_name") or n):n for n,d in graph.nodes(data=True) if d.get("type")=="service_principal"}
hv_options = {(d.get("display_name") or n):n for n,d in graph.nodes(data=True) if d.get("type") in ("tenant_root","key_vault","storage_account")}
ranked_scores = sorted(scores_manifest.items(), key=lambda kv:kv[1]["score"], reverse=True)
tier_cls = {"Critical":"t-critical","High":"t-high","Medium":"t-medium","Low":"t-low"}

page = st.query_params.get("page","home")

with st.sidebar:
    st.markdown("""
    <div style="padding:18px 16px 14px;border-bottom:1px solid rgba(255,255,255,0.05);">
      <div style="display:flex;align-items:center;gap:10px;">
        <div style="width:32px;height:32px;background:#1d4ed8;border-radius:7px;display:flex;align-items:center;justify-content:center;font-size:15px;flex-shrink:0;">&#x1F6E1;</div>
        <div>
          <div style="color:#e2e8f0;font-size:.88rem;font-weight:700;line-height:1.15;">Azure NHI-Visualizer</div>
          <div style="color:#334155;font-size:.65rem;">(Simulation Engine)</div>
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    def _nav(icon, label, key):
        cls = "active" if page==key else ""
        st.markdown(f'<a href="?page={key}" target="_self" style="text-decoration:none;"><div class="nav-btn {cls}"><span class="nav-icon">{icon}</span><span>{label}</span></div></a>', unsafe_allow_html=True)

    st.markdown("<div style='padding:6px 0;'>", unsafe_allow_html=True)
    _nav("&#x1F3E0;","Home","home")
    _nav("&#x1F4CB;","Risk Table","risk-table")
    _nav("&#x1F578;","Attack Graph","graph")
    _nav("&#x26A1;","Simulation / What-If","simulation")
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(f"""
    <div class="disc-section">
      <div class="disc-title">Discovery Summary</div>
      <div class="disc-row"><span class="disc-label">Total NHIs</span><span class="disc-value">{total_sps}</span></div>
      <div class="disc-row"><span class="disc-label">Service Principals</span><span class="disc-value">{total_sps}</span></div>
      <div class="disc-row"><span class="disc-label">Total Resources</span><span class="disc-value">{total_resources}</span></div>
      <div class="disc-row"><span class="disc-label">Total Permissions</span><span class="disc-value">{total_edges}</span></div>
      <div class="disc-row"><span class="disc-label">Critical</span><span class="disc-value" style="color:#ef4444;">{tier_counts['Critical']}</span></div>
      <div class="disc-row"><span class="disc-label">High Risk</span><span class="disc-value" style="color:#f97316;">{tier_counts['High']}</span></div>
      <div class="disc-row"><span class="disc-label">Medium Risk</span><span class="disc-value" style="color:#eab308;">{tier_counts['Medium']}</span></div>
    </div>
    <div class="mode-section">
      <div class="mode-row"><div class="mode-dot"></div><span>Offline (Local Cache)</span></div>
      <div class="ver-text">Azure NHI-Visualizer v1.0.0</div>
      <div class="ver-text">Simulation Engine</div>
    </div>
    """, unsafe_allow_html=True)

now_str = datetime.now().strftime("%d %b %Y, %I:%M %p")
st.markdown(f"""
<div class="nhi-header">
  <div class="nhi-header-left">
    <span class="offline-badge">&#9679; OFFLINE MODE</span>
    <span class="hdr-meta">Data Source: <span>Local Cache</span></span>
    <span class="hdr-meta">Last Discovery: <span>{now_str}</span></span>
    <span class="hdr-meta">Azure Tenant: <a href="#">Azure for Students</a></span>
  </div>
  <div class="nhi-header-right">
    <button class="hdr-btn">&#8635; Refresh Cache</button>
    <button class="hdr-btn">&#8659; Export Report</button>
  </div>
</div>
""", unsafe_allow_html=True)

st.markdown("<div style='padding:22px 24px 32px;'>", unsafe_allow_html=True)

if page == "home":
    crit_count   = tier_counts["Critical"]
    high_count   = tier_counts["High"]
    medium_count = tier_counts["Medium"]

    st.markdown(f"""
    <div class="kpi-grid">
      <div class="kpi-card c-blue">
        <div class="kpi-icon-wrap">&#x1F465;</div>
        <div class="kpi-label">Total NHIs</div>
        <div class="kpi-value">{total_sps}</div>
        <div class="kpi-sub">Service Principals</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
      <div class="kpi-card c-red">
        <div class="kpi-icon-wrap">&#x1F6A8;</div>
        <div class="kpi-label">Critical Identities</div>
        <div class="kpi-value">{crit_count}</div>
        <div class="kpi-sub">{round(crit_count/total_sps*100,1)}% of total</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
      <div class="kpi-card c-orange">
        <div class="kpi-icon-wrap">&#x26A0;</div>
        <div class="kpi-label">High Risk Identities</div>
        <div class="kpi-value">{high_count}</div>
        <div class="kpi-sub">{round(high_count/total_sps*100,1)}% of total</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
      <div class="kpi-card c-green">
        <div class="kpi-icon-wrap">&#x1F4E6;</div>
        <div class="kpi-label">Azure Resources</div>
        <div class="kpi-value">{total_resources}</div>
        <div class="kpi-sub">Key Vaults, Storage, etc.</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
      <div class="kpi-card c-purple">
        <div class="kpi-icon-wrap">&#x1F517;</div>
        <div class="kpi-label">Permission Relationships</div>
        <div class="kpi-value">{total_edges}</div>
        <div class="kpi-sub">Edges in Graph</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
      <div class="kpi-card c-cyan">
        <div class="kpi-icon-wrap">&#x2197;</div>
        <div class="kpi-label">Medium Risk</div>
        <div class="kpi-value">{medium_count}</div>
        <div class="kpi-sub">{round(medium_count/total_sps*100,1)}% of total</div>
        <div class="kpi-delta flat">&#8212; 0 vs last scan</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    graph_col, detail_col = st.columns([3,1], gap="medium")

    with graph_col:
        st.markdown('<div class="panel"><div class="panel-title">&#x1F578; ATTACK GRAPH (Interactive)</div>', unsafe_allow_html=True)
        lc = st.radio("Layout",["Force-directed","Hierarchical tree"],index=1,horizontal=True,key="home_layout")
        lm = "hierarchical" if lc=="Hierarchical tree" else "physics"
        home_identity = st.selectbox("Selected Identity", sorted(sp_options.keys()), key="home_identity")
        home_id    = sp_options[home_identity]
        home_blast = compute_blast_radius(graph, home_id)
        render_graph_canvas(graph, scores_manifest, components.tier_color,
                            highlighted_node=home_id,
                            blast_radius_nodes=set(home_blast["reachable_nodes"]),
                            layout_mode=lm)
        st.markdown("</div>", unsafe_allow_html=True)

    with detail_col:
        sel   = scores_manifest[home_id]
        ndata = graph.nodes[home_id]
        perms = ndata.get("permissions",[])
        creds = ndata.get("credentials",{})
        has_pw = len(creds.get("password_credentials",[]))>0
        perm_badges = " ".join(f'<span style="background:rgba(59,130,246,.15);color:#93c5fd;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:600;margin:2px 2px 2px 0;display:inline-block;">{p}</span>' for p in perms[:4])
        score_color = "#ef4444" if sel["score"]>=85 else "#f97316" if sel["score"]>=60 else "#eab308" if sel["score"]>=35 else "#22c55e"
        st.markdown(f"""
        <div class="panel">
          <div class="panel-title">&#x1F464; SELECTED IDENTITY DETAILS</div>
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px;">
            <div style="width:36px;height:36px;background:#1d4ed8;border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:16px;flex-shrink:0;">&#x1F916;</div>
            <div style="color:#e2e8f0;font-weight:600;font-size:.88rem;">{home_identity}</div>
          </div>
          <div class="id-detail-label"><span>Type</span><span class="id-detail-value">Service Principal</span></div>
          <div class="id-detail-label"><span>Risk Score</span><span class="id-detail-value"><span style="background:rgba(239,68,68,.15);color:{score_color};padding:2px 8px;border-radius:4px;font-weight:700;">{sel['score']} / 100</span></span></div>
          <div class="id-detail-label"><span>Risk Tier</span><span class="id-detail-value"><span class="{tier_cls.get(sel['tier'],'t-low')}">{sel['tier']}</span></span></div>
          <div class="id-detail-label" style="flex-direction:column;align-items:flex-start;gap:6px;"><span>Permissions</span><div style="margin-top:4px;">{perm_badges if perm_badges else '<span style="color:#334155;font-size:.72rem;">None assigned</span>'}</div></div>
          <div class="id-detail-label"><span>Credential Status</span><span class="id-detail-value">{'<span style="color:#22c55e;">&#x2713; Secret Present</span>' if has_pw else '<span style="color:#64748b;">No credentials</span>'}</span></div>
          <div class="id-detail-label"><span>Reachable Nodes</span><span class="id-detail-value">{home_blast['total_reachable']}</span></div>
          <div class="id-detail-label" style="border-bottom:none;"><span>Blast Radius %</span><span class="id-detail-value">{home_blast['blast_radius_pct']}%</span></div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='height:20px;'></div>", unsafe_allow_html=True)
    left_col, mid_col, right_col = st.columns([1.3,1.3,1.0], gap="medium")

    with left_col:
        rows_html = ""
        for rank,(nid,res) in enumerate(ranked_scores[:8],1):
            rows_html += f"<tr><td style='color:#334155;font-weight:600;padding:9px 8px;font-size:.80rem;border-bottom:1px solid rgba(255,255,255,0.03);'>{rank}</td><td style='color:#e2e8f0;font-weight:500;padding:9px 8px;font-size:.80rem;border-bottom:1px solid rgba(255,255,255,0.03);'>{res['display_name'] or nid}</td><td style='color:#ffffff;font-weight:700;padding:9px 8px;font-size:.80rem;border-bottom:1px solid rgba(255,255,255,0.03);'>{res['score']}</td><td style='padding:9px 8px;border-bottom:1px solid rgba(255,255,255,0.03);'><span class='{tier_cls.get(res['tier'],'t-low')}'>{res['tier']}</span></td></tr>"
        st.markdown(f"""
        <div class="panel">
          <div class="panel-title">&#x26A0; TOP RISKY IDENTITIES</div>
          <table style="width:100%;border-collapse:collapse;">
            <tr><th style="color:#334155;font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;padding:6px 8px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.05);">#</th><th style="color:#334155;font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;padding:6px 8px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.05);">Identity</th><th style="color:#334155;font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;padding:6px 8px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.05);">Score</th><th style="color:#334155;font-size:.67rem;font-weight:600;text-transform:uppercase;letter-spacing:.07em;padding:6px 8px;text-align:left;border-bottom:1px solid rgba(255,255,255,0.05);">Tier</th></tr>
            {rows_html}
          </table>
        </div>
        """, unsafe_allow_html=True)

    with mid_col:
        st.markdown('<div class="panel"><div class="panel-title">&#x26A1; ATTACK SIMULATION</div>', unsafe_allow_html=True)
        sim_label = st.selectbox("Select Compromised Identity", sorted(sp_options.keys()), key="home_sim_identity")
        sim_id    = sp_options[sim_label]
        sim_blast = compute_blast_radius(graph, sim_id)
        sim_path  = trace_shortest_attack_path(graph, sim_id, "entra-id-tenant-root")
        sc1,sc2,sc3,sc4 = st.columns(4)
        sc1.metric("Direct Links",    len(list(graph.successors(sim_id))))
        sc2.metric("Max Hops",        len(sim_path)-1 if sim_path else 0)
        sc3.metric("Reachable",       sim_blast["total_reachable"])
        sc4.metric("Blast Radius",    f"{sim_blast['blast_radius_pct']}%")
        if sim_path:
            path_html = " &#x2192; ".join(f'<span style="color:#3b82f6;">{n}</span>' for n in sim_path)
            st.markdown(f'<div style="background:#0b0f1a;border-radius:6px;padding:10px 12px;margin-top:8px;font-size:.75rem;line-height:1.6;"><span style="color:#475569;font-size:.67rem;text-transform:uppercase;letter-spacing:.07em;">Shortest Path to Tenant Root</span><br>{path_html}</div>', unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with right_col:
        sel_r = scores_manifest[home_id]
        comp  = sel_r.get("components",{})
        sv    = sel_r["score"]
        sc    = "#ef4444" if sv>=85 else "#f97316" if sv>=60 else "#eab308" if sv>=35 else "#22c55e"
        def bar(label,val,color):
            pct = min(100,round(val))
            return f'<div style="margin-bottom:10px;"><div style="display:flex;justify-content:space-between;margin-bottom:3px;"><span style="color:#64748b;font-size:.72rem;">{label}</span><span style="color:#94a3b8;font-size:.72rem;font-weight:600;">{val:.1f}</span></div><div style="height:5px;background:#0b0f1a;border-radius:3px;"><div style="height:100%;width:{pct}%;background:{color};border-radius:3px;"></div></div></div>'
        bars = (bar("Privilege Weight (w1)",comp.get("privilege_weight",0),"#ef4444")+
                bar("Graph Centrality (w2)",comp.get("graph_centrality",0),"#3b82f6")+
                bar("Credential Hygiene (w3)",comp.get("hygiene_penalty",0),"#eab308")+
                bar("Reachability (w4)",comp.get("reachability_factor",0),"#a855f7"))
        st.markdown(f"""
        <div class="panel">
          <div class="panel-title">&#x1F4CA; RISK SCORE BREAKDOWN</div>
          <div style="display:flex;flex-direction:column;align-items:center;padding:16px 0 10px;">
            <div style="width:100px;height:100px;border-radius:50%;border:8px solid {sc};display:flex;flex-direction:column;align-items:center;justify-content:center;margin-bottom:8px;">
              <span style="font-size:1.6rem;font-weight:900;color:{sc};">{sv}</span>
              <span style="font-size:.7rem;color:#475569;">/100</span>
            </div>
            <span class="{tier_cls.get(sel_r['tier'],'t-low')}">{sel_r['tier']}</span>
          </div>
          {bars}
          <div style="padding-top:8px;border-top:1px solid rgba(255,255,255,0.05);color:#94a3b8;font-size:.72rem;font-weight:600;">
            Total Score: <span style="color:{sc};font-size:.88rem;">{sv} / 100</span>
          </div>
        </div>
        """, unsafe_allow_html=True)

elif page == "risk-table":
    st.markdown('<div style="color:#e2e8f0;font-size:.92rem;font-weight:700;margin-bottom:16px;">&#x1F4CB; Identity Risk Scores</div>', unsafe_allow_html=True)
    tier_filter = st.multiselect("Filter by tier", options=["Critical","High","Medium","Low"], default=["Critical","High","Medium","Low"])
    components.render_risk_table(scores_manifest, tier_filter=tier_filter)

elif page == "graph":
    sel_label = st.selectbox("Identity to investigate", sorted(sp_options.keys()), key="graph_identity")
    sel_id    = sp_options[sel_label]
    lc = st.radio("Layout",["Force-directed","Hierarchical tree"],index=1,horizontal=True,key="graph_layout")
    lm = "hierarchical" if lc=="Hierarchical tree" else "physics"
    show_b = st.checkbox(f"Highlight blast radius for '{sel_label}'", value=True)
    bn = None
    if show_b:
        b = compute_blast_radius(graph, sel_id)
        bn = set(b["reachable_nodes"])
    render_graph_canvas(graph, scores_manifest, components.tier_color, highlighted_node=sel_id, blast_radius_nodes=bn, layout_mode=lm)

elif page == "simulation":
    sel_label = st.selectbox("Identity to investigate", sorted(sp_options.keys()), key="sim_identity")
    sel_id    = sp_options[sel_label]
    cr        = scores_manifest[sel_id]
    blast     = compute_blast_radius(graph, sel_id)
    c1,c2,c3  = st.columns(3)
    c1.metric("Current Risk Score",   cr["score"], cr["tier"])
    c2.metric("Blast Radius (today)", f"{blast['total_reachable']} nodes")
    c3.metric("Blast Radius %",       f"{blast['blast_radius_pct']}%")
    tl = st.selectbox("Trace shortest attack path to:", sorted(hv_options.keys()))
    ti = hv_options[tl]
    path = trace_shortest_attack_path(graph, sel_id, ti)
    st.write("**Shortest attack path:** " + (" \u2192 ".join(path) if path else "No path currently exists."))
    st.divider()
    oe = list(graph.out_edges(sel_id, data=True))
    el = [f"{u} \u2192 {v}  ({d.get('relationship')})" for u,v,d in oe]
    elu = {lb:(u,v) for lb,(u,v,_) in zip(el,oe)}
    ch = st.multiselect("Edges to revoke", el)
    if st.button("Run Permission Revocation Simulation", disabled=not ch):
        st.session_state["revocation_sim"] = simulate_permission_revocation(graph, sel_id, [elu[l] for l in ch])
    if "revocation_sim" in st.session_state:
        sim = st.session_state["revocation_sim"]
        r1,r2,r3 = st.columns(3)
        r1.metric("Blast radius before",f"{sim['before']['total_reachable']} nodes",f"{sim['before']['blast_radius_pct']}%")
        r2.metric("Blast radius after", f"{sim['after']['total_reachable']} nodes", f"{sim['after']['blast_radius_pct']}%")
        r3.metric("Nodes eliminated", sim["nodes_eliminated"])
        sg = graph.copy()
        for u,v in sim["edges_removed"]: sg.remove_edge(u,v)
        ns = RiskScorer(weights_config).execute_scoring_pipeline(sg)[sel_id]["score"]
        st.metric(f"{sel_label}'s projected risk score", ns, delta=round(ns-cr["score"],2))
    st.divider()
    if st.button("Run Credential Rotation Simulation"):
        st.session_state["credential_sim"] = simulate_credential_revocation(graph.nodes[sel_id], weights_config)
    if "credential_sim" in st.session_state:
        cs = st.session_state["credential_sim"]
        cc1,cc2,cc3 = st.columns(3)
        cc1.metric("Hygiene penalty before", cs["hygiene_penalty_before"])
        cc2.metric("Hygiene penalty after",  cs["hygiene_penalty_after"])
        cc3.metric("Projected score impact","", delta=round(-weights_config.get("w3",.20)*cs["hygiene_penalty_reduction"],2))

st.markdown("</div>", unsafe_allow_html=True)