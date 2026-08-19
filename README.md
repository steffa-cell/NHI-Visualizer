# Azure NHI-Visualizer

A Streamlit dashboard for visualizing Azure **Non-Human Identity (NHI)** attack graphs — mapping how service principals, role assignments, and permission grants create lateral-movement paths across an Azure tenant, scoring each identity's risk, and letting an analyst simulate "what happens if I revoke this permission?" before touching anything in production.

---

## What it does

Given a snapshot of Azure Resource Manager role assignments and Microsoft Graph service principal data (either a live tenant or an offline mock dataset), the dashboard:

- Compiles a unified directed **attack graph** — service principals, resource groups, Key Vaults, Storage Accounts, and the Entra ID tenant root, connected by role assignments, access policies, directory roles, and credential-control relationships.
- Computes a **0–100 risk score** for every identity from a configurable, weighted formula.
- Visualizes the graph as an interactive, hierarchical Left-to-Right flow, with node click-to-select, blast-radius highlighting, and shortest-attack-path tracing to high-value targets.
- Lets an analyst inspect **why** any specific relationship exists — the exact role, permission, or grant behind it, and what an attacker gains from it.
- Runs in-memory **what-if simulations**: revoke a permission or rotate a credential and see the before/after blast radius, both as metrics and as an actual before/after graph.
- Recommends what to remediate for any selected identity, computed from the graph — not hardcoded to one example.

---

## Key Features

**Attack Graph**
- Interactive Hierarchical (Left-to-Right) canvas — click a node to select that identity, exactly as the dropdown would
- Node shape/size/color encode type, risk score, and risk tier; edge color encodes relationship type
- Spotlight mode dims everything outside the selected identity's blast radius and attack path
- "Show Credential Control" and "Show Low/Medium Risk Identities" toggles for decluttering (both off by default)

**Relationship Inspector**
- "Why Can The Attacker Move?" panel — select any relationship (edge) to see source, target, the specific grant (RBAC role / Key Vault permission / directory role / app role), and a plain-English attack implication

**Risk Scoring**
- Deterministic 4-component formula, fully configurable via `config/weights_config.json`:

  ```
  RiskScore = (w1 × PrivilegeWeight) + (w2 × GraphCentrality)
            + (w3 × CredentialHygienePenalty) + (w4 × ReachabilityFactor)
  ```

- Risk tiers (Critical / High / Medium / Low) with configurable thresholds

**Simulation / What-If**
- Blast-radius and shortest-path computation for any identity
- Permission revocation simulation — pick specific edges to revoke, see the projected risk score and blast-radius reduction, and view the actual post-revocation graph with a status line confirming whether the attack path survived or was eliminated
- Credential rotation simulation — projected hygiene-penalty impact
- Generalized remediation recommendation for any identity: test-revokes each relationship-type group in memory and recommends whichever produces the largest blast-radius reduction, falling back to a credential-rotation suggestion or a "no significant risk" message when nothing meaningful applies

**Two data modes**
- **Offline (Mock Cache)** — ships with a 20-identity, 25-node mock dataset, no Azure access required
- **Online (Live Azure Subscription)** — discovers a real tenant's role assignments and service principals via the Azure CLI

---

## Project Structure

```
Azure-NHI-Visualizer/
├── config/
│   ├── weights_config.json      # risk scoring weights, privilege matrix, tier thresholds
│   └── azure_config.json        # live Azure connection settings
├── data/
│   ├── cache/                   # raw discovery output (live or offline mock)
│   └── processed/                # compiled graph, risk scores, simulation reports
├── src/
│   ├── discovery/
│   │   ├── arm_client.py        # live ARM discovery (role assignments, Key Vault, Storage)
│   │   └── graph_client.py      # live Microsoft Graph discovery (service principals)
│   ├── engine/
│   │   ├── graph_builder.py     # compiles the raw caches into a NetworkX attack graph
│   │   ├── risk_scorer.py       # 4-component risk scoring formula
│   │   └── simulator.py         # blast radius, shortest path, what-if simulations, remediation
│   └── ui/
│       ├── app.py               # Streamlit app: pages, layout, navigation, state
│       ├── components.py        # KPI cards, risk table, relationship inspector
│       └── graph_canvas.py      # attack graph rendering (streamlit-agraph)
├── tests/                       # pytest suite (see Testing below)
├── run.py                       # offline pipeline validation (build graph → score → simulate)
└── requirements.txt
```

---

## Data Model

**Node types:** `service_principal`, `resource_group`, `key_vault`, `storage_account`, `tenant_root`

**Relationship (edge) types:**
| Relationship | Meaning |
|---|---|
| `RoleAssignment` | Azure RBAC role grant (e.g. Contributor, Owner) on a resource or resource group |
| `AccessPolicy` | Key Vault data-plane access policy (e.g. Get/List/Set on secrets) |
| `DirectoryRole` | Entra ID directory role (e.g. Global Administrator, User Administrator) |
| `CredentialControl` | Holds `Application.ReadWrite.All` — can mint a credential for any other app registration, effectively hijacking its identity |

---

## Installation

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate

pip install -r requirements.txt
```

## Running the Dashboard

```bash
streamlit run src/ui/app.py
```

Opens in offline/mock mode by default — no Azure credentials needed to explore the dashboard.

To rebuild the processed graph/scores/simulation outputs from the mock cache directly (without launching the UI):

```bash
python run.py
```

---

## Online (Live Azure) Mode

1. **Install and authenticate the Azure CLI**
   ```bash
   az login
   az account show   # verify — same command the Settings page's diagnostic check uses
   ```

2. **Have real Azure resources to discover** — a Resource Group, Key Vault, and Storage Account, plus at least one App Registration / Service Principal whose display name starts with a chosen prefix (default `sp-live-`), with at least one role assignment.

3. **Fill in `config/azure_config.json`** — replace the placeholder `tenantId`/`subscriptionId` and set your real `resourceGroup`, `keyVaultName`, `storageAccountName`, and `spNamePrefix`. This can be edited directly, or via the Settings page's fields + **Save Azure Settings** button.

   > ⚠️ If editing via the Settings page's text fields, click elsewhere or press Tab to commit your last keystroke *before* clicking Save — clicking Save in the same instant as typing the final character can save a value one character short.

4. **Select "Online (Live Azure Subscription)"** on the Settings page. This triggers a live pipeline refresh via `arm_client.py`/`graph_client.py`. The mode only actually switches once that refresh succeeds — on failure, the previous mode is preserved and the specific error is shown.

5. **Confirm it worked** — header should show "● ONLINE MODE" / "Data Source: Live Azure", and the Risk Table / Attack Graph should show your real identity names, not the mock ones.

---

## Configuration

- **`config/weights_config.json`** — `w1`–`w4` scoring weights, the privilege weight matrix (role → severity), credential hygiene penalties (stale/expired), and risk tier thresholds.
- **`config/azure_config.json`** — live-mode connection settings (see above).

---

## Testing

```bash
pytest tests/ -v
```

| File | Covers |
|---|---|
| `test_node_schema.py` | Compiled graph node schema validity |
| `test_scoring.py` | Risk scoring formula, per-component and full regression |
| `test_simulation.py` | Blast radius, shortest path, what-if simulation primitives |
| `test_recommendations.py` | Remediation recommendation logic |
| `test_edge_inspector.py` | Relationship Inspector panel content per relationship type |
| `test_hierarchical_fixes.py` | Attack graph layout — no unrelated identity ever shares the selected identity's position; no blast-radius node is ever hidden by tier filtering |
| `test_dashboard.py` | Full-page dashboard behavior: identity selection, click-sync, simulation pages, date display |
| `conftest.py` | Shared fixtures (compiled graph, scores, weights) built from the real mock dataset |

---

## Known Limitations

- `streamlit-agraph` 0.0.45 doesn't forward edge clicks to Python — the Relationship Inspector uses a dropdown selector rather than literal in-canvas click, pre-sorted so the current attack path's edges appear first.
- Only Hierarchical (Left-to-Right) layout is supported. Force-directed layout was evaluated and tuned across multiple passes but couldn't cleanly render this graph's hub-and-spoke structure at any canvas size, and was removed.
- Live Azure discovery runs several sequential `az` CLI calls and can take a noticeable amount of time on a large tenant.

---

## Tech Stack

Python · Streamlit · streamlit-agraph · NetworkX · pandas · Azure CLI · pytest
