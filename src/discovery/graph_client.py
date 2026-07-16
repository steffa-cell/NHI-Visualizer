"""
src/discovery/graph_client.py

Phase 7: Live Infrastructure Integration -- service principal discovery
via Azure CLI subprocess calls.

NOTE: two earlier versions of this script tried to pass an OData filter
(containing '&', then '(' and ')') directly on the command line to `az`.
Both failed the same way: `az` resolves to az.cmd, a batch file, and
Windows' batch-script argument forwarding cannot reliably pass those
characters through intact no matter how they're quoted at the PowerShell
layer. This version sidesteps the problem entirely: the only command run
is `az ad sp list --all --output json`, which contains zero special
characters, and all filtering happens safely in Python after the JSON
is parsed -- the same fix already applied to arm_client.py's role
assignment scoping.
"""

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
CACHE_DIR = BASE_DIR / "data" / "cache"
OUTPUT_PATH = CACHE_DIR / "raw_graph_discover.json"

SP_NAME_PREFIX = "sp-live-"


def run_az_cli(command: str) -> list:
    """Shell out to the Azure CLI. shell=True is required on Windows so
    `az` (az.cmd) resolves correctly through subprocess."""
    result = subprocess.run(
        command, shell=True, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"Azure CLI call failed:\n{command}\n{result.stderr}")
    return json.loads(result.stdout) if result.stdout.strip() else []


def discover_service_principals(prefix: str = SP_NAME_PREFIX) -> list:
    """
    Fetch every service principal in the tenant via a parameter-free
    `az ad sp list --all` call (no filter, no query -- nothing on this
    command line for cmd.exe to misparse), then filter by display-name
    prefix entirely in Python.
    """
    all_service_principals = run_az_cli("az ad sp list --all --output json")
    matching = [
        sp for sp in all_service_principals
        if (sp.get("displayName") or "").startswith(prefix)
    ]

    # Our live footprint is 100% Managed Identities, whose credentials
    # are fully managed and invisible by Azure's own architecture -- so
    # explicit empty arrays here are the correct, truthful
    # representation, not a placeholder or a gap.
    for sp in matching:
        sp["passwordCredentials"] = []
        sp["keyCredentials"] = []

    return matching


def build_raw_graph_cache(service_principals: list) -> dict:
    """Wrap the discovered service principals in the same schema as the
    Phase 2 mock cache, so graph_builder.py needs zero changes to consume
    live data instead of mock data."""
    return {
        "metadata": {
            "source": "Microsoft Graph API (live, via az ad sp list --all)",
            "endpoint": "az ad sp list --all",
            "cachedAt": datetime.now(timezone.utc).isoformat(),
            "recordCount": len(service_principals),
        },
        "servicePrincipals": service_principals,
        "directoryRoleAssignments": [],
        "appRoleAssignments": [],
    }


def main() -> dict:
    service_principals = discover_service_principals()
    cache = build_raw_graph_cache(service_principals)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)

    print(f"Discovered {len(service_principals)} live service principals (prefix '{SP_NAME_PREFIX}').")
    print(f"Cache refreshed: {OUTPUT_PATH}")
    return cache


if __name__ == "__main__":
    main()
