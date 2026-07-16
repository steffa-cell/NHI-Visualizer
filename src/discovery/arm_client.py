"""
src/discovery/arm_client.py

Phase 7: Live Infrastructure Integration -- Azure Resource Manager
discovery via Azure CLI subprocess calls.
"""

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
CACHE_DIR = BASE_DIR / "data" / "cache"
OUTPUT_PATH = CACHE_DIR / "raw_arm_discover.json"


def run_az_cli(command: str) -> dict:
    """Shell out to the Azure CLI. shell=True is required on Windows so
    `az` (az.cmd) resolves correctly through subprocess."""
    result = subprocess.run(
        command, shell=True, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"Azure CLI call failed:\n{command}\n{result.stderr}")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def discover_arm_inventory(resource_group: str, key_vault_name: str, storage_account_name: str) -> dict:
    subscription = run_az_cli("az account show --output json")
    subscription_id = subscription["id"]

    rg = run_az_cli(f'az group show --name "{resource_group}" --output json')
    key_vault = run_az_cli(f'az keyvault show --name "{key_vault_name}" --output json')
    storage_account = run_az_cli(
        f'az storage account show --name "{storage_account_name}" '
        f'--resource-group "{resource_group}" --output json'
    )

    # --all is required: without it, az only returns assignments scoped at
    # the CURRENT context (subscription), missing anything nested inside a
    # resource group or resource. We then filter in Python by checking
    # whether each assignment's scope path starts with the resource
    # group's own resource ID -- true for the RG itself AND every resource
    # nested inside it (the Key Vault, the Storage Account).
    all_role_assignments = run_az_cli("az role assignment list --all --output json")
    role_assignments = [
        ra for ra in all_role_assignments
        if ra.get("scope", "").startswith(rg["id"])
    ]

    access_policies = [
        {
            "objectId": policy["objectId"],
            "permissions": {"secrets": policy.get("permissions", {}).get("secrets", [])},
        }
        for policy in key_vault.get("properties", {}).get("accessPolicies", [])
    ]

    return {
        "metadata": {
            "source": "Azure Resource Manager (live, via az cli)",
            "subscriptionId": subscription_id,
            "cachedAt": datetime.now(timezone.utc).isoformat(),
        },
        "resourceGroups": [
            {"name": rg["name"], "location": rg["location"], "id": rg["id"]}
        ],
        "resources": {
            "keyVault": {
                "name": key_vault["name"],
                "resourceGroup": resource_group,
                "sku": key_vault.get("properties", {}).get("sku", {}).get("name", "standard"),
                "id": key_vault["id"],
                "accessPolicies": access_policies,
            },
            "storageAccount": {
                "name": storage_account["name"],
                "resourceGroup": resource_group,
                "sku": storage_account.get("sku", {}).get("name", "Standard_LRS"),
                "id": storage_account["id"],
            },
        },
        "roleAssignments": [
            {
                "principalId": ra["principalId"],
                "principalType": ra.get("principalType", "ServicePrincipal"),
                "roleDefinitionName": ra["roleDefinitionName"],
                "scope": ra["scope"],
            }
            for ra in role_assignments
            if ra.get("principalType") == "ServicePrincipal"
        ],
    }


def main(resource_group: str, key_vault_name: str, storage_account_name: str) -> dict:
    inventory = discover_arm_inventory(resource_group, key_vault_name, storage_account_name)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(inventory, f, indent=2)

    print(f"Discovered {len(inventory['roleAssignments'])} live role assignments.")
    print(f"Cache refreshed: {OUTPUT_PATH}")
    return inventory


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python arm_client.py <resource_group> <key_vault_name> <storage_account_name>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2], sys.argv[3])
