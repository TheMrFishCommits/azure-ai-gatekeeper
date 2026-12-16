"""What the installed agent code says about a sign-in authority (CI only).

Builds the product's own ``MsalTokenProvider`` for ``--tenant`` (a tenant ID, or a full
authority URL, which ``auth.tenant_id`` accepts as well) and prints its ``get_status()``
answer as JSON: that is the first thing an agent does with its configuration. Nothing
is signed in and no token cache is written (``--cache-dir`` must be an empty folder
that only administrators can read).

Usage: python -I authority_probe.py --tenant https://127.0.0.1/<guid> --client-id <guid>
           --scope api://<guid>/AI.Access --cache-dir <folder>
"""

from __future__ import annotations

import argparse
import json

from azure_ai_gatekeeper.config import AuthConfig
from azure_ai_gatekeeper.msal_auth import MsalTokenProvider


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--cache-dir", required=True)
    args = parser.parse_args()

    cfg = AuthConfig(
        tenant_id=args.tenant,
        client_id=args.client_id,
        scopes=(args.scope,),
        auth_flow="device_code",
        auto_interactive_login=False,
        cache_dir=args.cache_dir,
        enable_tray=False,
    )
    provider = MsalTokenProvider(cfg)
    status = provider.get_status()
    status["authority"] = cfg.authority
    print(json.dumps(status, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
