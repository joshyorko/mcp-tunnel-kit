#!/usr/bin/env python3
"""Render source for the two private MemoryD apps on Executor beta.12."""

import argparse
import ipaddress
import json
from urllib.parse import urlsplit


APPS = {
    "writer": ("MemoryD Lifecycle", "memoryd-lifecycle", "/mcp/lifecycle"),
    "approver": ("MemoryD Approval", "memoryd-approval", "/mcp/lifecycle/apply"),
}
SDK_VERSION = "0.0.1-beta.65"


def app_files(kind, origin, organization_slug, sdk_version):
    name, slug, path = APPS[kind]
    endpoint = urlsplit(origin)
    if (
        endpoint.scheme != "http" or not endpoint.port or not endpoint.hostname
        or origin != f"http://{endpoint.netloc}"
        or endpoint.netloc != f"{endpoint.hostname}:{endpoint.port}"
        or not isinstance(address := ipaddress.ip_address(endpoint.hostname), ipaddress.IPv4Address)
        or not (address.is_loopback or address.is_private)
        or address.is_unspecified or address.is_link_local
    ):
        raise ValueError("MemoryD app origin must be a private numeric IPv4 HTTP origin")
    if (not 1 <= len(organization_slug) <= 80
            or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in organization_slug)):
        raise ValueError("Invalid Executor organization slug")
    if sdk_version != SDK_VERSION:
        raise ValueError("Executor framework release differs from the tested beta.12 SDK")

    policy = "always()" if kind == "approver" else (
        '["dream_status", "dream_get"].includes(toolName) ? never() : always()'
    )
    source = f'''import {{ defineApp, defineProvider, object, secrets, string, withApprovals }} from "apps";
import {{ mcpRouter }} from "apps/mcp";
import {{ always, never }} from "apps/operations/approval";

const service = defineProvider({{
  name: {json.dumps(name + " private bridge")},
  hosts: [{json.dumps(endpoint.netloc)}],
  auth: {{ key: secrets({{ label: "MemoryD bridge key", fields: object({{ token: string({{ minLength: 32 }}) }}) }}) }},
}});
export default defineApp({{ accounts: {{ service }} }}, async ({{ accounts, cache, signal }}) => ({{
  tools: withApprovals(await mcpRouter({{
    url: {json.dumps(origin + path)},
    account: accounts.service,
    headers: {{ "x-api-key": accounts.service.fields.token }},
    cache: cache.forAccount(accounts.service),
    signal,
  }}), (_, toolName) => {policy}),
}}));
'''
    manifest = {"name": f"@{organization_slug}/{slug}", "dependencies": {"apps": sdk_version}}
    return [
        {"path": "index.ts", "content": source},
        {"path": "package.json", "content": json.dumps(manifest, indent=2) + "\n"},
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=APPS)
    parser.add_argument("origin")
    parser.add_argument("organization_slug")
    parser.add_argument("sdk_version")
    args = parser.parse_args()
    try:
        print(json.dumps(app_files(args.kind, args.origin, args.organization_slug, args.sdk_version)))
    except ValueError as error:
        parser.error(str(error))
