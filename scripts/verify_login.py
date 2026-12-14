#!/usr/bin/env python3
"""Local diagnostic script to verify igloohome Cognito login & GraphQL responses.

Runs 100% locally on your machine using Python's standard library (getpass + urllib).
Never stores or logs your password, and cleans up its temporary session on exit.
"""

from __future__ import annotations

import asyncio
import getpass
import json
from pathlib import Path
import sys
from typing import Any
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from tests.conftest_stubs import install_stubs_if_needed  # noqa: E402

install_stubs_if_needed()

from custom_components.igloohome_app.api import IgloohomeCloudClient  # noqa: E402
from custom_components.igloohome_app.cognito import CognitoAuthClient  # noqa: E402


class _StdlibResp:
    def __init__(self, status: int, body_text: str) -> None:
        self.status = status
        self._text = body_text

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> _StdlibResp:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _StdlibSession:
    def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        data: str,
        timeout: Any = None,
    ) -> _StdlibResp:
        req = urllib.request.Request(
            url,
            data=data.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return _StdlibResp(resp.status, resp.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as err:
            return _StdlibResp(err.code, err.read().decode("utf-8", "ignore"))


async def _main() -> None:
    username = input("igloohome Email or Username: ").strip()
    password = getpass.getpass("igloohome Password: ")

    session = _StdlibSession()
    auth = CognitoAuthClient(session)  # type: ignore[arg-type]

    print("\n[1/2] Authenticating against AWS Cognito mobile client...")
    tokens = await auth.async_login(username, password)
    print(
        f"  OK! ClientId={tokens.client_id}, sub={tokens.user_sub[:8]}..., "
        f"signing_key={tokens.has_signing_key}"
    )

    print("\n[2/2] Fetching paired devices & DFU firmware status...")
    cloud = IgloohomeCloudClient(
        session,  # type: ignore[arg-type]
        auth,
        username=username,
        password=password,
        tokens=tokens,
    )
    try:
        devices = await cloud.async_fetch_devices()
        print(f"  Found {len(devices)} device(s):")
        for uid, dev in devices.items():
            print(
                f"   - {dev.display_name} [{uid}] model={dev.model_name} "
                f"battery={dev.battery_level}% ({dev.battery_mode}) "
                f"fw={dev.firmware_version} latest_fw={dev.latest_firmware_version} "
                f"update_available={dev.firmware_update_available} "
                f"last_sync={dev.last_sync.isoformat() if dev.last_sync else None}"
            )
    finally:
        await cloud.async_delete_app_session()


if __name__ == "__main__":
    asyncio.run(_main())
