"""Unit tests for IgloohomeCloudClient, Lockbox SKU parsing, battery & DFU updates."""

from __future__ import annotations

import json
import time
from typing import Any
import unittest

from tests.conftest_stubs import install_stubs_if_needed

install_stubs_if_needed()

from custom_components.igloohome_app.api import (  # noqa: E402
    IgloohomeCloudClient,
    evaluate_battery,
    is_lockbox_device,
    is_newer_firmware_version,
    parse_iso_datetime,
    prune_graphql_field,
    resolve_model_name,
)
from custom_components.igloohome_app.cognito import (  # noqa: E402
    CognitoAuthClient,
    CognitoTokens,
)


class _FakeGraphQLResponse:
    def __init__(self, status: int, body: dict[str, Any]) -> None:
        self.status = status
        self._text = json.dumps(body)

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> _FakeGraphQLResponse:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None


class _FakeGraphQLSession:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.requests: list[tuple[str, dict[str, Any], str]] = []

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        data: str,
        timeout: Any = None,
    ) -> _FakeGraphQLResponse:
        payload = json.loads(data)
        auth = headers.get("Authorization", "")
        self.requests.append((url, payload, auth))
        status, resp_body = self._handler(url, payload, auth)
        return _FakeGraphQLResponse(status, resp_body)


class _StubAuthClient(CognitoAuthClient):
    def __init__(self) -> None:
        self.refresh_count = 0

    async def async_refresh_tokens(
        self,
        refresh_token: str,
        client_id: str,
        *,
        fallback_email: str = "",
    ) -> CognitoTokens:
        self.refresh_count += 1
        return CognitoTokens(
            access_token="fresh-access-token",
            id_token="fresh-id-token",
            refresh_token=refresh_token,
            expires_at=time.time() + 3600,
            client_id=client_id,
            user_sub="sub-123",
            email=fallback_email,
        )


class TestIgloohomeApiAndHelpers(unittest.IsolatedAsyncioTestCase):
    """Test Lockbox model detection, battery rules, and GraphQL queries."""

    def test_lockbox_model_resolution_and_detection(self) -> None:
        self.assertEqual(resolve_model_name("SK4X01abc123"), "Keybox 4 (Lockbox)")
        self.assertEqual(resolve_model_name("IGK302def456"), "Smart Keybox 3 (Lockbox)")
        self.assertEqual(resolve_model_name("SK3E01999999"), "Keybox 3E (Lockbox)")
        self.assertEqual(resolve_model_name("EB2X01000001"), "Wi-Fi Bridge 2")

        self.assertTrue(is_lockbox_device("SK4X01abc123"))
        self.assertTrue(is_lockbox_device("IGK302def456"))
        self.assertFalse(is_lockbox_device("EB2X01000001", "Hallway Bridge", "Bridge"))

    def test_battery_evaluation_thresholds(self) -> None:
        self.assertEqual(evaluate_battery("SK4X01abc123", 88), (True, 88, False, "full"))
        self.assertEqual(evaluate_battery("IGK301abc123", 55), (True, 55, False, "medium"))
        self.assertEqual(evaluate_battery("IGK301abc123", 15), (True, 15, True, "low"))
        self.assertEqual(evaluate_battery("IGK301abc123", 0.86), (True, 86, False, "full"))
        self.assertEqual(evaluate_battery("EK2X01abc123", 19), (True, 19, True, "replace"))
        self.assertEqual(evaluate_battery("INB101abc123", 30), (True, 30, True, "low"))
        self.assertEqual(evaluate_battery("SW1X01abc123", 0), (False, None, None, "wired"))
        self.assertEqual(evaluate_battery("SK4X01abc123", None), (True, None, None, "unknown"))

    def test_firmware_comparison_and_datetime_parsing(self) -> None:
        self.assertTrue(is_newer_firmware_version("00020006", "00020008"))
        self.assertFalse(is_newer_firmware_version("00020008", "00020006"))
        self.assertTrue(is_newer_firmware_version("v1.4.2", "v1.5.0"))
        self.assertFalse(is_newer_firmware_version("1.5.0", "1.5.0"))

        dt = parse_iso_datetime("2026-12-14T15:00:00Z")
        self.assertIsNotNone(dt)
        assert dt is not None
        self.assertEqual(dt.year, 2026)

        pruned = prune_graphql_field(
            "query X { node { _id isExternalBatteryLevel pairingData { firmwareVersion } } }",
            "pairingData",
        )
        self.assertNotIn("pairingData", pruned)
        self.assertIn("isExternalBatteryLevel", pruned)

        pruned_child = prune_graphql_field(
            "query X { node { _id pairingData { firmwareVersion } } }",
            "firmwareVersion",
        )
        self.assertNotIn("firmwareVersion", pruned_child)
        self.assertNotIn("pairingData", pruned_child)

    async def test_introspection_discovery_with_dfu_firmware_update(self) -> None:
        schema_payload = {
            "data": {
                "__schema": {
                    "queryType": {
                        "name": "Query",
                        "fields": [
                            {
                                "name": "deviceConnection",
                                "args": [{"name": "first", "type": {"kind": "SCALAR", "name": "Int"}}],
                                "type": {"kind": "OBJECT", "name": "DeviceConnection"},
                            },
                            {
                                "name": "checkFirmwareUpdate",
                                "args": [
                                    {
                                        "name": "deviceId",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "name": None,
                                            "ofType": {"kind": "SCALAR", "name": "String"},
                                        },
                                    }
                                ],
                                "type": {"kind": "OBJECT", "name": "FirmwareInfo"},
                            },
                        ],
                    },
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "DeviceConnection",
                            "fields": [
                                {"name": "edges", "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "DeviceEdge"}}},
                                {"name": "pageInfo", "type": {"kind": "OBJECT", "name": "PageInfo"}},
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "DeviceEdge",
                            "fields": [
                                {"name": "node", "type": {"kind": "OBJECT", "name": "Device"}},
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Device",
                            "fields": [
                                {"name": "_id", "type": {"kind": "SCALAR", "name": "String"}},
                                {"name": "name", "type": {"kind": "SCALAR", "name": "String"}},
                                {"name": "kind", "type": {"kind": "SCALAR", "name": "String"}},
                                {"name": "bluetoothDeviceName", "type": {"kind": "SCALAR", "name": "String"}},
                                {"name": "batteryStatus", "type": {"kind": "SCALAR", "name": "Int"}},
                                {"name": "lastSyncActivity", "type": {"kind": "SCALAR", "name": "String"}},
                                {"name": "pairingData", "type": {"kind": "OBJECT", "name": "PairingData"}},
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "PairingData",
                            "fields": [
                                {"name": "firmwareVersion", "type": {"kind": "SCALAR", "name": "String"}},
                            ],
                        },
                    ],
                }
            }
        }

        def handler(url: str, payload: dict[str, Any], auth: str) -> tuple[int, dict[str, Any]]:
            q = payload["query"]
            if "__schema" in q:
                return 200, schema_payload
            if "deviceConnection" in q:
                return 200, {
                    "data": {
                        "deviceConnection": {
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "edges": [
                                {
                                    "node": {
                                        "_id": "mongo_1",
                                        "name": "Garden Lockbox",
                                        "kind": "Lock",
                                        "bluetoothDeviceName": "SK4X01abc123",
                                        "batteryStatus": 78,
                                        "lastSyncActivity": "2026-12-14T14:30:00Z",
                                        "pairingData": {"firmwareVersion": "00020006"},
                                    }
                                },
                                {
                                    "node": {
                                        "_id": "mongo_bridge",
                                        "name": "Hallway Bridge",
                                        "kind": "Bridge",
                                        "bluetoothDeviceName": "EB2X01000001",
                                        "batteryStatus": None,
                                    }
                                },
                            ],
                        }
                    }
                }
            if "checkFirmwareUpdate" in q:
                return 200, {
                    "data": {
                        "checkFirmwareUpdate": {
                            "hasUpdate": True,
                            "currentVersion": "00020006",
                            "latestVersion": "00020008",
                            "firmwareUid": "fw_sk4_00020008",
                            "firmwareSizeBytes": 131072,
                        }
                    }
                }
            return 400, {"errors": [{"message": "Unexpected query"}]}

        session = _FakeGraphQLSession(handler)
        auth = _StubAuthClient()
        tokens = CognitoTokens(
            access_token="valid-token",
            id_token="valid-id",
            refresh_token="ref-1",
            expires_at=time.time() + 3600,
            client_id="cid",
        )
        client = IgloohomeCloudClient(
            session,  # type: ignore[arg-type]
            auth,
            username="user@example.com",
            password="pw",
            tokens=tokens,
        )

        only_lockbox = await client.async_fetch_devices(lockbox_only=True)
        self.assertEqual(list(only_lockbox.keys()), ["SK4X01abc123"])
        lb = only_lockbox["SK4X01abc123"]
        self.assertEqual(lb.display_name, "Garden Lockbox")
        self.assertEqual(lb.model_name, "Keybox 4 (Lockbox)")
        self.assertEqual(lb.battery_level, 78)
        self.assertFalse(lb.battery_low)
        self.assertEqual(lb.firmware_version, "00020006")
        self.assertEqual(lb.latest_firmware_version, "00020008")
        self.assertTrue(lb.firmware_update_available)
        self.assertEqual(lb.firmware_uid, "fw_sk4_00020008")
        self.assertEqual(lb.firmware_size_bytes, 131072)

    async def test_no_introspection_field_pruning_detail_lookup_and_401_refresh(self) -> None:
        saved_tokens: list[CognitoTokens] = []

        def handler(url: str, payload: dict[str, Any], auth: str) -> tuple[int, dict[str, Any]]:
            if auth == "Bearer expired-access":
                return 401, {}

            q = payload["query"]
            if "__schema" in q:
                return 400, {"errors": [{"message": "GraphQL introspection is not allowed"}]}

            if "isExternalBatteryLevel" in q:
                return 400, {
                    "errors": [
                        {
                            "message": 'Cannot query field "isExternalBatteryLevel" on type "V1_Device".'
                        }
                    ]
                }

            if "deviceConnection" in q:
                return 200, {
                    "data": {
                        "deviceConnection": {
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "edges": [
                                {
                                    "node": {
                                        "_id": "mongo_igk3",
                                        "name": "Airbnb Keybox",
                                        "kind": "Lock",
                                        "bluetoothDeviceName": "IGK301fedcba",
                                        "batteryStatus": 16,
                                        "lastSyncActivity": "2026-12-14T10:00:00Z",
                                        "pairingData": None,
                                    }
                                }
                            ],
                        }
                    }
                }

            if "deviceFindById" in q:
                return 200, {
                    "data": {
                        "deviceFindById": {
                            "_id": "mongo_igk3",
                            "bluetoothDeviceName": "IGK301fedcba",
                            "lastBluetoothSync": "2026-12-14T09:59:00Z",
                            "pairingData": {"firmwareVersion": "1.2.4"},
                        }
                    }
                }

            return 400, {"errors": [{"message": "Unhandled"}]}

        session = _FakeGraphQLSession(handler)
        auth = _StubAuthClient()
        initial_tokens = CognitoTokens(
            access_token="expired-access",
            id_token="expired-access",
            refresh_token="ref-token",
            expires_at=time.time() + 3600,  # Forces server-side 401 path
            client_id="cid",
        )
        client = IgloohomeCloudClient(
            session,  # type: ignore[arg-type]
            auth,
            username="user@example.com",
            password="pw",
            tokens=initial_tokens,
            on_token_update=saved_tokens.append,
        )

        devices = await client.async_fetch_devices()
        self.assertIn("IGK301fedcba", devices)
        dev = devices["IGK301fedcba"]
        self.assertEqual(dev.battery_level, 16)
        self.assertTrue(dev.battery_low)
        self.assertEqual(dev.battery_mode, "low")
        self.assertEqual(dev.firmware_version, "1.2.4")
        self.assertEqual(dev.latest_firmware_version, "1.2.4")
        self.assertFalse(dev.firmware_update_available)
        self.assertIsNotNone(dev.last_bluetooth_sync)
        self.assertEqual(auth.refresh_count, 1)
        self.assertEqual(len(saved_tokens), 1)
