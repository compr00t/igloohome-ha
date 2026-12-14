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
    decode_ble_adv_hex,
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
    generate_igloohome_signing_key,
)
from custom_components.igloohome_app.const import (  # noqa: E402
    IGLOOHOME_DFU_GRAPHQL_URL,
    IGLOOHOME_GRAPHQL_URL,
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
        self.requests: list[tuple[str, dict[str, Any], dict[str, str]]] = []

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str],
        data: str,
        timeout: Any = None,
    ) -> _FakeGraphQLResponse:
        payload = json.loads(data)
        self.requests.append((url, payload, dict(headers)))
        status, resp_body = self._handler(url, payload, headers.get("Authorization", ""))
        return _FakeGraphQLResponse(status, resp_body)


class _StubAuthClient(CognitoAuthClient):
    def __init__(self) -> None:
        self._client_ids = ()
        self.refresh_count = 0

    async def async_refresh_tokens(
        self,
        refresh_token: str,
        client_id: str,
        *,
        fallback_email: str = "",
        device_uuid: str = "",
        signing_key_n: str = "",
        signing_key_d: str = "",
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
            device_uuid=device_uuid,
            signing_key_n=signing_key_n,
            signing_key_d=signing_key_d,
        )


class TestIgloohomeApiAndHelpers(unittest.IsolatedAsyncioTestCase):
    """Test Lockbox model detection, battery rules, IG-V2 signed GraphQL, and DFU service."""

    def test_lockbox_model_resolution_and_detection(self) -> None:
        self.assertEqual(resolve_model_name("SK4X00000001", "Lock", "SK4X"), "Keybox 4 (Lockbox)")
        self.assertEqual(resolve_model_name("IGK302def456"), "Smart Keybox 3 (Lockbox)")
        self.assertEqual(resolve_model_name("SK3E01999999"), "Keybox 3E (Lockbox)")
        self.assertEqual(resolve_model_name("EB2X01000001"), "Wi-Fi Bridge 2")

        self.assertTrue(is_lockbox_device("SK4X00000001"))
        self.assertTrue(is_lockbox_device("IGK302def456"))
        self.assertFalse(is_lockbox_device("EB2X01000001", "Hallway Bridge", "Bridge"))

    def test_battery_evaluation_thresholds_and_ble_adv_hex(self) -> None:
        self.assertEqual(evaluate_battery("SK4X00000001", 100), (True, 100, False, "full"))
        self.assertEqual(evaluate_battery("IGK301abc123", 55), (True, 55, False, "medium"))
        self.assertEqual(evaluate_battery("IGK301abc123", 15), (True, 15, True, "low"))
        self.assertEqual(evaluate_battery("IGK301abc123", 0.86), (True, 86, False, "full"))
        self.assertEqual(evaluate_battery("EK2X01abc123", 19), (True, 19, True, "replace"))
        self.assertEqual(evaluate_battery("INB101abc123", 30), (True, 30, True, "low"))
        self.assertEqual(evaluate_battery("SW1X01abc123", 0), (False, None, None, "wired"))
        self.assertEqual(evaluate_battery("SK4X00000001", None), (True, None, None, "unknown"))
        self.assertEqual(decode_ble_adv_hex("AAIAAQAAAAA="), "0002000100000000")
        self.assertEqual(decode_ble_adv_hex("00020001"), "00020001")

    def test_firmware_comparison_and_datetime_parsing(self) -> None:
        self.assertTrue(is_newer_firmware_version("00020006", "00020008"))
        self.assertFalse(is_newer_firmware_version("00020008", "00020006"))
        self.assertTrue(is_newer_firmware_version("10.01.00.17", "10.01.00.19"))
        self.assertFalse(is_newer_firmware_version("10.01.00.17", "10.01.00.17"))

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

    async def test_mobile_signed_api5_and_dfu_service_integration(self) -> None:
        sk = generate_igloohome_signing_key("ha-unit-uuid")
        dfu_has_update = False

        def handler(url: str, payload: dict[str, Any], auth: str) -> tuple[int, dict[str, Any]]:
            q = payload["query"]
            if url == IGLOOHOME_DFU_GRAPHQL_URL:
                if dfu_has_update:
                    return 200, {
                        "data": {
                            "dfuData": [
                                {
                                    "bleDeviceName": "SK4X00000001",
                                    "firmwareUid": "10010017",
                                    "firmwareUidShorten": "10.01.00.17",
                                    "hasUpdate": True,
                                    "latestFirmwareUid": "10010019",
                                    "latestFirmwareUidShorten": "10.01.00.19",
                                    "firmwareByteLength": 147456,
                                    "firmwareV2": None,
                                }
                            ]
                        }
                    }
                return 200, {
                    "data": {
                        "dfuData": [
                            {
                                "bleDeviceName": "SK4X00000001",
                                "firmwareUid": None,
                                "firmwareUidShorten": "",
                                "hasUpdate": False,
                                "latestFirmwareUid": None,
                                "latestFirmwareUidShorten": None,
                                "firmwareByteLength": None,
                                "firmwareV2": None,
                            }
                        ]
                    }
                }

            if "__schema" in q:
                return 400, {"errors": [{"message": "Introspection disabled"}]}
            if "deviceConnection" in q:
                return 200, {
                    "data": {
                        "deviceConnection": {
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "edges": [
                                {
                                    "node": {
                                        "_id": "mongo_sk4x_test",
                                        "bluetoothDeviceName": "SK4X00000001",
                                        "name": "Keybox",
                                        "kind": "Lock",
                                        "sku": "SK4X",
                                        "isRemoved": False,
                                        "batteryStatus": 100,
                                        "batteryStatusUpdateTime": "2026-12-14T14:52:34.847Z",
                                        "lastSyncActivity": "2026-11-13T14:02:34.000Z",
                                        "firmwareVersion": "10.01.00.17",
                                        "rawFirmwareVersion": "10010017",
                                        "bleAdvertisementData": "AAIAAQAAAAA=",
                                        "updatedAt": "2026-12-14T14:53:55.679Z",
                                    }
                                }
                            ],
                        }
                    }
                }
            if "userAppSessionDeleteOne" in q:
                return 200, {"data": {"userAppSessionDeleteOne": {"__typename": "Payload"}}}
            return 400, {"errors": [{"message": "Unexpected query"}]}

        session = _FakeGraphQLSession(handler)
        auth = _StubAuthClient()
        tokens = CognitoTokens(
            access_token="valid-token",
            id_token="valid-id",
            refresh_token="ref-1",
            expires_at=time.time() + 3600,
            client_id="eaj0amp7ddd7peis11075spd0",
            email="user@example.com",
            device_uuid=sk.device_uuid,
            signing_key_n=sk.modulus_hex,
            signing_key_d=sk.private_exponent_hex,
        )
        client = IgloohomeCloudClient(
            session,  # type: ignore[arg-type]
            auth,
            username="user@example.com",
            password="pw",
            tokens=tokens,
        )

        # 1. Up-to-date Lockbox
        devices = await client.async_fetch_devices()
        kb = devices["SK4X00000001"]
        self.assertEqual(kb.display_name, "Keybox")
        self.assertEqual(kb.model_name, "Keybox 4 (Lockbox)")
        self.assertEqual(kb.battery_level, 100)
        self.assertEqual(kb.firmware_version, "10.01.00.17")
        self.assertEqual(kb.latest_firmware_version, "10.01.00.17")
        self.assertFalse(kb.firmware_update_available)
        assert kb.last_sync is not None
        self.assertEqual(kb.last_sync.month, 12)  # Uses most recent timestamp (Dec, not Nov!)

        # Verify api5 requests included IG-V2 signature headers
        api5_headers = [h for u, _, h in session.requests if u == IGLOOHOME_GRAPHQL_URL][0]
        self.assertEqual(api5_headers["x-ig-sig-version"], "IG-V2")
        self.assertEqual(api5_headers["x-ig-signature-key-id"], "ha-unit-uuid")
        self.assertIn("x-ig-signature", api5_headers)

        # Verify DFU service received uppercase hex BLE adv data
        dfu_payload = [p for u, p, _ in session.requests if u == IGLOOHOME_DFU_GRAPHQL_URL][0]
        self.assertEqual(
            dfu_payload["variables"]["versionInfoArray"][0]["bleAdvDataHex"],
            "0002000100000000",
        )

        # 2. Simulate new firmware available on DFU service
        dfu_has_update = True
        updated = await client.async_fetch_devices()
        kb_upd = updated["SK4X00000001"]
        self.assertTrue(kb_upd.firmware_update_available)
        self.assertEqual(kb_upd.latest_firmware_version, "10.01.00.19")
        self.assertEqual(kb_upd.firmware_size_bytes, 147456)

        await client.async_delete_app_session()

    async def test_no_introspection_field_pruning_detail_lookup_and_401_refresh(self) -> None:
        saved_tokens: list[CognitoTokens] = []

        def handler(url: str, payload: dict[str, Any], auth: str) -> tuple[int, dict[str, Any]]:
            if auth == "Bearer expired-access":
                return 401, {}

            q = payload["query"]
            if "__schema" in q:
                return 400, {"errors": [{"message": "GraphQL introspection is not allowed"}]}

            if "otaFailureStatus" in q:
                return 400, {
                    "errors": [
                        {
                            "message": 'Cannot query field "otaFailureStatus" on type "Device".'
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
                                        "firmwareVersion": None,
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
                            "firmwareVersion": "1.2.4",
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
            expires_at=time.time() + 3600,
            client_id="cid",
        )
        client = IgloohomeCloudClient(
            session,  # type: ignore[arg-type]
            auth,
            username="",
            password="",
            tokens=initial_tokens,
            dfu_graphql_url=None,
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
