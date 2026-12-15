"""End-to-end Home Assistant config flow, coordinator, entity, and diagnostics tests."""

from __future__ import annotations

from datetime import UTC, datetime
import time
import unittest
from unittest.mock import AsyncMock, patch

from tests.conftest_stubs import install_stubs_if_needed

install_stubs_if_needed()

from homeassistant.config_entries import ConfigEntry  # noqa: E402
from homeassistant.core import HomeAssistant  # noqa: E402
from homeassistant.exceptions import ConfigEntryAuthFailed  # noqa: E402

from custom_components.igloohome_app import (  # noqa: E402
    _async_update_listener,
    async_remove_entry,
    async_setup_entry,
    async_unload_entry,
)
from custom_components.igloohome_app.api import IgloohomeDevice  # noqa: E402
from custom_components.igloohome_app.binary_sensor import (  # noqa: E402
    async_setup_entry as async_setup_binary_sensors,
)
from custom_components.igloohome_app.button import (  # noqa: E402
    async_setup_entry as async_setup_buttons,
)
from custom_components.igloohome_app.cognito import (  # noqa: E402
    CognitoTokens,
    IgloohomeAuthError,
    IgloohomeMfaRequired,
)
from custom_components.igloohome_app.config_flow import (  # noqa: E402
    CONF_MFA_CODE,
    IgloohomeAppConfigFlow,
)
from custom_components.igloohome_app.const import (  # noqa: E402
    CONF_ACCESS_TOKEN,
    CONF_LOCKBOX_ONLY,
    CONF_REFRESH_TOKEN,
    CONF_SCAN_INTERVAL_MINUTES,
    CONF_USER_SUB,
)
from custom_components.igloohome_app.diagnostics import (  # noqa: E402
    async_get_config_entry_diagnostics,
)
from custom_components.igloohome_app.sensor import (  # noqa: E402
    async_setup_entry as async_setup_sensors,
)
from custom_components.igloohome_app.update import (  # noqa: E402
    async_setup_entry as async_setup_updates,
)


def _sample_lockbox(
    *,
    uid: str = "SK4X01abc123",
    battery: int = 82,
    battery_low: bool = False,
    fw: str = "00020006",
    latest_fw: str | None = "00020006",
    has_update: bool = False,
) -> IgloohomeDevice:
    return IgloohomeDevice(
        device_id="mongo_1",
        bluetooth_device_name=uid,
        name="Front Lockbox",
        kind="Lock",
        model_name="Keybox 4 (Lockbox)",
        is_lockbox=True,
        has_battery=True,
        battery_level=battery,
        battery_low=battery_low,
        battery_mode="low" if battery_low else "full",
        firmware_version=fw,
        latest_firmware_version=latest_fw,
        firmware_update_available=has_update,
        firmware_uid="fw_uid_20008" if has_update else None,
        firmware_size_bytes=102400 if has_update else None,
        last_sync=datetime(2026, 12, 14, 15, 0, tzinfo=UTC),
        last_bluetooth_sync=datetime(2026, 12, 14, 14, 58, tzinfo=UTC),
        is_online=True,
        linked_bridges=["Hallway Bridge"],
    )


def _sample_tokens() -> CognitoTokens:
    return CognitoTokens(
        access_token="secret-access-jwt",
        id_token="secret-id-jwt",
        refresh_token="secret-refresh-token",
        expires_at=time.time() + 3600,
        client_id="eaj0amp7ddd7peis11075spd0",
        user_sub="sub-uuid-999",
        username="user@example.com",
        email="user@example.com",
        device_uuid="ha-test-device-uuid",
        signing_key_n="deadbeef",
        signing_key_d="cafebabe",
    )


class TestConfigFlowAndPlatforms(unittest.IsolatedAsyncioTestCase):
    """Test Home Assistant config flow, coordinator, entities, and diagnostics."""

    async def test_config_flow_user_login_and_invalid_auth(self) -> None:
        hass = HomeAssistant()
        flow = IgloohomeAppConfigFlow()
        flow.hass = hass
        flow.context = {"source": "user"}

        form = await flow.async_step_user(None)
        self.assertEqual(form["type"], "form")
        self.assertEqual(form["step_id"], "user")

        with patch(
            "custom_components.igloohome_app.config_flow.CognitoAuthClient.async_login",
            new=AsyncMock(side_effect=IgloohomeAuthError("Bad credentials")),
        ):
            err_res = await flow.async_step_user(
                {"username": "user@example.com", "password": "wrong", CONF_LOCKBOX_ONLY: True}
            )
            self.assertEqual(err_res["errors"], {"base": "invalid_auth"})

        with (
            patch(
                "custom_components.igloohome_app.config_flow.CognitoAuthClient.async_login",
                new=AsyncMock(return_value=_sample_tokens()),
            ),
            patch(
                "custom_components.igloohome_app.config_flow.IgloohomeCloudClient.async_fetch_devices",
                new=AsyncMock(return_value={"SK4X01abc123": _sample_lockbox()}),
            ),
        ):
            ok_res = await flow.async_step_user(
                {"username": "user@example.com", "password": "good", CONF_LOCKBOX_ONLY: True}
            )
            self.assertEqual(ok_res["type"], "create_entry")
            self.assertEqual(ok_res["title"], "igloohome (user@example.com)")
            self.assertEqual(ok_res["data"][CONF_USER_SUB], "sub-uuid-999")
            self.assertTrue(ok_res["options"][CONF_LOCKBOX_ONLY])

    async def test_config_flow_mfa_reauth_reconfigure_and_options(self) -> None:
        hass = HomeAssistant()
        flow = IgloohomeAppConfigFlow()
        flow.hass = hass
        flow.context = {"source": "user"}

        mfa_exc = IgloohomeMfaRequired(
            challenge_name="EMAIL_OTP",
            session="sess-1",
            challenge_parameters={"USER_ID_FOR_SRP": "u1"},
            client_id="cid",
        )

        with patch(
            "custom_components.igloohome_app.config_flow.CognitoAuthClient.async_login",
            new=AsyncMock(side_effect=mfa_exc),
        ):
            step_mfa = await flow.async_step_user(
                {"username": "user@example.com", "password": "good"}
            )
            self.assertEqual(step_mfa["step_id"], "mfa")

        with (
            patch(
                "custom_components.igloohome_app.config_flow.CognitoAuthClient.async_respond_to_mfa",
                new=AsyncMock(return_value=_sample_tokens()),
            ),
            patch(
                "custom_components.igloohome_app.config_flow.IgloohomeCloudClient.async_fetch_devices",
                new=AsyncMock(return_value={}),
            ),
        ):
            done = await flow.async_step_mfa({CONF_MFA_CODE: "654321"})
            self.assertEqual(done["type"], "create_entry")

        # Reauth flow
        entry = ConfigEntry(
            entry_id="e1",
            unique_id="sub-uuid-999",
            data={"username": "user@example.com", "password": "old"},
        )
        reauth_flow = IgloohomeAppConfigFlow()
        reauth_flow.hass = hass
        reauth_flow.context = {"source": "reauth"}
        reauth_flow._reauth_entry = entry

        form = await reauth_flow.async_step_reauth(entry.data)
        self.assertEqual(form["step_id"], "reauth_confirm")

        with (
            patch(
                "custom_components.igloohome_app.config_flow.CognitoAuthClient.async_login",
                new=AsyncMock(return_value=_sample_tokens()),
            ),
            patch(
                "custom_components.igloohome_app.config_flow.IgloohomeCloudClient.async_fetch_devices",
                new=AsyncMock(return_value={}),
            ),
        ):
            aborted = await reauth_flow.async_step_reauth_confirm(
                {"username": "user@example.com", "password": "new_password"}
            )
            self.assertEqual(aborted["reason"], "reauth_successful")
            self.assertEqual(entry.data["password"], "new_password")

        # Options flow
        opt_flow = IgloohomeAppConfigFlow.async_get_options_flow(entry)
        opt_flow.config_entry = entry
        opt_form = await opt_flow.async_step_init(None)
        self.assertEqual(opt_form["step_id"], "init")
        opt_saved = await opt_flow.async_step_init(
            {CONF_SCAN_INTERVAL_MINUTES: 30, CONF_LOCKBOX_ONLY: True}
        )
        self.assertEqual(opt_saved["data"][CONF_SCAN_INTERVAL_MINUTES], 30)
        self.assertTrue(opt_saved["data"][CONF_LOCKBOX_ONLY])

    async def test_entities_dynamic_discovery_refresh_button_and_diagnostics(self) -> None:
        hass = HomeAssistant()
        entry = ConfigEntry(
            entry_id="entry_test",
            unique_id="sub-uuid-999",
            data={
                "username": "user@example.com",
                "password": "my-secret-password",
                CONF_ACCESS_TOKEN: "secret-access",
                CONF_REFRESH_TOKEN: "secret-refresh",
                CONF_USER_SUB: "sub-uuid-999",
            },
        )

        current_devices = {"SK4X01abc123": _sample_lockbox()}

        async def _mock_fetch(*, lockbox_only: bool = False) -> dict[str, IgloohomeDevice]:
            return dict(current_devices)

        with patch(
            "custom_components.igloohome_app.coordinator.IgloohomeCloudClient.async_fetch_devices",
            side_effect=_mock_fetch,
        ):
            # Seed deprecated legacy entities to verify automatic cleanup on setup
            from homeassistant.helpers import entity_registry as er

            reg = er.async_get(hass)
            reg.entries["sensor.keybox_firmware_version"] = er.FakeRegistryEntry(
                entity_id="sensor.keybox_firmware_version",
                unique_id="SK4X01abc123_firmware_version",
                config_entry_id="entry_test",
            )
            reg.entries["binary_sensor.keybox_firmware_update_available"] = (
                er.FakeRegistryEntry(
                    entity_id="binary_sensor.keybox_firmware_update_available",
                    unique_id="SK4X01abc123_firmware_update_available",
                    config_entry_id="entry_test",
                )
            )
            reg.entries["sensor.keybox_battery"] = er.FakeRegistryEntry(
                entity_id="sensor.keybox_battery",
                unique_id="SK4X01abc123_battery",
                config_entry_id="entry_test",
            )

            ok = await async_setup_entry(hass, entry)
            self.assertTrue(ok)
            self.assertEqual(list(reg.entries.keys()), ["sensor.keybox_battery"])

            sensors: list[object] = []
            binary_sensors: list[object] = []
            updates: list[object] = []
            buttons: list[object] = []

            await async_setup_sensors(hass, entry, sensors.extend)
            await async_setup_binary_sensors(hass, entry, binary_sensors.extend)
            await async_setup_updates(hass, entry, updates.extend)
            await async_setup_buttons(hass, entry, buttons.extend)

            self.assertEqual(len(sensors), 3)  # battery, last_sync, last_bt_sync
            self.assertEqual(len(binary_sensors), 2)  # battery_low, cloud_online
            self.assertEqual(len(updates), 1)
            self.assertEqual(len(buttons), 1)

            by_key = {s.entity_description.key: s for s in sensors}  # type: ignore[attr-defined]
            self.assertEqual(by_key["battery"].native_value, 82)

            upd_ent = updates[0]
            self.assertEqual(upd_ent.installed_version, "00020006")  # type: ignore[attr-defined]
            self.assertEqual(upd_ent.latest_version, "00020006")  # type: ignore[attr-defined]
            self.assertEqual(upd_ent.state, "off")  # type: ignore[attr-defined]

            # Simulate Lockbox battery dropping to 12%, firmware update arriving, AND a 2nd Lockbox paired!
            current_devices["SK4X01abc123"] = _sample_lockbox(
                battery=12,
                battery_low=True,
                fw="00020006",
                latest_fw=None,  # Even when only hasUpdate=True without explicit version string!
                has_update=True,
            )
            current_devices["IGK302newbox"] = _sample_lockbox(uid="IGK302newbox", battery=95)

            # Press the manual Refresh Cloud Data button
            await buttons[0].async_press()  # type: ignore[attr-defined]

            self.assertEqual(by_key["battery"].native_value, 12)
            bs_by_key = {
                b.entity_description.key: b  # type: ignore[attr-defined]
                for b in binary_sensors
                if b.unique_id.startswith("SK4X01abc123")  # type: ignore[attr-defined]
            }
            self.assertTrue(bs_by_key["battery_low"].is_on)

            self.assertEqual(upd_ent.state, "on")  # type: ignore[attr-defined]
            self.assertIn("Bluetooth", upd_ent.release_summary)  # type: ignore[attr-defined]

            # Second Lockbox dynamically discovered without restarting HA!
            self.assertEqual(len(updates), 2)
            self.assertEqual(len(buttons), 2)

            # Verify diagnostics redacts all secrets
            diag = await async_get_config_entry_diagnostics(hass, entry)
            self.assertEqual(diag["entry"]["data"]["password"], "**REDACTED**")
            self.assertEqual(diag["entry"]["data"][CONF_ACCESS_TOKEN], "**REDACTED**")
            self.assertEqual(diag["entry"]["data"][CONF_REFRESH_TOKEN], "**REDACTED**")
            self.assertEqual(diag["devices"]["SK4X01abc123"]["battery_level"], 12)

            # Token refresh updates entry.data WITHOUT reloading the entry
            entry.runtime_data._handle_token_update(_sample_tokens())
            await _async_update_listener(hass, entry)
            self.assertEqual(hass.config_entries.reloaded_entries, [])

            # Verify diagnostics redacts signing keys too
            diag_after = await async_get_config_entry_diagnostics(hass, entry)
            self.assertEqual(diag_after["entry"]["data"]["signing_key_d"], "**REDACTED**")
            self.assertEqual(diag_after["entry"]["data"]["device_uuid"], "**REDACTED**")

            # Changing entry.options DOES reload the entry
            entry.options[CONF_SCAN_INTERVAL_MINUTES] = 45
            await _async_update_listener(hass, entry)
            self.assertEqual(hass.config_entries.reloaded_entries, ["entry_test"])

            with patch(
                "custom_components.igloohome_app.coordinator.IgloohomeCloudClient.async_delete_app_session",
                new=AsyncMock(),
            ) as mock_del:
                await async_remove_entry(hass, entry)
                mock_del.assert_awaited_once()

            self.assertTrue(await async_unload_entry(hass, entry))

    async def test_coordinator_raises_config_entry_auth_failed_on_auth_error(self) -> None:
        hass = HomeAssistant()
        entry = ConfigEntry(
            entry_id="entry_auth_err",
            data={"username": "user@example.com", "password": "revoked"},
        )
        with (
            patch(
                "custom_components.igloohome_app.coordinator.IgloohomeCloudClient.async_fetch_devices",
                new=AsyncMock(side_effect=IgloohomeAuthError("Password changed")),
            ),
            self.assertRaises(ConfigEntryAuthFailed),
        ):
            await async_setup_entry(hass, entry)
