"""Diagnostics support for the igloohome (Mobile App) integration."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant

from .const import (
    CONF_ACCESS_TOKEN,
    CONF_DEVICE_UUID,
    CONF_ID_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_SIGNING_KEY_D,
    CONF_SIGNING_KEY_N,
    CONF_USER_SUB,
)
from .coordinator import IgloohomeConfigEntry

TO_REDACT = {
    CONF_USERNAME,
    CONF_PASSWORD,
    CONF_ACCESS_TOKEN,
    CONF_ID_TOKEN,
    CONF_REFRESH_TOKEN,
    CONF_USER_SUB,
    CONF_DEVICE_UUID,
    CONF_SIGNING_KEY_N,
    CONF_SIGNING_KEY_D,
    "email",
    "masterLockCode",
    "imei",
    "iccid",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: IgloohomeConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry with sensitive fields redacted."""
    coordinator = entry.runtime_data
    devices_dump: dict[str, Any] = {}
    for dev_id, dev in (coordinator.data or {}).items():
        devices_dump[dev_id] = {
            "model_name": dev.model_name,
            "kind": dev.kind,
            "is_lockbox": dev.is_lockbox,
            "has_battery": dev.has_battery,
            "battery_level": dev.battery_level,
            "battery_low": dev.battery_low,
            "battery_mode": dev.battery_mode,
            "firmware_version": dev.firmware_version,
            "latest_firmware_version": dev.latest_firmware_version,
            "firmware_update_available": dev.firmware_update_available,
            "firmware_uid": dev.firmware_uid,
            "firmware_size_bytes": dev.firmware_size_bytes,
            "last_sync": dev.last_sync.isoformat() if dev.last_sync else None,
            "last_bluetooth_sync": (
                dev.last_bluetooth_sync.isoformat() if dev.last_bluetooth_sync else None
            ),
            "lock_status": dev.lock_status,
            "door_status": dev.door_status,
            "is_online": dev.is_online,
            "linked_bridges": dev.linked_bridges,
            "raw_summary": dev.raw_summary,
        }

    return {
        "entry": async_redact_data(entry.as_dict(), TO_REDACT),
        "cloud_schema": coordinator.client.diagnostics_info,
        "devices": async_redact_data(devices_dump, TO_REDACT),
    }
