"""Firmware Update entity platform for igloohome Lockbox & smart locks."""

from __future__ import annotations

from typing import Any

from homeassistant.components.update import UpdateDeviceClass, UpdateEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import IgloohomeConfigEntry, IgloohomeDataUpdateCoordinator
from .entity import IgloohomeEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: IgloohomeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up igloohome firmware update entities based on a config entry."""
    coordinator = entry.runtime_data
    known_devices: set[str] = set()

    @callback
    def _async_discover_devices() -> None:
        new_entities: list[IgloohomeFirmwareUpdateEntity] = []
        for dev_uid in coordinator.data or {}:
            if dev_uid in known_devices:
                continue
            known_devices.add(dev_uid)
            new_entities.append(IgloohomeFirmwareUpdateEntity(coordinator, dev_uid))
        if new_entities:
            async_add_entities(new_entities)

    _async_discover_devices()
    entry.async_on_unload(coordinator.async_add_listener(_async_discover_devices))


class IgloohomeFirmwareUpdateEntity(IgloohomeEntity, UpdateEntity):
    """Home Assistant Update entity tracking Lockbox firmware versions & updates."""

    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_translation_key = "firmware"

    def __init__(
        self,
        coordinator: IgloohomeDataUpdateCoordinator,
        device_uid: str,
    ) -> None:
        """Initialize the firmware update entity."""
        super().__init__(coordinator, device_uid, "firmware_update")

    @property
    def installed_version(self) -> str | None:
        """Return the currently installed firmware version on the Lockbox."""
        dev = self.device_data
        if dev is None:
            return None
        if dev.firmware_version:
            return dev.firmware_version
        if dev.firmware_update_available:
            return "unknown"
        return None

    @property
    def latest_version(self) -> str | None:
        """Return the latest available firmware version."""
        dev = self.device_data
        if dev is None:
            return None
        installed = self.installed_version
        if dev.firmware_update_available:
            if dev.latest_firmware_version and dev.latest_firmware_version != installed:
                return dev.latest_firmware_version
            if dev.firmware_uid and dev.firmware_uid != installed:
                return dev.firmware_uid
            return f"{installed or 'current'} (update available)"
        return dev.latest_firmware_version or installed

    @property
    def release_summary(self) -> str | None:
        """Provide instructions when a Bluetooth DFU update is available."""
        dev = self.device_data
        if dev is None or not dev.firmware_update_available:
            return None
        size_note = (
            f" ({round(dev.firmware_size_bytes / 1024, 1)} KB)"
            if dev.firmware_size_bytes
            else ""
        )
        return (
            f"A newer igloohome firmware package{size_note} is available. "
            "Open the igloohome mobile app near your Lockbox over Bluetooth to install "
            "the update, then press 'Refresh data' in Home Assistant."
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return additional firmware metadata."""
        dev = self.device_data
        if dev is None:
            return None
        return {
            "bluetooth_device_name": dev.bluetooth_device_name,
            "raw_firmware_version": dev.raw_firmware_version,
            "firmware_uid": dev.firmware_uid,
            "firmware_size_bytes": dev.firmware_size_bytes,
        }
