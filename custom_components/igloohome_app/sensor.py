"""Sensor platform for igloohome Lockbox battery, firmware, and sync timestamps."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .api import IgloohomeDevice
from .coordinator import IgloohomeConfigEntry, IgloohomeDataUpdateCoordinator
from .entity import IgloohomeEntity


@dataclass(frozen=True, kw_only=True)
class IgloohomeSensorEntityDescription(SensorEntityDescription):
    """Describe an igloohome sensor entity."""

    value_fn: Callable[[IgloohomeDevice], str | int | float | datetime | None]
    exists_fn: Callable[[IgloohomeDevice], bool] = lambda _: True
    extra_attrs_fn: Callable[[IgloohomeDevice], dict[str, Any]] | None = None


SENSOR_DESCRIPTIONS: tuple[IgloohomeSensorEntityDescription, ...] = (
    IgloohomeSensorEntityDescription(
        key="battery",
        translation_key="battery",
        device_class=SensorDeviceClass.BATTERY,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        exists_fn=lambda dev: dev.has_battery,
        value_fn=lambda dev: dev.battery_level,
        extra_attrs_fn=lambda dev: {
            "battery_mode": dev.battery_mode,
            "battery_low": dev.battery_low,
            "is_external_battery": dev.is_external_battery,
            "battery_updated_at": (
                dev.battery_updated_at.isoformat() if dev.battery_updated_at else None
            ),
            "bluetooth_device_name": dev.bluetooth_device_name,
            "linked_bridges": dev.linked_bridges,
        },
    ),
    IgloohomeSensorEntityDescription(
        key="firmware_version",
        translation_key="firmware_version",
        icon="mdi:chip",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda dev: dev.firmware_version,
        extra_attrs_fn=lambda dev: {
            "raw_firmware_version": dev.raw_firmware_version,
            "latest_firmware_version": dev.latest_firmware_version,
            "firmware_update_available": dev.firmware_update_available,
            "firmware_uid": dev.firmware_uid,
            "firmware_size_bytes": dev.firmware_size_bytes,
        },
    ),
    IgloohomeSensorEntityDescription(
        key="last_sync",
        translation_key="last_sync",
        icon="mdi:clock-check-outline",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda dev: dev.last_sync,
    ),
    IgloohomeSensorEntityDescription(
        key="last_bluetooth_sync",
        translation_key="last_bluetooth_sync",
        icon="mdi:bluetooth-connect",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        exists_fn=lambda dev: dev.last_bluetooth_sync is not None,
        value_fn=lambda dev: dev.last_bluetooth_sync,
    ),
    IgloohomeSensorEntityDescription(
        key="lock_status",
        translation_key="lock_status",
        icon="mdi:lock-outline",
        exists_fn=lambda dev: dev.lock_status is not None,
        value_fn=lambda dev: dev.lock_status,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: IgloohomeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up igloohome sensors based on a config entry."""
    coordinator = entry.runtime_data
    known_keys: set[tuple[str, str]] = set()

    @callback
    def _async_discover_devices() -> None:
        new_entities: list[IgloohomeSensorEntity] = []
        for dev_uid, dev in (coordinator.data or {}).items():
            for desc in SENSOR_DESCRIPTIONS:
                pair = (dev_uid, desc.key)
                if pair in known_keys or not desc.exists_fn(dev):
                    continue
                known_keys.add(pair)
                new_entities.append(IgloohomeSensorEntity(coordinator, dev_uid, desc))
        if new_entities:
            async_add_entities(new_entities)

    _async_discover_devices()
    entry.async_on_unload(coordinator.async_add_listener(_async_discover_devices))


class IgloohomeSensorEntity(IgloohomeEntity, SensorEntity):
    """Representation of an igloohome sensor."""

    entity_description: IgloohomeSensorEntityDescription

    def __init__(
        self,
        coordinator: IgloohomeDataUpdateCoordinator,
        device_uid: str,
        description: IgloohomeSensorEntityDescription,
    ) -> None:
        """Initialize the sensor."""
        super().__init__(coordinator, device_uid, description.key)
        self.entity_description = description

    @property
    def native_value(self) -> str | int | float | datetime | None:
        """Return the current sensor value."""
        dev = self.device_data
        if dev is None:
            return None
        return self.entity_description.value_fn(dev)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return extra state attributes for the sensor."""
        dev = self.device_data
        if dev is None or self.entity_description.extra_attrs_fn is None:
            return None
        return self.entity_description.extra_attrs_fn(dev)
