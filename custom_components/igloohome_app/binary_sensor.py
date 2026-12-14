"""Binary sensor platform for igloohome low-battery and firmware update alerts."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .api import IgloohomeDevice
from .coordinator import IgloohomeConfigEntry, IgloohomeDataUpdateCoordinator
from .entity import IgloohomeEntity


@dataclass(frozen=True, kw_only=True)
class IgloohomeBinarySensorEntityDescription(BinarySensorEntityDescription):
    """Describe an igloohome binary sensor entity."""

    is_on_fn: Callable[[IgloohomeDevice], bool | None]
    exists_fn: Callable[[IgloohomeDevice], bool] = lambda _: True
    extra_attrs_fn: Callable[[IgloohomeDevice], dict[str, Any]] | None = None


BINARY_SENSOR_DESCRIPTIONS: tuple[IgloohomeBinarySensorEntityDescription, ...] = (
    IgloohomeBinarySensorEntityDescription(
        key="battery_low",
        translation_key="battery_low",
        device_class=BinarySensorDeviceClass.BATTERY,
        exists_fn=lambda dev: dev.has_battery,
        is_on_fn=lambda dev: dev.battery_low,
        extra_attrs_fn=lambda dev: {
            "battery_level": dev.battery_level,
            "battery_mode": dev.battery_mode,
        },
    ),
    IgloohomeBinarySensorEntityDescription(
        key="firmware_update_available",
        translation_key="firmware_update_available",
        device_class=BinarySensorDeviceClass.UPDATE,
        entity_category=EntityCategory.DIAGNOSTIC,
        is_on_fn=lambda dev: dev.firmware_update_available,
        extra_attrs_fn=lambda dev: {
            "installed_version": dev.firmware_version,
            "latest_version": dev.latest_firmware_version,
            "firmware_uid": dev.firmware_uid,
        },
    ),
    IgloohomeBinarySensorEntityDescription(
        key="cloud_online",
        translation_key="cloud_online",
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
        entity_category=EntityCategory.DIAGNOSTIC,
        exists_fn=lambda dev: dev.is_online is not None or bool(dev.linked_bridges),
        is_on_fn=lambda dev: dev.is_online,
        extra_attrs_fn=lambda dev: {
            "linked_bridges": dev.linked_bridges,
        },
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: IgloohomeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up igloohome binary sensors based on a config entry."""
    coordinator = entry.runtime_data
    known_keys: set[tuple[str, str]] = set()

    @callback
    def _async_discover_devices() -> None:
        new_entities: list[IgloohomeBinarySensorEntity] = []
        for dev_uid, dev in (coordinator.data or {}).items():
            for desc in BINARY_SENSOR_DESCRIPTIONS:
                pair = (dev_uid, desc.key)
                if pair in known_keys or not desc.exists_fn(dev):
                    continue
                known_keys.add(pair)
                new_entities.append(
                    IgloohomeBinarySensorEntity(coordinator, dev_uid, desc)
                )
        if new_entities:
            async_add_entities(new_entities)

    _async_discover_devices()
    entry.async_on_unload(coordinator.async_add_listener(_async_discover_devices))


class IgloohomeBinarySensorEntity(IgloohomeEntity, BinarySensorEntity):
    """Representation of an igloohome binary sensor."""

    entity_description: IgloohomeBinarySensorEntityDescription

    def __init__(
        self,
        coordinator: IgloohomeDataUpdateCoordinator,
        device_uid: str,
        description: IgloohomeBinarySensorEntityDescription,
    ) -> None:
        """Initialize the binary sensor."""
        super().__init__(coordinator, device_uid, description.key)
        self.entity_description = description

    @property
    def is_on(self) -> bool | None:
        """Return True if the binary sensor condition is active."""
        dev = self.device_data
        if dev is None:
            return None
        return self.entity_description.is_on_fn(dev)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return extra state attributes."""
        dev = self.device_data
        if dev is None or self.entity_description.extra_attrs_fn is None:
            return None
        return self.entity_description.extra_attrs_fn(dev)
