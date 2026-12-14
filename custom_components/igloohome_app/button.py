"""Button platform to manually refresh igloohome cloud data after Bluetooth sync."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .coordinator import IgloohomeConfigEntry, IgloohomeDataUpdateCoordinator
from .entity import IgloohomeEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: IgloohomeConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up igloohome refresh button entities."""
    coordinator = entry.runtime_data
    known_devices: set[str] = set()

    @callback
    def _async_discover_devices() -> None:
        new_entities: list[IgloohomeRefreshButton] = []
        for dev_uid in coordinator.data or {}:
            if dev_uid in known_devices:
                continue
            known_devices.add(dev_uid)
            new_entities.append(IgloohomeRefreshButton(coordinator, dev_uid))
        if new_entities:
            async_add_entities(new_entities)

    _async_discover_devices()
    entry.async_on_unload(coordinator.async_add_listener(_async_discover_devices))


class IgloohomeRefreshButton(IgloohomeEntity, ButtonEntity):
    """Button triggering an immediate cloud refresh after syncing in the mobile app."""

    _attr_translation_key = "refresh_cloud"
    _attr_icon = "mdi:cloud-refresh"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(
        self,
        coordinator: IgloohomeDataUpdateCoordinator,
        device_uid: str,
    ) -> None:
        """Initialize the refresh button."""
        super().__init__(coordinator, device_uid, "refresh_cloud")

    async def async_press(self) -> None:
        """Handle button press by requesting an immediate coordinator refresh."""
        await self.coordinator.async_request_refresh()
