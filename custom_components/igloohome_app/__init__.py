"""The igloohome (Mobile App) integration."""

from __future__ import annotations

from homeassistant.const import Platform
from homeassistant.core import HomeAssistant

from .coordinator import IgloohomeConfigEntry, IgloohomeDataUpdateCoordinator

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.UPDATE,
    Platform.BUTTON,
]


async def async_setup_entry(hass: HomeAssistant, entry: IgloohomeConfigEntry) -> bool:
    """Set up igloohome (Mobile App) from a config entry."""
    coordinator = IgloohomeDataUpdateCoordinator(hass, entry)
    await coordinator.async_config_entry_first_refresh()

    entry.runtime_data = coordinator
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: IgloohomeConfigEntry) -> bool:
    """Unload a config entry."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: IgloohomeConfigEntry) -> None:
    """Clean up registered mobile app session when entry is deleted."""
    coordinator = getattr(entry, "runtime_data", None)
    if coordinator is not None:
        await coordinator.client.async_delete_app_session()


async def _async_update_listener(hass: HomeAssistant, entry: IgloohomeConfigEntry) -> None:
    """Reload the config entry only when user options changed (not on token refresh)."""
    coordinator = getattr(entry, "runtime_data", None)
    if coordinator is not None and dict(entry.options) == coordinator.applied_options:
        return
    await hass.config_entries.async_reload(entry.entry_id)
