"""Base entity class for igloohome (Mobile App) devices."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .api import IgloohomeDevice
from .const import DOMAIN, MANUFACTURER
from .coordinator import IgloohomeDataUpdateCoordinator


class IgloohomeEntity(CoordinatorEntity[IgloohomeDataUpdateCoordinator]):
    """Base entity representing an igloohome Lockbox or smart access device."""

    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: IgloohomeDataUpdateCoordinator,
        device_uid: str,
        entity_key: str,
    ) -> None:
        """Initialize the igloohome entity."""
        super().__init__(coordinator)
        self._device_uid = device_uid
        self._attr_unique_id = f"{device_uid}_{entity_key}"

    @property
    def device_data(self) -> IgloohomeDevice | None:
        """Return the latest device object from the coordinator."""
        if not self.coordinator.data:
            return None
        return self.coordinator.data.get(self._device_uid)

    @property
    def available(self) -> bool:
        """Return True if the coordinator is healthy and the device is present."""
        return super().available and self.device_data is not None

    @property
    def device_info(self) -> DeviceInfo:
        """Return Home Assistant DeviceInfo metadata for the Lockbox / lock."""
        dev = self.device_data
        if dev is None:
            return DeviceInfo(
                identifiers={(DOMAIN, self._device_uid)},
                manufacturer=MANUFACTURER,
            )

        return DeviceInfo(
            identifiers={(DOMAIN, dev.unique_id)},
            name=dev.display_name,
            manufacturer=MANUFACTURER,
            model=dev.model_name,
            sw_version=dev.firmware_version,
            serial_number=dev.bluetooth_device_name,
            suggested_area=dev.property_name,
        )
