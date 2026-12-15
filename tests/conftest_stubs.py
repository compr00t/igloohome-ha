"""Lightweight stubs for running the test suite in pure Python when HA isn't installed."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
import sys
import types
from typing import Any


def install_stubs_if_needed() -> None:
    """Install minimal aiohttp, voluptuous, and homeassistant stubs if missing."""
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        aio = types.ModuleType("aiohttp")

        class ClientError(Exception):
            pass

        class ClientSession:
            pass

        class ClientTimeout:
            def __init__(self, *, total: float | None = None) -> None:
                self.total = total

        aio.ClientError = ClientError
        aio.ClientSession = ClientSession
        aio.ClientTimeout = ClientTimeout
        sys.modules["aiohttp"] = aio

    try:
        import voluptuous  # noqa: F401
    except ImportError:
        vol = types.ModuleType("voluptuous")

        class _Marker:
            def __init__(self, key: str, default: Any = None) -> None:
                self.schema = key
                self.default = default

            def __hash__(self) -> int:
                return hash(self.schema)

            def __eq__(self, other: object) -> bool:
                if isinstance(other, _Marker):
                    return self.schema == other.schema
                return self.schema == other

        class Schema:
            def __init__(self, schema: Any) -> None:
                self.schema = schema

            def __call__(self, data: Any) -> Any:
                return data

        vol.Required = _Marker
        vol.Optional = _Marker
        vol.Schema = Schema
        sys.modules["voluptuous"] = vol

    try:
        import homeassistant  # noqa: F401
        return
    except ImportError:
        pass

    def _mk_mod(name: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        sys.modules[name] = mod
        return mod

    _mk_mod("homeassistant")

    # homeassistant.const
    ha_const = _mk_mod("homeassistant.const")
    ha_const.CONF_USERNAME = "username"
    ha_const.CONF_PASSWORD = "password"
    ha_const.PERCENTAGE = "%"

    class Platform(StrEnum):
        SENSOR = "sensor"
        BINARY_SENSOR = "binary_sensor"
        UPDATE = "update"
        BUTTON = "button"

    class EntityCategory(StrEnum):
        CONFIG = "config"
        DIAGNOSTIC = "diagnostic"

    ha_const.Platform = Platform
    ha_const.EntityCategory = EntityCategory

    # homeassistant.core
    ha_core = _mk_mod("homeassistant.core")

    class HomeAssistant:
        def __init__(self) -> None:
            self.config_entries = FakeConfigEntriesManager()

    def callback(func: Callable[..., Any]) -> Callable[..., Any]:
        return func

    ha_core.HomeAssistant = HomeAssistant
    ha_core.callback = callback

    # homeassistant.exceptions
    ha_exc = _mk_mod("homeassistant.exceptions")

    class ConfigEntryAuthFailed(Exception):
        pass

    ha_exc.ConfigEntryAuthFailed = ConfigEntryAuthFailed

    # homeassistant.config_entries
    ha_ce = _mk_mod("homeassistant.config_entries")
    ha_ce.SOURCE_USER = "user"
    ha_ce.SOURCE_REAUTH = "reauth"
    ha_ce.SOURCE_RECONFIGURE = "reconfigure"

    type ConfigFlowResult = dict[str, Any]
    ha_ce.ConfigFlowResult = dict

    class ConfigEntry:
        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        def __init__(
            self,
            *,
            entry_id: str = "entry_1",
            data: dict[str, Any] | None = None,
            options: dict[str, Any] | None = None,
            unique_id: str | None = None,
            title: str = "igloohome",
        ) -> None:
            self.entry_id = entry_id
            self.data = dict(data or {})
            self.options = dict(options or {})
            self.unique_id = unique_id
            self.title = title
            self.runtime_data: Any = None
            self._unload_callbacks: list[Callable[[], None]] = []
            self._update_listeners: list[Callable[..., Any]] = []

        def async_on_unload(self, cb: Callable[[], None]) -> None:
            self._unload_callbacks.append(cb)

        def add_update_listener(self, listener: Callable[..., Any]) -> Callable[[], None]:
            self._update_listeners.append(listener)
            return lambda: self._update_listeners.remove(listener)

        def as_dict(self) -> dict[str, Any]:
            return {
                "entry_id": self.entry_id,
                "title": self.title,
                "unique_id": self.unique_id,
                "data": dict(self.data),
                "options": dict(self.options),
            }

    class FakeAbortFlow(Exception):
        def __init__(self, reason: str) -> None:
            super().__init__(reason)
            self.reason = reason

    class ConfigFlow:
        def __init_subclass__(cls, domain: str | None = None, **kwargs: Any) -> None:
            super().__init_subclass__(**kwargs)
            cls._domain = domain

        hass: Any = None
        context: dict[str, Any] = {}
        unique_id: str | None = None
        _existing_unique_ids: set[str] = set()
        _reauth_entry: ConfigEntry | None = None
        _reconfigure_entry: ConfigEntry | None = None

        @property
        def source(self) -> str:
            return str(self.context.get("source", "user"))

        async def async_set_unique_id(self, uid: str) -> None:
            self.unique_id = uid

        def _abort_if_unique_id_configured(self) -> None:
            if self.unique_id and self.unique_id in self._existing_unique_ids:
                raise FakeAbortFlow("already_configured")

        def _abort_if_unique_id_mismatch(self, *, reason: str = "wrong_account") -> None:
            target = self._reauth_entry or self._reconfigure_entry
            if target and target.unique_id and self.unique_id != target.unique_id:
                raise FakeAbortFlow(reason)

        def _get_reauth_entry(self) -> ConfigEntry:
            assert self._reauth_entry is not None
            return self._reauth_entry

        def _get_reconfigure_entry(self) -> ConfigEntry:
            assert self._reconfigure_entry is not None
            return self._reconfigure_entry

        def async_update_reload_and_abort(
            self,
            entry: ConfigEntry,
            *,
            data_updates: dict[str, Any],
        ) -> dict[str, Any]:
            entry.data.update(data_updates)
            reason = (
                "reauth_successful"
                if self.source == "reauth"
                else "reconfigure_successful"
            )
            return {"type": "abort", "reason": reason, "entry": entry}

        def async_create_entry(
            self,
            *,
            title: str,
            data: dict[str, Any],
            options: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "create_entry",
                "title": title,
                "data": data,
                "options": options or {},
            }

        def async_show_form(
            self,
            *,
            step_id: str,
            data_schema: Any = None,
            errors: dict[str, str] | None = None,
            description_placeholders: dict[str, str] | None = None,
        ) -> dict[str, Any]:
            return {
                "type": "form",
                "step_id": step_id,
                "data_schema": data_schema,
                "errors": errors or {},
                "description_placeholders": description_placeholders or {},
            }

    class OptionsFlow:
        config_entry: ConfigEntry

        def async_create_entry(self, *, title: str, data: dict[str, Any]) -> dict[str, Any]:
            return {"type": "create_entry", "title": title, "data": data}

        def async_show_form(self, *, step_id: str, data_schema: Any = None) -> dict[str, Any]:
            return {"type": "form", "step_id": step_id, "data_schema": data_schema}

    class FakeConfigEntriesManager:
        def __init__(self) -> None:
            self.forwarded_platforms: list[Any] = []
            self.unloaded_platforms: list[Any] = []
            self.reloaded_entries: list[str] = []

        def async_update_entry(
            self, entry: ConfigEntry, *, data: dict[str, Any] | None = None
        ) -> None:
            if data is not None:
                entry.data = dict(data)

        async def async_forward_entry_setups(
            self, entry: ConfigEntry, platforms: list[Any]
        ) -> None:
            self.forwarded_platforms.extend(platforms)

        async def async_unload_platforms(
            self, entry: ConfigEntry, platforms: list[Any]
        ) -> bool:
            self.unloaded_platforms.extend(platforms)
            return True

        async def async_reload(self, entry_id: str) -> None:
            self.reloaded_entries.append(entry_id)

    ha_ce.ConfigEntry = ConfigEntry
    ha_ce.ConfigFlow = ConfigFlow
    ha_ce.OptionsFlow = OptionsFlow
    ha_ce.FakeAbortFlow = FakeAbortFlow

    # homeassistant.helpers
    ha_helpers = _mk_mod("homeassistant.helpers")

    ha_er = _mk_mod("homeassistant.helpers.entity_registry")

    @dataclass
    class FakeRegistryEntry:
        entity_id: str
        unique_id: str
        config_entry_id: str

    class FakeEntityRegistry:
        def __init__(self) -> None:
            self.entries: dict[str, FakeRegistryEntry] = {}

        def async_remove(self, entity_id: str) -> None:
            self.entries.pop(entity_id, None)

    def _async_get_er(hass: Any) -> FakeEntityRegistry:
        if not hasattr(hass, "_entity_registry"):
            hass._entity_registry = FakeEntityRegistry()
        return hass._entity_registry

    def _async_entries_for_config_entry(
        registry: FakeEntityRegistry, config_entry_id: str
    ) -> list[FakeRegistryEntry]:
        return [
            e for e in list(registry.entries.values()) if e.config_entry_id == config_entry_id
        ]

    ha_er.FakeRegistryEntry = FakeRegistryEntry
    ha_er.async_get = _async_get_er
    ha_er.async_entries_for_config_entry = _async_entries_for_config_entry
    ha_helpers.entity_registry = ha_er

    ha_aio = _mk_mod("homeassistant.helpers.aiohttp_client")
    ha_aio.async_get_clientsession = lambda hass: getattr(hass, "_session", None)

    ha_dr = _mk_mod("homeassistant.helpers.device_registry")

    class DeviceInfo(dict):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)

    ha_dr.DeviceInfo = DeviceInfo

    ha_ep = _mk_mod("homeassistant.helpers.entity_platform")
    ha_ep.AddEntitiesCallback = Callable[[list[Any]], None]

    ha_sel = _mk_mod("homeassistant.helpers.selector")

    class TextSelectorType(StrEnum):
        TEXT = "text"
        PASSWORD = "password"
        EMAIL = "email"

    class NumberSelectorMode(StrEnum):
        BOX = "box"
        SLIDER = "slider"

    @dataclass
    class TextSelectorConfig:
        type: TextSelectorType = TextSelectorType.TEXT
        autocomplete: str | None = None

    class TextSelector:
        def __init__(self, config: TextSelectorConfig | None = None) -> None:
            self.config = config

    class BooleanSelector:
        pass

    @dataclass
    class NumberSelectorConfig:
        min: float = 0
        max: float = 100
        step: float = 1
        unit_of_measurement: str | None = None
        mode: NumberSelectorMode = NumberSelectorMode.BOX

    class NumberSelector:
        def __init__(self, config: NumberSelectorConfig | None = None) -> None:
            self.config = config

    ha_sel.TextSelectorType = TextSelectorType
    ha_sel.TextSelectorConfig = TextSelectorConfig
    ha_sel.TextSelector = TextSelector
    ha_sel.BooleanSelector = BooleanSelector
    ha_sel.NumberSelectorMode = NumberSelectorMode
    ha_sel.NumberSelectorConfig = NumberSelectorConfig
    ha_sel.NumberSelector = NumberSelector

    ha_uc = _mk_mod("homeassistant.helpers.update_coordinator")

    class UpdateFailed(Exception):
        pass

    class DataUpdateCoordinator:
        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        def __init__(
            self,
            hass: Any,
            logger: Any,
            *,
            config_entry: Any = None,
            name: str = "",
            update_interval: Any = None,
        ) -> None:
            self.hass = hass
            self.logger = logger
            self.config_entry = config_entry
            self.name = name
            self.update_interval = update_interval
            self.data: Any = None
            self.last_update_success: bool = True
            self._listeners: list[Callable[[], None]] = []
            self.refresh_requests: int = 0

        def async_add_listener(self, update_callback: Callable[[], None]) -> Callable[[], None]:
            self._listeners.append(update_callback)
            return lambda: self._listeners.remove(update_callback)

        def _notify_listeners(self) -> None:
            for cb in list(self._listeners):
                cb()

        async def async_config_entry_first_refresh(self) -> None:
            self.data = await self._async_update_data()
            self.last_update_success = True
            self._notify_listeners()

        async def async_request_refresh(self) -> None:
            self.refresh_requests += 1
            self.data = await self._async_update_data()
            self.last_update_success = True
            self._notify_listeners()

    class CoordinatorEntity:
        def __class_getitem__(cls, item: Any) -> Any:
            return cls

        def __init__(self, coordinator: DataUpdateCoordinator) -> None:
            self.coordinator = coordinator

        @property
        def available(self) -> bool:
            return self.coordinator.last_update_success

        @property
        def unique_id(self) -> str | None:
            return getattr(self, "_attr_unique_id", None)

    ha_uc.UpdateFailed = UpdateFailed
    ha_uc.DataUpdateCoordinator = DataUpdateCoordinator
    ha_uc.CoordinatorEntity = CoordinatorEntity

    # homeassistant.components.*
    _mk_mod("homeassistant.components")

    ha_diag = _mk_mod("homeassistant.components.diagnostics")

    def async_redact_data(data: Any, to_redact: set[str]) -> Any:
        if isinstance(data, dict):
            return {
                k: ("**REDACTED**" if k in to_redact else async_redact_data(v, to_redact))
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [async_redact_data(item, to_redact) for item in data]
        return data

    ha_diag.async_redact_data = async_redact_data

    ha_sensor = _mk_mod("homeassistant.components.sensor")

    class SensorDeviceClass(StrEnum):
        BATTERY = "battery"
        TIMESTAMP = "timestamp"

    class SensorStateClass(StrEnum):
        MEASUREMENT = "measurement"

    @dataclass(frozen=True, kw_only=True)
    class SensorEntityDescription:
        key: str
        translation_key: str | None = None
        icon: str | None = None
        device_class: SensorDeviceClass | None = None
        native_unit_of_measurement: str | None = None
        state_class: SensorStateClass | None = None
        entity_category: Any = None

    class SensorEntity:
        entity_description: SensorEntityDescription

    ha_sensor.SensorDeviceClass = SensorDeviceClass
    ha_sensor.SensorStateClass = SensorStateClass
    ha_sensor.SensorEntityDescription = SensorEntityDescription
    ha_sensor.SensorEntity = SensorEntity

    ha_bs = _mk_mod("homeassistant.components.binary_sensor")

    class BinarySensorDeviceClass(StrEnum):
        BATTERY = "battery"
        UPDATE = "update"
        CONNECTIVITY = "connectivity"

    @dataclass(frozen=True, kw_only=True)
    class BinarySensorEntityDescription:
        key: str
        translation_key: str | None = None
        icon: str | None = None
        device_class: BinarySensorDeviceClass | None = None
        entity_category: Any = None

    class BinarySensorEntity:
        entity_description: BinarySensorEntityDescription

    ha_bs.BinarySensorDeviceClass = BinarySensorDeviceClass
    ha_bs.BinarySensorEntityDescription = BinarySensorEntityDescription
    ha_bs.BinarySensorEntity = BinarySensorEntity

    ha_upd = _mk_mod("homeassistant.components.update")

    class UpdateDeviceClass(StrEnum):
        FIRMWARE = "firmware"

    class UpdateEntity:
        _attr_device_class: UpdateDeviceClass | None = None
        _attr_translation_key: str | None = None

        @property
        def state(self) -> str:
            inst = getattr(self, "installed_version", None)
            lat = getattr(self, "latest_version", None)
            if inst is None or lat is None:
                return "unknown"
            return "on" if inst != lat else "off"

    ha_upd.UpdateDeviceClass = UpdateDeviceClass
    ha_upd.UpdateEntity = UpdateEntity

    ha_btn = _mk_mod("homeassistant.components.button")

    class ButtonEntity:
        _attr_translation_key: str | None = None
        _attr_icon: str | None = None
        _attr_entity_category: Any = None

    ha_btn.ButtonEntity = ButtonEntity
