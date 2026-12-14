"""DataUpdateCoordinator for the igloohome (Mobile App) integration."""

from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import IgloohomeBackendAuthError, IgloohomeCloudClient, IgloohomeDevice
from .cognito import (
    CognitoAuthClient,
    CognitoTokens,
    IgloohomeAuthError,
    IgloohomeConnectionError,
    IgloohomeMfaRequired,
)
from .const import (
    COGNITO_CLIENT_IDS,
    CONF_ACCESS_TOKEN,
    CONF_CLIENT_ID,
    CONF_DEVICE_UUID,
    CONF_ID_TOKEN,
    CONF_LOCKBOX_ONLY,
    CONF_REFRESH_TOKEN,
    CONF_SCAN_INTERVAL_MINUTES,
    CONF_SIGNING_KEY_D,
    CONF_SIGNING_KEY_N,
    CONF_TOKEN_EXPIRES_AT,
    CONF_USER_SUB,
    DEFAULT_SCAN_INTERVAL_MINUTES,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

type IgloohomeConfigEntry = ConfigEntry[IgloohomeDataUpdateCoordinator]


class IgloohomeDataUpdateCoordinator(DataUpdateCoordinator[dict[str, IgloohomeDevice]]):
    """Coordinator polling igloohome cloud for Lockbox battery & firmware updates."""

    config_entry: IgloohomeConfigEntry

    def __init__(self, hass: HomeAssistant, entry: IgloohomeConfigEntry) -> None:
        """Initialize the igloohome coordinator."""
        scan_minutes = int(
            entry.options.get(
                CONF_SCAN_INTERVAL_MINUTES,
                entry.data.get(CONF_SCAN_INTERVAL_MINUTES, DEFAULT_SCAN_INTERVAL_MINUTES),
            )
        )
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=timedelta(minutes=max(5, scan_minutes)),
        )

        self.applied_options: dict[str, object] = dict(entry.options)
        self.lockbox_only: bool = bool(
            entry.options.get(CONF_LOCKBOX_ONLY, entry.data.get(CONF_LOCKBOX_ONLY, False))
        )

        session = async_get_clientsession(hass)
        self.auth_client = CognitoAuthClient(session)

        stored_tokens: CognitoTokens | None = None
        if entry.data.get(CONF_ACCESS_TOKEN):
            stored_tokens = CognitoTokens(
                access_token=str(entry.data.get(CONF_ACCESS_TOKEN, "")),
                id_token=str(entry.data.get(CONF_ID_TOKEN, "")),
                refresh_token=str(entry.data.get(CONF_REFRESH_TOKEN, "")),
                expires_at=float(entry.data.get(CONF_TOKEN_EXPIRES_AT, 0.0)),
                client_id=str(entry.data.get(CONF_CLIENT_ID, COGNITO_CLIENT_IDS[0])),
                user_sub=str(entry.data.get(CONF_USER_SUB, "")),
                username=str(entry.data.get(CONF_USERNAME, "")),
                email=str(entry.data.get(CONF_USERNAME, "")),
                device_uuid=str(entry.data.get(CONF_DEVICE_UUID, "")),
                signing_key_n=str(entry.data.get(CONF_SIGNING_KEY_N, "")),
                signing_key_d=str(entry.data.get(CONF_SIGNING_KEY_D, "")),
            )

        self.client = IgloohomeCloudClient(
            session,
            self.auth_client,
            username=str(entry.data.get(CONF_USERNAME, "")),
            password=str(entry.data.get(CONF_PASSWORD, "")),
            tokens=stored_tokens,
            on_token_update=self._handle_token_update,
        )

    def _handle_token_update(self, tokens: CognitoTokens) -> None:
        """Persist refreshed Cognito tokens and signing keys to the ConfigEntry."""
        new_data = {
            **self.config_entry.data,
            CONF_ACCESS_TOKEN: tokens.access_token,
            CONF_ID_TOKEN: tokens.id_token,
            CONF_REFRESH_TOKEN: tokens.refresh_token,
            CONF_TOKEN_EXPIRES_AT: tokens.expires_at,
            CONF_CLIENT_ID: tokens.client_id,
        }
        if tokens.user_sub:
            new_data[CONF_USER_SUB] = tokens.user_sub
        if tokens.device_uuid:
            new_data[CONF_DEVICE_UUID] = tokens.device_uuid
        if tokens.signing_key_n:
            new_data[CONF_SIGNING_KEY_N] = tokens.signing_key_n
        if tokens.signing_key_d:
            new_data[CONF_SIGNING_KEY_D] = tokens.signing_key_d
        self.hass.config_entries.async_update_entry(self.config_entry, data=new_data)

    async def _async_update_data(self) -> dict[str, IgloohomeDevice]:
        """Fetch the latest Lockbox & smart lock data from igloohome cloud."""
        try:
            return await self.client.async_fetch_devices(lockbox_only=self.lockbox_only)
        except (IgloohomeAuthError, IgloohomeBackendAuthError, IgloohomeMfaRequired) as err:
            raise ConfigEntryAuthFailed(
                f"igloohome authentication failed: {err}"
            ) from err
        except IgloohomeConnectionError as err:
            raise UpdateFailed(f"Error communicating with igloohome cloud: {err}") from err
