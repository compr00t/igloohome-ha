"""Config flow for the igloohome (Mobile App) integration."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    SOURCE_REAUTH,
    SOURCE_RECONFIGURE,
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import IgloohomeBackendAuthError, IgloohomeCloudClient
from .cognito import (
    CognitoAuthClient,
    CognitoTokens,
    IgloohomeAuthError,
    IgloohomeConnectionError,
    IgloohomeMfaRequired,
)
from .const import (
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
    MAX_SCAN_INTERVAL_MINUTES,
    MIN_SCAN_INTERVAL_MINUTES,
)

_LOGGER = logging.getLogger(__name__)

CONF_MFA_CODE = "mfa_code"


class IgloohomeAppConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for igloohome (Mobile App)."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the config flow state."""
        self._pending_username: str = ""
        self._pending_password: str = ""
        self._pending_lockbox_only: bool = False
        self._mfa_challenge: IgloohomeMfaRequired | None = None

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> IgloohomeOptionsFlowHandler:
        """Get the options flow handler for this config entry."""
        return IgloohomeOptionsFlowHandler()

    def _build_credentials_schema(
        self,
        default_username: str = "",
        include_lockbox_toggle: bool = True,
        default_lockbox_only: bool = False,
    ) -> vol.Schema:
        """Build Voluptuous schema for credential entry."""
        fields: dict[Any, Any] = {
            vol.Required(CONF_USERNAME, default=default_username): TextSelector(
                TextSelectorConfig(
                    type=TextSelectorType.TEXT,
                    autocomplete="username",
                )
            ),
            vol.Required(CONF_PASSWORD): TextSelector(
                TextSelectorConfig(
                    type=TextSelectorType.PASSWORD,
                    autocomplete="current-password",
                )
            ),
        }
        if include_lockbox_toggle:
            fields[vol.Optional(CONF_LOCKBOX_ONLY, default=default_lockbox_only)] = (
                BooleanSelector()
            )
        return vol.Schema(fields)

    async def _async_verify_cloud_and_finish(
        self,
        tokens: CognitoTokens,
    ) -> ConfigFlowResult:
        """Verify GraphQL cloud access with the acquired Cognito tokens and finish flow."""
        session = async_get_clientsession(self.hass)
        auth_client = CognitoAuthClient(session)
        cloud_client = IgloohomeCloudClient(
            session,
            auth_client,
            username=self._pending_username,
            password=self._pending_password,
            tokens=tokens,
        )

        # Verify GraphQL access (surfaces auth/network errors immediately during setup)
        await cloud_client.async_fetch_devices(lockbox_only=self._pending_lockbox_only)
        active_tokens = cloud_client.tokens or tokens

        unique_id = (
            active_tokens.user_sub
            or self._pending_username.strip().lower()
        )
        entry_data: dict[str, Any] = {
            CONF_USERNAME: self._pending_username.strip(),
            CONF_PASSWORD: self._pending_password,
            CONF_ACCESS_TOKEN: active_tokens.access_token,
            CONF_ID_TOKEN: active_tokens.id_token,
            CONF_REFRESH_TOKEN: active_tokens.refresh_token,
            CONF_TOKEN_EXPIRES_AT: active_tokens.expires_at,
            CONF_CLIENT_ID: active_tokens.client_id,
            CONF_USER_SUB: active_tokens.user_sub,
            CONF_DEVICE_UUID: active_tokens.device_uuid,
            CONF_SIGNING_KEY_N: active_tokens.signing_key_n,
            CONF_SIGNING_KEY_D: active_tokens.signing_key_d,
            CONF_LOCKBOX_ONLY: self._pending_lockbox_only,
        }

        if self.source == SOURCE_REAUTH:
            reauth_entry = self._get_reauth_entry()
            await self.async_set_unique_id(unique_id)
            self._abort_if_unique_id_mismatch(reason="wrong_account")
            return self.async_update_reload_and_abort(
                reauth_entry,
                data_updates=entry_data,
            )

        if self.source == SOURCE_RECONFIGURE:
            reconfig_entry = self._get_reconfigure_entry()
            await self.async_set_unique_id(unique_id)
            self._abort_if_unique_id_mismatch(reason="wrong_account")
            return self.async_update_reload_and_abort(
                reconfig_entry,
                data_updates=entry_data,
            )

        await self.async_set_unique_id(unique_id)
        self._abort_if_unique_id_configured()

        title = active_tokens.email or self._pending_username.strip()
        return self.async_create_entry(
            title=f"igloohome ({title})",
            data=entry_data,
            options={
                CONF_LOCKBOX_ONLY: self._pending_lockbox_only,
                CONF_SCAN_INTERVAL_MINUTES: DEFAULT_SCAN_INTERVAL_MINUTES,
            },
        )

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step where the user enters igloohome credentials."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._pending_username = str(user_input[CONF_USERNAME]).strip()
            self._pending_password = str(user_input[CONF_PASSWORD])
            self._pending_lockbox_only = bool(user_input.get(CONF_LOCKBOX_ONLY, False))

            session = async_get_clientsession(self.hass)
            auth_client = CognitoAuthClient(session)

            try:
                tokens = await auth_client.async_login(
                    self._pending_username,
                    self._pending_password,
                )
                return await self._async_verify_cloud_and_finish(tokens)
            except IgloohomeMfaRequired as mfa_err:
                self._mfa_challenge = mfa_err
                return await self.async_step_mfa()
            except IgloohomeBackendAuthError as err:
                _LOGGER.error("Cognito login succeeded, but GraphQL rejected token: %s", err)
                errors["base"] = "backend_token_rejected"
            except IgloohomeAuthError as err:
                _LOGGER.warning("igloohome Cognito authentication failed: %s", err)
                errors["base"] = "invalid_auth"
            except IgloohomeConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during igloohome login")
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="user",
            data_schema=self._build_credentials_schema(
                default_username=self._pending_username,
                include_lockbox_toggle=True,
                default_lockbox_only=self._pending_lockbox_only,
            ),
            errors=errors,
        )

    async def async_step_mfa(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle two-factor / OTP verification if enabled on the igloohome account."""
        if self._mfa_challenge is None:
            return await self.async_step_user()

        errors: dict[str, str] = {}
        if user_input is not None:
            code = str(user_input.get(CONF_MFA_CODE, "")).strip()
            session = async_get_clientsession(self.hass)
            auth_client = CognitoAuthClient(session)
            try:
                tokens = await auth_client.async_respond_to_mfa(
                    challenge_name=self._mfa_challenge.challenge_name,
                    session=self._mfa_challenge.session,
                    challenge_parameters=self._mfa_challenge.challenge_parameters,
                    code=code,
                    client_id=self._mfa_challenge.client_id,
                    fallback_email=self._pending_username,
                    signing_key=self._mfa_challenge.signing_key,
                )
                self._mfa_challenge = None
                return await self._async_verify_cloud_and_finish(tokens)
            except IgloohomeAuthError:
                errors["base"] = "invalid_mfa_code"
            except IgloohomeConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during igloohome MFA verification")
                errors["base"] = "unknown"

        mfa_schema = vol.Schema(
            {
                vol.Required(CONF_MFA_CODE): TextSelector(
                    TextSelectorConfig(
                        type=TextSelectorType.TEXT,
                        autocomplete="one-time-code",
                    )
                ),
            }
        )
        return self.async_show_form(
            step_id="mfa",
            data_schema=mfa_schema,
            description_placeholders={"username": self._pending_username},
            errors=errors,
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Handle initiation of re-authentication when credentials expire."""
        self._pending_username = str(entry_data.get(CONF_USERNAME, ""))
        self._pending_lockbox_only = bool(entry_data.get(CONF_LOCKBOX_ONLY, False))
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle re-authentication credential submission."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._pending_username = str(user_input[CONF_USERNAME]).strip()
            self._pending_password = str(user_input[CONF_PASSWORD])

            session = async_get_clientsession(self.hass)
            auth_client = CognitoAuthClient(session)
            reauth_entry = self._get_reauth_entry()
            existing_uuid = str(reauth_entry.data.get(CONF_DEVICE_UUID, "")) or None
            try:
                tokens = await auth_client.async_login(
                    self._pending_username,
                    self._pending_password,
                    device_uuid=existing_uuid,
                )
                return await self._async_verify_cloud_and_finish(tokens)
            except IgloohomeMfaRequired as mfa_err:
                self._mfa_challenge = mfa_err
                return await self.async_step_mfa()
            except IgloohomeBackendAuthError as err:
                _LOGGER.error("Cognito login succeeded, but GraphQL rejected token: %s", err)
                errors["base"] = "backend_token_rejected"
            except IgloohomeAuthError as err:
                _LOGGER.warning("igloohome Cognito authentication failed: %s", err)
                errors["base"] = "invalid_auth"
            except IgloohomeConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during igloohome reauthentication")
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=self._build_credentials_schema(
                default_username=self._pending_username,
                include_lockbox_toggle=False,
            ),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Allow the user to update their igloohome login credentials from the UI."""
        reconfig_entry = self._get_reconfigure_entry()
        if not self._pending_username:
            self._pending_username = str(reconfig_entry.data.get(CONF_USERNAME, ""))
            self._pending_lockbox_only = bool(
                reconfig_entry.options.get(
                    CONF_LOCKBOX_ONLY,
                    reconfig_entry.data.get(CONF_LOCKBOX_ONLY, False),
                )
            )

        errors: dict[str, str] = {}
        if user_input is not None:
            self._pending_username = str(user_input[CONF_USERNAME]).strip()
            self._pending_password = str(user_input[CONF_PASSWORD])
            self._pending_lockbox_only = bool(
                user_input.get(CONF_LOCKBOX_ONLY, self._pending_lockbox_only)
            )

            session = async_get_clientsession(self.hass)
            auth_client = CognitoAuthClient(session)
            existing_uuid = str(reconfig_entry.data.get(CONF_DEVICE_UUID, "")) or None
            try:
                tokens = await auth_client.async_login(
                    self._pending_username,
                    self._pending_password,
                    device_uuid=existing_uuid,
                )
                return await self._async_verify_cloud_and_finish(tokens)
            except IgloohomeMfaRequired as mfa_err:
                self._mfa_challenge = mfa_err
                return await self.async_step_mfa()
            except IgloohomeBackendAuthError as err:
                _LOGGER.error("Cognito login succeeded, but GraphQL rejected token: %s", err)
                errors["base"] = "backend_token_rejected"
            except IgloohomeAuthError as err:
                _LOGGER.warning("igloohome Cognito authentication failed: %s", err)
                errors["base"] = "invalid_auth"
            except IgloohomeConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected error during igloohome reconfigure")
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self._build_credentials_schema(
                default_username=self._pending_username,
                include_lockbox_toggle=True,
                default_lockbox_only=self._pending_lockbox_only,
            ),
            errors=errors,
        )


class IgloohomeOptionsFlowHandler(OptionsFlow):
    """Handle options for the igloohome (Mobile App) integration."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage polling interval and device filtering options."""
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data={
                    CONF_SCAN_INTERVAL_MINUTES: int(
                        user_input[CONF_SCAN_INTERVAL_MINUTES]
                    ),
                    CONF_LOCKBOX_ONLY: bool(user_input[CONF_LOCKBOX_ONLY]),
                },
            )

        current_interval = int(
            self.config_entry.options.get(
                CONF_SCAN_INTERVAL_MINUTES,
                self.config_entry.data.get(
                    CONF_SCAN_INTERVAL_MINUTES, DEFAULT_SCAN_INTERVAL_MINUTES
                ),
            )
        )
        current_lockbox_only = bool(
            self.config_entry.options.get(
                CONF_LOCKBOX_ONLY,
                self.config_entry.data.get(CONF_LOCKBOX_ONLY, False),
            )
        )

        schema = vol.Schema(
            {
                vol.Required(
                    CONF_SCAN_INTERVAL_MINUTES, default=current_interval
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=MIN_SCAN_INTERVAL_MINUTES,
                        max=MAX_SCAN_INTERVAL_MINUTES,
                        step=1,
                        unit_of_measurement="min",
                        mode=NumberSelectorMode.BOX,
                    )
                ),
                vol.Required(
                    CONF_LOCKBOX_ONLY, default=current_lockbox_only
                ): BooleanSelector(),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
