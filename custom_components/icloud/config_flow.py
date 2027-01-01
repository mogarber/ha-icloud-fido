"""Config flow to configure the iCloud integration."""

from collections.abc import Mapping
import logging
import os
from typing import TYPE_CHECKING, Any, override

import probatio
from pyicloud.exceptions import (
    PyiCloudAuthRequiredException,
    PyiCloudException,
    PyiCloudFailedLoginException,
    PyiCloudNoDevicesException,
    PyiCloudServiceNotActivatedException,
)

from homeassistant.config_entries import SOURCE_USER, ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.helpers.storage import Store

from .api import (
    IcloudService,
    SecurityKeyError,
    SecurityKeyTimeout,
    list_security_keys,
    security_key_label,
)
from .const import (
    CONF_GPS_ACCURACY_THRESHOLD,
    CONF_MAX_INTERVAL,
    CONF_WITH_FAMILY,
    DEFAULT_GPS_ACCURACY_THRESHOLD,
    DEFAULT_MAX_INTERVAL,
    DEFAULT_WITH_FAMILY,
    DOMAIN,
    STORAGE_KEY,
    STORAGE_VERSION,
)
from .recovery import async_claim_attempt

CONF_TRUSTED_DEVICE = "trusted_device"
CONF_VERIFICATION_CODE = "verification_code"
CONF_REQUEST_NEW_CODE = "request_new_code"
CONF_SECURITY_KEY = "security_key"

_LOGGER = logging.getLogger(__name__)


class IcloudFlowHandler(ConfigFlow, domain=DOMAIN):
    """Handle an iCloud config flow."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize iCloud config flow."""
        self.api = None
        self._username = None
        self._password = None
        self._with_family = None
        self._max_interval = None
        self._gps_accuracy_threshold = None

        self._trusted_device = None
        self._verification_code = None
        self._refresh_challenge = False

        self._existing_entry_data: dict[str, Any] | None = None
        self._description_placeholders: dict[str, str] | None = None

    def _show_setup_form(self, user_input=None, errors=None, step_id="user"):
        """Show the setup form to the user."""

        if user_input is None:
            user_input = {}

        if step_id == "user":
            schema = {
                probatio.Required(
                    CONF_USERNAME, default=user_input.get(CONF_USERNAME, "")
                ): str,
                probatio.Required(
                    CONF_PASSWORD, default=user_input.get(CONF_PASSWORD, "")
                ): str,
                probatio.Optional(
                    CONF_WITH_FAMILY,
                    default=user_input.get(CONF_WITH_FAMILY, DEFAULT_WITH_FAMILY),
                ): bool,
            }
        else:
            schema = {
                probatio.Required(
                    CONF_PASSWORD, default=user_input.get(CONF_PASSWORD, "")
                ): str,
            }

        return self.async_show_form(
            step_id=step_id,
            data_schema=probatio.Schema(schema),
            errors=errors or {},
            description_placeholders=self._description_placeholders,
        )

    async def _request_2fa_code(self, errors: dict[str, str]) -> dict[str, str]:
        """Request an Apple 2FA code."""
        if TYPE_CHECKING:
            assert self.api is not None

        try:
            result = await self.hass.async_add_executor_job(self.api.request_2fa_code)
        except PyiCloudException as error:
            _LOGGER.error("Failed to request iCloud 2FA verification code: %s", error)
            errors["base"] = "send_verification_code"
            return errors
        except Exception:
            _LOGGER.exception(
                "Unexpected error requesting iCloud 2FA verification code"
            )
            errors["base"] = "send_verification_code"
            return errors

        if result is False:
            _LOGGER.error("PyiCloud request_2fa_code returned False")
            errors["base"] = "send_verification_code"
            return errors

        _LOGGER.debug("Requested iCloud 2FA verification code")
        return errors

    async def _validate_and_create_entry(self, user_input, step_id):
        """Check if config is valid and create entry if so."""

        extra_inputs = user_input

        # If an existing entry was found, meaning this is a password update attempt,
        # use those to get config values that aren't changing.
        if self._existing_entry_data:
            extra_inputs = self._existing_entry_data

        if user_input is not None and CONF_PASSWORD in user_input:
            extra_inputs[CONF_PASSWORD] = user_input[CONF_PASSWORD]

        self._username = extra_inputs[CONF_USERNAME]
        self._password = extra_inputs.get(CONF_PASSWORD, "")
        self._with_family = extra_inputs.get(CONF_WITH_FAMILY, DEFAULT_WITH_FAMILY)
        self._max_interval = extra_inputs.get(CONF_MAX_INTERVAL, DEFAULT_MAX_INTERVAL)
        self._gps_accuracy_threshold = extra_inputs.get(
            CONF_GPS_ACCURACY_THRESHOLD, DEFAULT_GPS_ACCURACY_THRESHOLD
        )

        # Check if already configured.
        if self.unique_id is None:
            await self.async_set_unique_id(self._username)
            self._abort_if_unique_id_configured()

        if self.api is None:
            try:
                self.api = await self.hass.async_add_executor_job(
                    IcloudService,
                    self._username,
                    self._password,
                    Store(self.hass, STORAGE_VERSION, STORAGE_KEY).path,
                    True,
                    None,
                    self._with_family,
                )
            except PyiCloudFailedLoginException as error:
                _LOGGER.error("Error logging into iCloud service: %s", error)
                self.api = None
                errors = {CONF_PASSWORD: "invalid_auth"}
                return self._show_setup_form(user_input, errors, step_id)

        if self.api.uses_security_key:
            return await self.async_step_security_key()

        if self.api.requires_2fa:
            return await self.async_step_verification_code()

        if self.api.requires_2sa:
            return await self.async_step_trusted_device()

        try:
            devices = await self.hass.async_add_executor_job(
                getattr, self.api, "devices"
            )
            if not devices:
                raise PyiCloudNoDevicesException  # noqa: TRY301
        except (PyiCloudFailedLoginException, PyiCloudAuthRequiredException) as error:
            _LOGGER.error("Apple rejected the iCloud session: %s", error)
            self.api = None
            return self._show_setup_form(
                user_input, {CONF_PASSWORD: "invalid_auth"}, step_id
            )
        except PyiCloudServiceNotActivatedException, PyiCloudNoDevicesException:
            _LOGGER.error("No device found in the iCloud account: %s", self._username)
            self.api = None
            return self.async_abort(reason="no_device")

        data = {
            CONF_USERNAME: self._username,
            CONF_PASSWORD: self._password,
            CONF_WITH_FAMILY: self._with_family,
            CONF_MAX_INTERVAL: self._max_interval,
            CONF_GPS_ACCURACY_THRESHOLD: self._gps_accuracy_threshold,
        }

        # If this is a password update attempt, don't try creating a new one.
        if self.source == SOURCE_USER:
            return self.async_create_entry(title=self._username, data=data)

        entry = await self.async_set_unique_id(self.unique_id)
        self.hass.config_entries.async_update_entry(entry, data=data)
        await self.hass.config_entries.async_reload(entry.entry_id)
        return self.async_abort(reason="reauth_successful")

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle a flow initiated by the user."""
        errors: dict[str, str] = {}

        icloud_dir = Store[Any](self.hass, STORAGE_VERSION, STORAGE_KEY)

        if not os.path.exists(icloud_dir.path):
            await self.hass.async_add_executor_job(os.makedirs, icloud_dir.path)

        if user_input is None:
            return self._show_setup_form(user_input, errors)

        return await self._validate_and_create_entry(user_input, "user")

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Initialise re-authentication."""
        # Store existing entry data so it can be used later and set unique ID
        # so existing config entry can be updated.
        await self.async_set_unique_id(self.context["unique_id"])
        self._existing_entry_data = {**entry_data}
        self._description_placeholders = {"username": entry_data[CONF_USERNAME]}

        # Get the API from the existing entry runtime data
        entry = self._get_reauth_entry()
        self.api = entry.runtime_data.api
        # Any security key challenge this API holds is from when the entry
        # last set up, and Apple only accepts a fresh one.
        self._refresh_challenge = True

        # Often only the API in memory is bad and the saved session still works,
        # so start over from disk before asking the user for anything.
        if async_claim_attempt(self.hass, entry.entry_id, "reauth") and (
            api := await self._async_new_session(entry_data)
        ):
            self.api = api
            if not api.requires_2fa and not api.requires_2sa:
                self.hass.config_entries.async_schedule_reload(entry.entry_id)
                return self.async_abort(reason="reauth_successful")

        # If the API is None, it means the existing entry was never successfully authenticated,
        # so we need to show the setup form again to get the password.
        if self.api is None:
            return self._show_setup_form(step_id="reauth_confirm")

        # If the API is not None, it means the existing entry was successfully authenticated before,
        # so we can proceed to the reauth_confirm step to trigger 2FA challenge.
        return await self.async_step_reauth_confirm()

    async def _async_new_session(
        self, entry_data: Mapping[str, Any]
    ) -> IcloudService | None:
        """Sign in again with a new API object, from the saved session."""
        try:
            return await self.hass.async_add_executor_job(
                IcloudService,
                entry_data[CONF_USERNAME],
                entry_data[CONF_PASSWORD],
                Store(self.hass, STORAGE_VERSION, STORAGE_KEY).path,
                True,
                None,
                entry_data.get(CONF_WITH_FAMILY, DEFAULT_WITH_FAMILY),
            )
        except PyiCloudException as error:
            _LOGGER.debug("Could not start a new iCloud session: %s", error)
            return None

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Initialise re-authentication confirmation.

        Update password for a config entry that can't authenticate (if changed)
        and trigger 2FA challenge if needed.
        """
        return await self._validate_and_create_entry(user_input, "reauth_confirm")

    async def async_step_security_key(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Sign in with a security key connected to Home Assistant."""
        errors: dict[str, str] = {}

        try:
            keys = await self.hass.async_add_executor_job(list_security_keys)
        except OSError as error:
            _LOGGER.error("Could not look for connected security keys: %s", error)
            keys = []

        if user_input is not None:
            if not keys:
                errors["base"] = "no_security_key"
            else:
                key = keys[
                    min(int(user_input.get(CONF_SECURITY_KEY, 0)), len(keys) - 1)
                ]
                errors = await self._confirm_security_key(key)

            if not errors:
                return await self.async_step_user(
                    {
                        CONF_USERNAME: self._username,
                        CONF_PASSWORD: self._password,
                        CONF_WITH_FAMILY: self._with_family,
                        CONF_MAX_INTERVAL: self._max_interval,
                        CONF_GPS_ACCURACY_THRESHOLD: self._gps_accuracy_threshold,
                    }
                )

        schema: dict[Any, Any] = {}
        if len(keys) > 1:
            schema[probatio.Required(CONF_SECURITY_KEY, default=0)] = probatio.All(
                probatio.Coerce(int),
                probatio.In(
                    {index: security_key_label(key) for index, key in enumerate(keys)}
                ),
            )

        if TYPE_CHECKING:
            assert self.api is not None
        return self.async_show_form(
            step_id="security_key",
            data_schema=probatio.Schema(schema),
            errors=errors,
            description_placeholders={
                "key_names": ", ".join(self.api.security_key_names or [])
                or "your security key",
                "connected": ", ".join(security_key_label(key) for key in keys)
                or "none",
            },
        )

    async def _confirm_security_key(self, key) -> dict[str, str]:
        """Have Apple verify a signature from the security key."""
        if TYPE_CHECKING:
            assert self.api is not None

        if self._refresh_challenge:
            try:
                await self.hass.async_add_executor_job(
                    self.api.refresh_security_key_challenge
                )
            except PyiCloudException as error:
                _LOGGER.error("Failed to start a new iCloud sign-in: %s", error)
                return {"base": "security_key_failed"}
            self._refresh_challenge = False
            if not self.api.requires_2fa:
                return {}
            if not self.api.uses_security_key:
                _LOGGER.error("Apple no longer asks for a security key")
                return {"base": "security_key_failed"}

        try:
            await self.hass.async_add_executor_job(self.api.confirm_security_key, key)
        except SecurityKeyTimeout:
            errors = {"base": "security_key_timeout"}
        except (SecurityKeyError, PyiCloudException, OSError) as error:
            _LOGGER.error("Failed to sign in with the security key: %s", error)
            errors = {"base": "security_key_failed"}
        else:
            return {}

        # Apple only accepts one answer per challenge, so start over next time.
        self._refresh_challenge = True
        return errors

    async def async_step_trusted_device(
        self,
        user_input: dict[str, Any] | None = None,
        errors: dict[str, str] | None = None,
    ) -> ConfigFlowResult:
        """We need a trusted device."""
        if errors is None:
            errors = {}

        if TYPE_CHECKING:
            assert self.api is not None
        trusted_devices = await self.hass.async_add_executor_job(
            getattr, self.api, "trusted_devices"
        )
        trusted_devices_for_form = {}
        for i, device in enumerate(trusted_devices):
            trusted_devices_for_form[i] = device.get(
                "deviceName", f"SMS to {device.get('phoneNumber')}"
            )

        if user_input is None:
            return await self._show_trusted_device_form(
                trusted_devices_for_form, errors
            )

        self._trusted_device = trusted_devices[int(user_input[CONF_TRUSTED_DEVICE])]

        if not await self.hass.async_add_executor_job(
            self.api.send_verification_code, self._trusted_device
        ):
            _LOGGER.error("Failed to send verification code")
            self._trusted_device = None
            errors[CONF_TRUSTED_DEVICE] = "send_verification_code"

            return await self._show_trusted_device_form(
                trusted_devices_for_form, errors
            )

        return await self.async_step_verification_code()

    async def _show_trusted_device_form(
        self, trusted_devices, errors: dict[str, str] | None = None
    ) -> ConfigFlowResult:
        """Show the trusted_device form to the user."""

        return self.async_show_form(
            step_id="trusted_device",
            data_schema=probatio.Schema(
                {
                    probatio.Required(CONF_TRUSTED_DEVICE): probatio.All(
                        probatio.Coerce(int), probatio.In(trusted_devices)
                    )
                }
            ),
            errors=errors or {},
        )

    async def async_step_verification_code(
        self,
        user_input: dict[str, Any] | None = None,
        errors: dict[str, str] | None = None,
    ) -> ConfigFlowResult:
        """Ask the verification code to the user."""
        if errors is None:
            errors = {}

        if user_input is None:
            return await self._show_verification_code_form(errors)

        if user_input[CONF_REQUEST_NEW_CODE]:
            # If the user requested a new code, request it
            errors = await self._request_2fa_code(errors)
            return await self._show_verification_code_form(errors)

        if not user_input.get(CONF_VERIFICATION_CODE):
            # If the user didn't provide a code, show the form again with an error
            errors["base"] = "validate_verification_code"
            return await self.async_step_verification_code(errors=errors)

        if TYPE_CHECKING:
            assert self.api is not None

        self._verification_code = user_input[CONF_VERIFICATION_CODE]

        try:
            if self.api.requires_2fa:
                if not await self.hass.async_add_executor_job(
                    self.api.validate_2fa_code, self._verification_code
                ):
                    raise PyiCloudException("The code you entered is not valid.")  # noqa: TRY301
            elif not await self.hass.async_add_executor_job(
                self.api.validate_verification_code,
                self._trusted_device,
                self._verification_code,
            ):
                raise PyiCloudException("The code you entered is not valid.")  # noqa: TRY301
        except PyiCloudException as error:
            # Redisplay the verification form after a failed verification attempt.
            # For 2FA, do not request a new Apple verification code on every bad
            # user entry. The original code may still be valid, and repeatedly
            # requesting new codes can invalidate prior codes or trigger rate limits.
            _LOGGER.error("Failed to verify verification code: %s", error)
            self._trusted_device = None
            self._verification_code = None
            errors["base"] = "validate_verification_code"

            if self.api.requires_2fa:
                return await self.async_step_verification_code(errors=errors)

            return await self.async_step_trusted_device(errors=errors)

        return await self.async_step_user(
            {
                CONF_USERNAME: self._username,
                CONF_PASSWORD: self._password,
                CONF_WITH_FAMILY: self._with_family,
                CONF_MAX_INTERVAL: self._max_interval,
                CONF_GPS_ACCURACY_THRESHOLD: self._gps_accuracy_threshold,
            }
        )

    async def _show_verification_code_form(
        self, errors: dict[str, str]
    ) -> ConfigFlowResult:
        """Show the verification_code form to the user."""

        return self.async_show_form(
            step_id="verification_code",
            data_schema=probatio.Schema(
                {
                    probatio.Optional(CONF_VERIFICATION_CODE): str,
                    probatio.Optional(CONF_REQUEST_NEW_CODE, default=False): bool,
                }
            ),
            errors=errors,
        )
