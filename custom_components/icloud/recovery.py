"""Recover from a session that went bad while Home Assistant was running.

The saved session on disk can still be good when the object in memory has lost
its cookies or its list of web services. Starting over from disk then fixes it
without asking for a security key.
"""

from datetime import timedelta
import logging
import time

from pyicloud.exceptions import (
    PyiCloud2SARequiredException,
    PyiCloudAPIResponseException,
    PyiCloudAuthRequiredException,
    PyiCloudFailedLoginException,
    PyiCloudServiceNotActivatedException,
)
from pyicloud.services.reminders.client import RemindersAuthError

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.util.hass_dict import HassKey

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

# Each kind of recovery runs at most this often, so that a problem a new session
# cannot fix does not turn into a loop of sign-ins that Apple may throttle.
RETRY_INTERVAL = timedelta(hours=1)

DATA_ATTEMPTS: HassKey[dict[tuple[str, str], float]] = HassKey(f"{DOMAIN}_recovery")

SESSION_ERRORS = (
    PyiCloud2SARequiredException,
    PyiCloudAuthRequiredException,
    PyiCloudFailedLoginException,
    PyiCloudServiceNotActivatedException,
    RemindersAuthError,
)
SESSION_ERROR_CODES = (401, 421, 450)
MISSING_COOKIE = "X-APPLE-WEBAUTH-TOKEN"


def is_session_error(err: Exception) -> bool:
    """Return True if the error means the session is no longer usable."""
    if isinstance(err, SESSION_ERRORS) or MISSING_COOKIE in str(err):
        return True
    return (
        isinstance(err, PyiCloudAPIResponseException)
        and err.code in SESSION_ERROR_CODES
    )


@callback
def async_claim_attempt(hass: HomeAssistant, entry_id: str, kind: str) -> bool:
    """Return True, and start the wait, if this recovery may run now."""
    attempts = hass.data.setdefault(DATA_ATTEMPTS, {})
    now = time.monotonic()
    last = attempts.get((entry_id, kind))
    if last is not None and now - last < RETRY_INTERVAL.total_seconds():
        return False
    attempts[(entry_id, kind)] = now
    return True


@callback
def async_recover_session(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the entry so that it starts over from the saved session."""
    api = entry.runtime_data.api
    # A pending 2FA is left to the reauth flow: reloading would start another
    # sign-in every hour while it waits for the user.
    if api is None or api.requires_2fa:
        return
    if async_claim_attempt(hass, entry.entry_id, "reload"):
        _LOGGER.warning("The iCloud session stopped working; reloading it")
        hass.config_entries.async_schedule_reload(entry.entry_id)
