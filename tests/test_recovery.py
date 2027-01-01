"""Tests for recovering a session that went bad while running."""

from unittest.mock import MagicMock, PropertyMock, patch

from pyicloud.exceptions import (
    PyiCloudAPIResponseException,
    PyiCloudFailedLoginException,
    PyiCloudServiceNotActivatedException,
)
from pyicloud.services.reminders.client import RemindersAuthError
import pytest

from custom_components.icloud.const import DOMAIN
from custom_components.icloud.coordinator import IcloudCalendarCoordinator
from custom_components.icloud.recovery import (
    async_claim_attempt,
    async_recover_session,
    is_session_error,
)
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from .const import MOCK_CONFIG, USERNAME


@pytest.fixture(name="new_session")
def real_new_session() -> None:
    """Let these tests build new sessions, with IcloudService mocked."""


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            PyiCloudServiceNotActivatedException("Webservice not available: calendar"),
            True,
        ),
        (PyiCloudAPIResponseException("Authentication required", 421), True),
        (PyiCloudAPIResponseException("Missing X-APPLE-WEBAUTH-TOKEN cookie"), True),
        (RemindersAuthError("401"), True),
        (PyiCloudAPIResponseException("unavailable", 503), False),
        (LookupError("removed elsewhere"), False),
    ],
)
def test_is_session_error(error: Exception, expected: bool) -> None:
    """Only a session problem is worth starting over for."""
    assert is_session_error(error) is expected


def _entry(hass: HomeAssistant, api: MagicMock | None) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN, data=MOCK_CONFIG, entry_id="test", unique_id=USERNAME
    )
    entry.add_to_hass(hass)
    entry.runtime_data = MagicMock(api=api)
    return entry


async def test_reload_once_an_hour(hass: HomeAssistant) -> None:
    """A bad session reloads the entry, but not over and over."""
    entry = _entry(hass, MagicMock(requires_2fa=False))
    with (
        patch.object(hass.config_entries, "async_schedule_reload") as reload,
        patch("custom_components.icloud.recovery.time.monotonic") as clock,
    ):
        clock.return_value = 10000
        async_recover_session(hass, entry)
        clock.return_value = 10000 + 3599
        async_recover_session(hass, entry)
        assert reload.call_count == 1
        clock.return_value = 10000 + 3600
        async_recover_session(hass, entry)
        assert reload.call_count == 2


@pytest.mark.parametrize("api", [None, MagicMock(requires_2fa=True)])
async def test_no_reload_while_waiting_for_the_user(hass: HomeAssistant, api) -> None:
    """A sign-in that needs the user is left to the reauth flow."""
    entry = _entry(hass, api)
    with patch.object(hass.config_entries, "async_schedule_reload") as reload:
        async_recover_session(hass, entry)
    reload.assert_not_called()


async def test_reauth_recovers_without_the_key(hass: HomeAssistant) -> None:
    """A good saved session finishes reauth with nothing to do for the user."""
    entry = _entry(hass, MagicMock(requires_2fa=True))
    with (
        patch("custom_components.icloud.config_flow.IcloudService") as service,
        patch.object(hass.config_entries, "async_schedule_reload") as reload,
    ):
        service.return_value = MagicMock(requires_2fa=False, requires_2sa=False)
        result = await entry.start_reauth_flow(hass)

    assert result["reason"] == "reauth_successful"
    reload.assert_called_once_with(entry.entry_id)


async def test_reauth_asks_for_the_key_when_needed(hass: HomeAssistant) -> None:
    """The new session replaces the old one when Apple still wants the key."""
    old = MagicMock(requires_2fa=True)
    entry = _entry(hass, old)
    new = MagicMock(uses_security_key=True, requires_2fa=True, requires_2sa=True)
    new.security_key_names = ["Blue key"]
    with (
        patch("custom_components.icloud.config_flow.IcloudService", return_value=new),
        patch(
            "custom_components.icloud.config_flow.list_security_keys", return_value=[]
        ),
    ):
        result = await entry.start_reauth_flow(hass)

    assert result["step_id"] == "security_key"
    assert result["description_placeholders"]["key_names"] == "Blue key"


@pytest.mark.parametrize("failed", [False, True])
async def test_reauth_falls_back(hass: HomeAssistant, failed: bool) -> None:
    """With no new session, reauth carries on with the one it has."""
    old = MagicMock(uses_security_key=True, requires_2fa=True, requires_2sa=True)
    old.security_key_names = ["Old key"]
    entry = _entry(hass, old)
    if not failed:
        # An attempt was made within the hour.
        async_claim_attempt(hass, entry.entry_id, "reauth")
    with (
        patch(
            "custom_components.icloud.config_flow.IcloudService",
            side_effect=PyiCloudFailedLoginException("no"),
        ) as service,
        patch(
            "custom_components.icloud.config_flow.list_security_keys", return_value=[]
        ),
    ):
        result = await entry.start_reauth_flow(hass)

    assert result["description_placeholders"]["key_names"] == "Old key"
    assert service.call_count == int(failed)


async def test_calendar_failure_reloads(hass: HomeAssistant) -> None:
    """A calendar that loses its session asks for a reload."""
    entry = _entry(hass, MagicMock(requires_2fa=False))
    type(entry.runtime_data.api).calendar = PropertyMock(
        side_effect=PyiCloudServiceNotActivatedException(
            "Webservice not available: calendar"
        )
    )
    coordinator = IcloudCalendarCoordinator(hass, entry)
    with patch.object(hass.config_entries, "async_schedule_reload") as reload:
        await coordinator.async_refresh()

    assert not coordinator.last_update_success
    reload.assert_called_once_with(entry.entry_id)
