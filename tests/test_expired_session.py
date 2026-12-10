"""Tests for recovering from a session Apple no longer accepts."""

from unittest.mock import MagicMock, PropertyMock, patch

from pyicloud import PyiCloudService
from pyicloud.exceptions import (
    PyiCloudAPIResponseException,
    PyiCloudAuthRequiredException,
    PyiCloudFailedLoginException,
)
import pytest

from custom_components.icloud.api import IcloudService
from custom_components.icloud.const import DOMAIN
from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from .const import MOCK_CONFIG, USERNAME


def _login_error(code: int | None) -> PyiCloudFailedLoginException:
    cause = PyiCloudAPIResponseException("refused", code)
    error = PyiCloudFailedLoginException("Failed to initiate srp authentication.")
    error.__cause__ = cause
    return error


def _service(data: dict[str, str]) -> IcloudService:
    service = IcloudService.__new__(IcloudService)
    service._session = MagicMock()
    service._session.data = data
    return service


def test_retries_without_the_expired_session() -> None:
    """A 400 with a saved session is retried without it, keeping trust."""
    service = _service({"scnt": "old", "session_token": "old", "trust_token": "t"})
    with patch.object(
        PyiCloudService,
        "_srp_authentication",
        side_effect=[_login_error(400), False],
    ) as sign_in:
        assert service._srp_authentication() is False

    assert sign_in.call_count == 2
    assert service.session.data == {"trust_token": "t"}
    service.session.cookies.clear.assert_called_once()


@pytest.mark.parametrize(
    ("data", "code"),
    [({"scnt": "old"}, None), ({"scnt": "old"}, 503), ({}, 400)],
)
def test_other_login_failures_are_not_retried(data, code) -> None:
    """Network errors, outages and a clean session leave the session alone."""
    service = _service(dict(data))
    with (
        patch.object(
            PyiCloudService, "_srp_authentication", side_effect=_login_error(code)
        ) as sign_in,
        pytest.raises(PyiCloudFailedLoginException),
    ):
        service._srp_authentication()

    assert sign_in.call_count == 1
    assert service.session.data == data


@pytest.mark.parametrize(
    "error",
    [
        PyiCloudFailedLoginException("Failed to initiate srp authentication."),
        PyiCloudAuthRequiredException(USERNAME, MagicMock()),
    ],
)
async def test_rejected_session_at_setup_asks_to_log_in(
    hass: HomeAssistant, error: Exception
) -> None:
    """Setup starts reauth when Find My cannot sign in again."""
    entry = MockConfigEntry(domain=DOMAIN, data=MOCK_CONFIG, unique_id=USERNAME)
    entry.add_to_hass(hass)

    with patch("custom_components.icloud.account.IcloudService") as service_mock:
        api = service_mock.return_value
        api.requires_2fa = False
        type(api).devices = PropertyMock(side_effect=error)
        await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        assert entry.state is ConfigEntryState.LOADED
        assert entry.runtime_data.api is None
        flows = hass.config_entries.flow.async_progress()
        assert [flow["context"]["source"] for flow in flows] == [SOURCE_REAUTH]
        assert flows[0]["step_id"] == "reauth_confirm"
