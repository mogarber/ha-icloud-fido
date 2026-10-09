"""Tests for signing in to iCloud with a security key."""

from collections.abc import Generator
from unittest.mock import MagicMock, patch

from fido2.client import ClientError
from pyicloud.exceptions import PyiCloudAPIResponseException
import pytest

from custom_components.icloud.api import (
    IcloudService,
    SecurityKeyError,
    SecurityKeyTimeout,
)
from custom_components.icloud.config_flow import CONF_SECURITY_KEY
from custom_components.icloud.const import DOMAIN
from homeassistant.config_entries import SOURCE_USER
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from .const import MOCK_CONFIG, PASSWORD, USERNAME

FSA_CHALLENGE = {
    "challenge": "Y2hhbGxlbmdl",
    "keyHandles": ["a2V5LTE", "a2V5LTI"],
    "rpId": "apple.com",
}


@pytest.fixture(autouse=True)
def icloud_bypass_setup() -> Generator[None]:
    """Do not set up the entry once the flow creates it."""
    with patch("custom_components.icloud.async_setup_entry", return_value=True):
        yield


def _key(name: str) -> MagicMock:
    key = MagicMock()
    key.descriptor.product_name = name
    return key


@pytest.fixture(name="keys")
def mock_keys() -> Generator[list[MagicMock]]:
    """Security keys connected to Home Assistant."""
    keys = [_key("YubiKey 5 NFC")]
    with patch(
        "custom_components.icloud.config_flow.list_security_keys", return_value=keys
    ):
        yield keys


def _signed_in(api: MagicMock, *_: object) -> None:
    api.uses_security_key = False
    api.requires_2fa = False
    api.requires_2sa = False


@pytest.fixture(name="service")
def mock_service() -> Generator[MagicMock]:
    """An iCloud account that asks for a security key."""
    with patch("custom_components.icloud.config_flow.IcloudService") as service_mock:
        api = service_mock.return_value
        api.uses_security_key = True
        api.requires_2fa = True
        api.requires_2sa = True
        api.security_key_names = ["Blue key", "Spare key"]
        api.confirm_security_key.side_effect = lambda key: _signed_in(api)
        yield service_mock


async def _start(hass: HomeAssistant) -> dict:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    return await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
    )


async def test_security_key_sign_in(
    hass: HomeAssistant, service: MagicMock, keys: list[MagicMock]
) -> None:
    """Touching the security key finishes setting up the account."""
    result = await _start(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "security_key"
    assert result["description_placeholders"] == {
        "key_names": "Blue key, Spare key",
        "connected": "YubiKey 5 NFC",
    }

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_USERNAME] == USERNAME
    service.return_value.confirm_security_key.assert_called_once_with(keys[0])
    service.return_value.refresh_security_key_challenge.assert_not_called()


async def test_security_key_choose_key(hass: HomeAssistant, service: MagicMock) -> None:
    """With several keys connected, the chosen one signs."""
    keys = [_key("YubiKey 5 NFC"), _key("Feitian ePass")]
    with patch(
        "custom_components.icloud.config_flow.list_security_keys", return_value=keys
    ):
        result = await _start(hass)
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_SECURITY_KEY: 1}
        )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    service.return_value.confirm_security_key.assert_called_once_with(keys[1])


@pytest.mark.usefixtures("service")
async def test_security_key_not_connected(hass: HomeAssistant) -> None:
    """Explain that the key has to be plugged into Home Assistant."""
    with patch(
        "custom_components.icloud.config_flow.list_security_keys", return_value=[]
    ):
        result = await _start(hass)
        assert result["description_placeholders"]["connected"] == "none"

        result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "no_security_key"}


@pytest.mark.usefixtures("service")
async def test_security_key_no_device_access(hass: HomeAssistant) -> None:
    """A host that hides USB devices looks like no key is connected."""
    with patch(
        "custom_components.icloud.config_flow.list_security_keys",
        side_effect=PermissionError("hidraw"),
    ):
        result = await _start(hass)
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["errors"] == {"base": "no_security_key"}


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (SecurityKeyTimeout("slow"), "security_key_timeout"),
        (SecurityKeyError("refused"), "security_key_failed"),
        (PyiCloudAPIResponseException("rejected"), "security_key_failed"),
    ],
)
@pytest.mark.usefixtures("keys")
async def test_security_key_retry(
    hass: HomeAssistant, service: MagicMock, error: Exception, expected: str
) -> None:
    """A failed attempt shows why, and the retry gets a new challenge."""
    api = service.return_value
    api.confirm_security_key.side_effect = error

    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": expected}
    api.refresh_security_key_challenge.assert_not_called()

    api.confirm_security_key.side_effect = lambda key: _signed_in(api)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    api.refresh_security_key_challenge.assert_called_once()


@pytest.mark.usefixtures("keys")
async def test_security_key_reauth(hass: HomeAssistant) -> None:
    """Reauthenticating asks Apple for a new challenge before signing."""
    config_entry = MockConfigEntry(
        domain=DOMAIN, data=MOCK_CONFIG, entry_id="test", unique_id=USERNAME
    )
    config_entry.add_to_hass(hass)
    api = MagicMock(uses_security_key=True, requires_2fa=True, requires_2sa=True)
    api.security_key_names = ["Blue key"]
    api.confirm_security_key.side_effect = lambda key: _signed_in(api)
    config_entry.runtime_data = MagicMock(api=api)

    result = await config_entry.start_reauth_flow(hass)
    assert result["step_id"] == "security_key"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert api.method_calls[:2] == [
        ("refresh_security_key_challenge", (), {}),
        ("confirm_security_key", (api.confirm_security_key.call_args.args[0],), {}),
    ]


@pytest.mark.usefixtures("keys")
async def test_security_key_reauth_already_trusted(hass: HomeAssistant) -> None:
    """If the new sign-in is already trusted, no touch is needed."""
    config_entry = MockConfigEntry(
        domain=DOMAIN, data=MOCK_CONFIG, entry_id="test", unique_id=USERNAME
    )
    config_entry.add_to_hass(hass)
    api = MagicMock(uses_security_key=True, requires_2fa=True, requires_2sa=True)
    api.security_key_names = None
    api.refresh_security_key_challenge.side_effect = lambda: _signed_in(api)
    config_entry.runtime_data = MagicMock(api=api)

    result = await config_entry.start_reauth_flow(hass)
    assert result["description_placeholders"]["key_names"] == "your security key"
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    api.confirm_security_key.assert_not_called()


# IcloudService


@pytest.fixture(name="icloud")
def mock_icloud(tmp_path) -> IcloudService:
    """An IcloudService that has not signed in."""
    return IcloudService(USERNAME, PASSWORD, str(tmp_path), authenticate=False)


def test_challenge_from_json_when_html_lacks_it(icloud: IcloudService) -> None:
    """The security key challenge is read from Apple's JSON 2FA options."""
    response = MagicMock()
    response.json.return_value = {
        "direct": {"twoSV": {"fsaChallenge": FSA_CHALLENGE, "keyNames": ["Blue key"]}}
    }
    with (
        patch(
            "pyicloud.PyiCloudService._get_mfa_auth_options",
            return_value={"authInitialRoute": "auth/bridge/step"},
        ),
        patch.object(icloud.session, "get", return_value=response) as get,
    ):
        options = icloud._get_mfa_auth_options()

    assert options == {
        "authInitialRoute": "auth/bridge/step",
        "fsaChallenge": FSA_CHALLENGE,
        "keyNames": ["Blue key"],
    }
    assert get.call_args.kwargs["headers"]["Accept"] == "application/json"


def test_challenge_from_html_is_kept(icloud: IcloudService) -> None:
    """No extra request is made when the HTML already had the challenge."""
    with (
        patch(
            "pyicloud.PyiCloudService._get_mfa_auth_options",
            return_value={"fsaChallenge": FSA_CHALLENGE},
        ),
        patch.object(icloud.session, "get") as get,
    ):
        assert icloud._get_mfa_auth_options() == {"fsaChallenge": FSA_CHALLENGE}
    get.assert_not_called()


def test_challenge_when_html_has_no_boot_data(icloud: IcloudService) -> None:
    """A sign-in page without HSA2 boot data still yields the challenge."""
    response = MagicMock()
    response.json.return_value = {"fsaChallenge": FSA_CHALLENGE}
    with (
        patch(
            "pyicloud.PyiCloudService._get_mfa_auth_options",
            side_effect=PyiCloudAPIResponseException("no boot args"),
        ),
        patch.object(icloud.session, "get", return_value=response),
    ):
        assert icloud._get_mfa_auth_options() == {"fsaChallenge": FSA_CHALLENGE}


def test_no_challenge_anywhere(icloud: IcloudService) -> None:
    """Accounts without security keys keep pyicloud's options unchanged."""
    response = MagicMock()
    response.json.side_effect = ValueError("not JSON")
    with (
        patch(
            "pyicloud.PyiCloudService._get_mfa_auth_options",
            return_value={"authInitialRoute": "auth/bridge/step"},
        ),
        patch.object(icloud.session, "get", return_value=response),
    ):
        assert icloud._get_mfa_auth_options() == {
            "authInitialRoute": "auth/bridge/step"
        }


def _assertion() -> MagicMock:
    result = MagicMock()
    result.raw_id = b"key-1"
    result.response.client_data = b"client-data"
    result.response.signature = b"signature"
    result.response.authenticator_data = b"authenticator-data"
    result.response.user_handle = None
    return result


@pytest.fixture(name="fido_client")
def mock_fido_client() -> Generator[MagicMock]:
    """The FIDO2 client talking to the security key."""
    with patch("custom_components.icloud.api.Fido2Client") as client:
        client.return_value.get_assertion.return_value.get_response.return_value = (
            _assertion()
        )
        yield client.return_value


def test_confirm_security_key(icloud: IcloudService, fido_client: MagicMock) -> None:
    """The signed challenge is sent to Apple and the session trusted."""
    icloud._auth_data = {"fsaChallenge": FSA_CHALLENGE}
    with (
        patch.object(icloud, "_submit_webauthn_assertion_response") as submit,
        patch.object(icloud, "trust_session", return_value=True),
        patch.object(IcloudService, "requires_2fa", False),
    ):
        icloud.confirm_security_key(MagicMock())

    options = fido_client.get_assertion.call_args.args[0]
    assert options.rp_id == "apple.com"
    assert options.challenge == b"challenge"
    assert [credential.id for credential in options.allow_credentials] == [
        b"key-1",
        b"key-2",
    ]
    assert submit.call_args.args[0] == {
        "challenge": "Y2hhbGxlbmdl",
        "clientData": "Y2xpZW50LWRhdGE=",
        "signatureData": "c2lnbmF0dXJl",
        "authenticatorData": "YXV0aGVudGljYXRvci1kYXRh",
        "userHandle": None,
        "credentialID": "a2V5LTE=",
        "rpId": "apple.com",
    }


def test_confirm_security_key_not_trusted(
    icloud: IcloudService, fido_client: MagicMock
) -> None:
    """Fail when Apple accepts the key but does not trust the session."""
    icloud._auth_data = {"fsaChallenge": FSA_CHALLENGE}
    with (
        patch.object(icloud, "_submit_webauthn_assertion_response"),
        patch.object(icloud, "trust_session", return_value=False),
        pytest.raises(SecurityKeyError, match="did not trust"),
    ):
        icloud.confirm_security_key(MagicMock())


def test_confirm_security_key_timeout(
    icloud: IcloudService, fido_client: MagicMock
) -> None:
    """Give up when the key is not touched before the timeout."""
    icloud._auth_data = {"fsaChallenge": FSA_CHALLENGE}

    def wait_for_touch(options, event):
        event.wait()
        raise ClientError(ClientError.ERR.TIMEOUT)

    fido_client.get_assertion.side_effect = wait_for_touch
    with (
        patch("custom_components.icloud.api.SECURITY_KEY_TIMEOUT", 0.01),
        patch.object(icloud, "_submit_webauthn_assertion_response") as submit,
        pytest.raises(SecurityKeyTimeout),
    ):
        icloud.confirm_security_key(MagicMock())
    submit.assert_not_called()


def test_confirm_security_key_without_challenge(icloud: IcloudService) -> None:
    """Fail clearly when Apple never sent a challenge."""
    with pytest.raises(SecurityKeyError, match="did not send"):
        icloud.confirm_security_key(MagicMock())


def test_confirm_security_key_no_key_connected(icloud: IcloudService) -> None:
    """Fail clearly when no key is plugged in."""
    with (
        patch(
            "custom_components.icloud.api.CtapHidDevice.list_devices", return_value=[]
        ),
        pytest.raises(SecurityKeyError, match="No security key"),
    ):
        icloud.confirm_security_key()


def test_uses_security_key(icloud: IcloudService) -> None:
    """Only a pending 2FA with a security key challenge needs the key."""
    with patch.object(IcloudService, "requires_2fa", True):
        assert not icloud.uses_security_key
        icloud._auth_data = {"fsaChallenge": FSA_CHALLENGE}
        assert icloud.uses_security_key
    with patch.object(IcloudService, "requires_2fa", False):
        assert not icloud.uses_security_key
