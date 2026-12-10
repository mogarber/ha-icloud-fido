"""pyicloud service with working Apple security key (FIDO2) sign-in."""

from __future__ import annotations

from collections.abc import Iterator
import logging
from threading import Event, Timer
from typing import Any

from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client
from fido2.hid import CtapHidDevice
from fido2.utils import websafe_decode
from fido2.webauthn import (
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialType,
    UserVerificationRequirement,
)
from pyicloud import PyiCloudService
from pyicloud.exceptions import (
    PyiCloudAPIResponseException,
    PyiCloudException,
    PyiCloudFailedLoginException,
)
from pyicloud.utils import b64_encode

_LOGGER = logging.getLogger(__name__)

SECURITY_KEY_TIMEOUT = 60

FSA_CHALLENGE = "fsaChallenge"
KEY_NAMES = "keyNames"

# What pyicloud saves from one sign-in and sends along with the next. The trust
# token and client ID are not listed: they identify this installation.
STALE_SESSION_KEYS = ("scnt", "session_id", "auth_attributes", "session_token")


class SecurityKeyError(Exception):
    """Signing in with a security key failed."""


class SecurityKeyTimeout(SecurityKeyError):
    """The security key was not touched in time."""


def _find(data: Any, key: str) -> Any:
    """Return the first value stored under key anywhere in a JSON document."""
    if isinstance(data, dict):
        if data.get(key):
            return data[key]
        values: Iterator[Any] = iter(data.values())
    elif isinstance(data, list):
        values = iter(data)
    else:
        return None
    for value in values:
        if (found := _find(value, key)) is not None:
            return found
    return None


def _shape(data: Any, depth: int = 3) -> Any:
    """Describe the keys of a JSON document without any of its values."""
    if depth and isinstance(data, dict):
        return {key: _shape(value, depth - 1) for key, value in data.items()}
    return type(data).__name__


class IcloudService(PyiCloudService):
    """PyiCloudService that keeps Apple's security key challenge.

    When an account needs 2FA, pyicloud reads Apple's HTML sign-in page and
    keeps only the trusted device and SMS details from it. The security key
    challenge is dropped, so accounts protected by security keys could never
    finish signing in. Apple still returns that challenge as JSON, so ask for
    it there when the HTML page did not provide it.
    """

    def _srp_authentication(self, pause_2fa: bool = False) -> bool:
        """Sign in with the password, without an expired session if need be.

        pyicloud sends the saved session's headers with a new password sign-in,
        and Apple can answer 400 once that session has expired. Drop it and try
        once more.
        """
        try:
            return super()._srp_authentication(pause_2fa=pause_2fa)
        except PyiCloudFailedLoginException as err:
            cause = err.__cause__
            if not (
                isinstance(cause, PyiCloudAPIResponseException)
                and cause.code == 400
                and any(self.session.data.get(key) for key in STALE_SESSION_KEYS)
            ):
                raise
            _LOGGER.warning(
                "Apple refused to sign in with the saved session; retrying without it"
            )
            for key in STALE_SESSION_KEYS:
                self.session.data.pop(key, None)
            self.session.cookies.clear()
            return super()._srp_authentication(pause_2fa=pause_2fa)

    def _get_mfa_auth_options(self) -> dict[str, Any]:
        """Retrieve the 2FA options, including any security key challenge."""
        try:
            auth_options = super()._get_mfa_auth_options()
        except PyiCloudException as err:
            # Security key accounts may not get the HSA2 bootstrap page at all.
            _LOGGER.debug("Could not read the HSA2 boot data: %s", err)
            auth_options = {}

        if not auth_options.get(FSA_CHALLENGE):
            auth_options.update(self._fetch_security_key_options())
        return auth_options

    def _fetch_security_key_options(self) -> dict[str, Any]:
        """Ask Apple for the security key challenge as JSON."""
        headers = self._get_auth_headers({"Accept": "application/json"})
        try:
            payload = self.session.get(self._auth_endpoint, headers=headers).json()
        except (PyiCloudException, ValueError) as err:
            _LOGGER.debug("Could not read the 2FA options as JSON: %s", err)
            return {}

        options: dict[str, Any] = {}
        if fsa_challenge := _find(payload, FSA_CHALLENGE):
            options[FSA_CHALLENGE] = fsa_challenge
        if key_names := _find(payload, KEY_NAMES):
            options[KEY_NAMES] = key_names
        if not options:
            _LOGGER.debug("No security key challenge in: %s", _shape(payload))
        return options

    @property
    def uses_security_key(self) -> bool:
        """Return True if Apple wants a security key for this sign-in."""
        return self.requires_2fa and bool(self._auth_data.get(FSA_CHALLENGE))

    def refresh_security_key_challenge(self) -> None:
        """Sign in again so Apple issues a fresh security key challenge."""
        self.authenticate(force_refresh=True)

    def confirm_security_key(self, device: CtapHidDevice | None = None) -> None:
        """Sign the security key challenge with device and trust the session.

        Same ceremony as pyicloud's, but it gives up after a timeout instead
        of blocking forever, and fails if Apple does not trust the session.
        """
        if device is None:
            if not (devices := list(CtapHidDevice.list_devices())):
                raise SecurityKeyError("No security key is connected")
            device = devices[0]

        fsa: dict[str, Any] = self._auth_data.get(FSA_CHALLENGE) or {}
        try:
            challenge = fsa["challenge"]
            key_handles = fsa["keyHandles"]
            rp_id = fsa["rpId"]
        except KeyError as err:
            raise SecurityKeyError(
                "Apple did not send a security key challenge"
            ) from err

        options = PublicKeyCredentialRequestOptions(
            challenge=websafe_decode(challenge),
            rp_id=rp_id,
            allow_credentials=[
                PublicKeyCredentialDescriptor(
                    type=PublicKeyCredentialType.PUBLIC_KEY,
                    id=websafe_decode(key_handle),
                )
                for key_handle in key_handles
            ],
            user_verification=UserVerificationRequirement.DISCOURAGED,
        )
        client = Fido2Client(
            device,
            client_data_collector=DefaultClientDataCollector("https://apple.com"),
        )

        cancel = Event()
        timer = Timer(SECURITY_KEY_TIMEOUT, cancel.set)
        timer.start()
        try:
            result = client.get_assertion(options, event=cancel).get_response(0)
        except ClientError as err:
            if cancel.is_set():
                raise SecurityKeyTimeout("The security key was not touched") from err
            raise SecurityKeyError(f"The security key refused to sign: {err}") from err
        finally:
            timer.cancel()

        response = result.response
        self._submit_webauthn_assertion_response(
            {
                "challenge": challenge,
                "clientData": b64_encode(response.client_data),
                "signatureData": b64_encode(response.signature),
                "authenticatorData": b64_encode(response.authenticator_data),
                "userHandle": b64_encode(response.user_handle)
                if response.user_handle
                else None,
                "credentialID": b64_encode(result.raw_id),
                "rpId": rp_id,
            }
        )

        if not self.trust_session() or self.requires_2fa:
            raise SecurityKeyError("Apple did not trust this session")


def list_security_keys() -> list[CtapHidDevice]:
    """Return the FIDO2 security keys connected to this machine."""
    return list(CtapHidDevice.list_devices())


def security_key_label(device: CtapHidDevice) -> str:
    """Return a readable name for a connected security key."""
    descriptor = device.descriptor
    return descriptor.product_name or f"Security key ({descriptor.path})"
