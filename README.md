# Apple iCloud for Home Assistant: security key fork

This is a fork of Home Assistant's built-in [iCloud integration](https://www.home-assistant.io/integrations/icloud)
(from Home Assistant 2026.10.0). It adds sign-in for Apple Accounts that are protected by **security keys** (FIDO2).

The built-in integration only offers the 6-digit verification code step. When an Apple Account uses security keys,
Apple never sends a code. Setup then stops with "Failed to send verification code", and the log shows
`PyiCloud request_2fa_code returned False`.

## What's different

- **Security key step.** When Apple asks for a security key, the setup flow shows a new step. You plug the key into
  the Home Assistant machine, select Submit, and touch the key.
- **The security key challenge is no longer dropped.** pyicloud 2.7.0 reads Apple's HTML sign-in page and ignores
  the security key challenge in it. This fork asks Apple for that challenge as JSON.
- **Reauthentication works.** Apple asks you to sign in again every couple of months. The reauth flow gets a fresh
  challenge before you touch the key, and every retry after a failure gets a new one too.
- **A broken session repairs itself.** If Calendar or Reminders stops because the session in memory went bad, the
  integration reloads from the saved session, at most once an hour. Reauthentication also tries the saved session
  first, and only asks for the key if Apple still wants it.
- **Clear errors.** The flow tells you when no key is connected, when the key wasn't touched within 60 seconds, or
  when Apple rejected the key.
- **Newer pyicloud.** It uses pyicloud 2.7.0, which can read Reminders on accounts with Advanced Data Protection.

Everything else (Find My devices, Calendars, Reminders to-do lists, Photos) is the upstream code.

## Requirements

- A **USB** FIDO2 security key that is registered with your Apple Account, plugged into the machine running Home Assistant.
  NFC-only keys and passkeys on a phone can't be used, because Home Assistant has no way to reach them.
- Home Assistant 2026.10.0 or newer.

## Install with HACS

1. HACS → ⋮ → **Custom repositories** → add `https://github.com/mogarber/ha-icloud-fido`, category **Integration**.
2. Download **Apple iCloud (security key fork)**, then restart Home Assistant.
   The fork uses the `icloud` domain, so it replaces the built-in integration.
3. Settings → Devices & services → **Add integration** → Apple iCloud.
4. Enter your Apple Account email and password. When the **security key** step appears, check that your key is
   listed under "Connected keys", select Submit, and touch the key.

## Troubleshooting

To turn on debug logging, add this to `configuration.yaml`:

```yaml
logger:
  logs:
    custom_components.icloud: debug
    pyicloud: debug
```

- **"Connected keys: none".** Home Assistant can't see the key. Try another USB port, and on a VM, pass the key
  through to the guest.
- **You get the code step instead of the security key step.** Look for `No security key challenge in:` in the debug
  log. It shows the shape of Apple's response (only key names, never values). Open an issue with that line.

## Development

```bash
uv venv -p 3.14 .venv
uv pip install -p .venv -r requirements_test.txt
.venv/bin/python -m pytest
```
