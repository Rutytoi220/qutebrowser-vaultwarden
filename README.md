# qutebrowser-vaultwarden

Zero-click exact `(host, port)` autofill and opt-in auto-save for **qutebrowser**, powered by [`rbw`](https://github.com/doy/rbw) and Vaultwarden/Bitwarden.

## Features
- **Zero-click autofill**: detects empty visible `<input type="password">` fields on page load and fills credentials when `rbw` is already unlocked (never pops up pinentry).
- **Host + port matching**: keeps self-hosted services on different ports cleanly separated (e.g. `192.168.1.10:5000` vs `192.168.1.10:2283`).
- **Multi-account picker**: opens a compact `rofi` picker when 2+ logins match the same site.
- **Auto-save prompt**: when submitting a new login form, asks via `rofi` before saving with `rbw add` (passwords passed strictly via env var into `rbw-pw-editor`, never on argv/logs).
- **Optional banner hider**: hides Vaultwarden's `<bit-banner>` "Install the browser extension" notice via Greasemonkey.

## Setup
1. Copy `autofill.py` into `~/.config/qutebrowser/autofill.py`.
2. Copy `rbw-pw-editor` into `~/.local/bin/rbw-pw-editor` and run `chmod +x ~/.local/bin/rbw-pw-editor`.
3. Add to `~/.config/qutebrowser/config.py`:
   ```python
   import os, sys
   sys.path.insert(0, os.path.expanduser("~/.config/qutebrowser"))
   import autofill
   autofill.install()
   ```
4. *(Optional)* Copy `greasemonkey/vw-hide-ext-banner.user.js` to `~/.config/qutebrowser/greasemonkey/` and replace the `@match` URL with your Vaultwarden instance URL.

## Requirements
- `qutebrowser`
- `rbw` (logged in & synced)
- `rofi`
- `python3`
