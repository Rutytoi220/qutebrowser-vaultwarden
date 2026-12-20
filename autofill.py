"""Zero-click exact (host, port) autofill & opt-in auto-save for qutebrowser.

Security design:
- Runs only when rbw is already unlocked (never pops up pinentry).
- Matches exact (hostname, port), ignoring leading 'www.'.
- Never stores credentials in sessionStorage, localStorage, or page-accessible JS.
- Runs detection/capture in QtWebEngine's isolated application JS world
  (usertypes.JsWorld.application) so page scripts cannot inspect or hijack it.
- Keeps any pending auto-save candidate strictly in Python memory keyed by tab id,
  and pops it immediately on the next load_finished.
- Never overwrites non-empty fields and never auto-submits.
"""

from __future__ import annotations

import json
import os
import subprocess
from urllib.parse import urlparse

from qutebrowser.qt.core import QTimer
from qutebrowser.utils import objreg, usertypes

_RBW = os.path.expanduser("~/.local/bin/rbw")
_HOOKED_TABS: set[int] = set()
_HOOKED_WINS: set[int] = set()
_PENDING_SAVES: dict[int, tuple[str, str, str]] = {}
_INSTALLED = False

_JS_WORLD = usertypes.JsWorld.application

_DETECT_JS = """
(() => {
    const pw = Array.from(document.querySelectorAll('input[type="password"]'))
        .find(el => el.offsetParent !== null && !el.value);
    return Boolean(pw);
})()
"""

_CAPTURE_FORM_JS = """
(() => {
    const pw = Array.from(document.querySelectorAll('input[type="password"]'))
        .find(el => el.value);
    if (!pw) return '';
    const form = pw.closest('form') || document;
    const uEl = Array.from(form.querySelectorAll(
        'input[type="email"], input[type="text"], input[name*="user" i], input[name*="email" i], input[name*="login" i], input:not([type])'
    )).find(el => el.value && el !== pw);
    return JSON.stringify({
        url: location.href,
        user: uEl ? uEl.value : '',
        pw: pw.value,
    });
})()
"""


def _fill_js(username: str, password: str) -> str:
    u = json.dumps(username)
    p = json.dumps(password)
    return f"""
(() => {{
    const setVal = (el, val) => {{
        const proto = Object.getPrototypeOf(el);
        const desc = Object.getOwnPropertyDescriptor(proto, 'value')
            || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
        if (desc && desc.set) {{
            desc.set.call(el, val);
        }} else {{
            el.value = val;
        }}
        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        el.dispatchEvent(new Event('change', {{ bubbles: true }}));
    }};

    const pws = Array.from(document.querySelectorAll('input[type="password"]'))
        .filter(el => el.offsetParent !== null && !el.value);
    if (pws.length === 0) return false;

    const scorePw = (el) => {{
        const form = el.closest('form');
        const ctx = form ? (form.textContent + ' ' + form.id + ' ' + form.className + ' ' + (form.getAttribute('action') || '')).toLowerCase() : '';
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        const pwCount = form ? form.querySelectorAll('input[type="password"]').length : 1;
        let s = 0;
        if (ac === 'current-password') s += 10;
        if (ac === 'new-password') s -= 10;
        if (pwCount > 1) s -= 8;
        if (/sign[ -]?in|log[ -]?in|login|signin/.test(ctx)) s += 5;
        if (/register|sign[ -]?up|signup|create account/.test(ctx)) s -= 6;
        return s;
    }};

    pws.sort((a, b) => scorePw(b) - scorePw(a));
    const pw = pws[0];
    const form = pw.closest('form') || document;
    const userCandidates = Array.from(form.querySelectorAll(
        'input[autocomplete="username"], input[type="email"], input[type="text"], input[name*="user" i], input[name*="email" i], input[name*="login" i], input[placeholder*="email" i], input:not([type])'
    )).filter(el => el.offsetParent !== null && !el.value && el !== pw);
    const scoreUser = (el) => {{
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        const meta = ((el.type || '') + ' ' + (el.name || '') + ' ' + (el.placeholder || '')).toLowerCase();
        let s = 0;
        if (ac === 'username' || ac === 'email') s += 10;
        if (el.type === 'email' || /email/.test(meta)) s += 5;
        if (/user|login/.test(meta)) s += 3;
        return s;
    }};
    userCandidates.sort((a, b) => scoreUser(b) - scoreUser(a));
    if (userCandidates.length > 0 && {u}) {{
        setVal(userCandidates[0], {u});
    }}
    if ({p}) {{
        setVal(pw, {p});
    }}
    return true;
}})()
"""


import ipaddress


def _norm_host(url: str) -> tuple[str, int]:
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        port = p.port or (443 if p.scheme == "https" else 80)
        # Keep exact IP+port for self-hosted services (e.g. 100.100.33.5:5000 vs :2283)
        try:
            ipaddress.ip_address(host)
            return host, port
        except ValueError:
            pass
        if host == "localhost":
            return host, port
        # Base domain matching (Bitwarden default): accounts.google.com == myaccount.google.com
        parts = host.split(".")
        if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac"):
            base = ".".join(parts[-3:])
        elif len(parts) >= 2:
            base = ".".join(parts[-2:])
        else:
            base = host
        return base, port
    except Exception:
        return "", 0


def _find_matching_entries(page_url: str) -> list[tuple[str, str, str]]:
    """Return list of (id, name, username) where rbw is unlocked and host+port matches."""
    host, port = _norm_host(page_url)
    if not host or not os.path.exists(_RBW):
        return []
    env = dict(os.environ, PATH=f"{os.path.expanduser('~/.local/bin')}:/usr/local/bin:/usr/bin")
    try:
        chk = subprocess.run([_RBW, "unlocked"], env=env, capture_output=True, timeout=2)
        if chk.returncode != 0:
            return []
        res = subprocess.run([_RBW, "list", "--raw"], env=env, capture_output=True, text=True, timeout=3)
        if res.returncode != 0:
            return []
        entries = json.loads(res.stdout)
    except Exception:
        return []

    matches: list[tuple[str, str, str]] = []
    for entry in entries:
        if (entry.get("type") or "").lower() != "login":
            continue
        for u in entry.get("uris") or []:
            uri_str = u.get("uri") if isinstance(u, dict) else str(u)
            if _norm_host(uri_str) == (host, port):
                eid = str(entry.get("id") or "")
                if eid:
                    matches.append((eid, str(entry.get("name") or host), str(entry.get("user") or "")))
                break
    return matches


def _find_unique_entry(page_url: str) -> tuple[str, str] | None:
    """Return (id, username) for single match, or ask via rofi if multiple match."""
    matches = _find_matching_entries(page_url)
    if not matches:
        return None
    if len(matches) == 1:
        return matches[0][0], matches[0][2]
    host, _port = _norm_host(page_url)
    theme = os.path.expanduser("~/.config/rofi/menu.rasi")
    lines = "\n".join(f"{name} ({user})" if user else name for _eid, name, user in matches) + "\n"
    rofi_cmd = ["rofi", "-dmenu", "-format", "i", "-p", f"󰌾 {host}", "-theme-str", f"listview {{ lines: {min(6, len(matches))}; }}"]
    if os.path.exists(theme):
        rofi_cmd.extend(["-theme", theme])
    try:
        pick = subprocess.run(rofi_cmd, input=lines, text=True, capture_output=True, timeout=30)
        if pick.returncode == 0 and pick.stdout.strip().isdigit():
            idx = int(pick.stdout.strip())
            if 0 <= idx < len(matches):
                return matches[idx][0], matches[idx][2]
    except Exception:
        pass
    return None


def _get_password(entry_id: str) -> str:
    env = dict(os.environ, PATH=f"{os.path.expanduser('~/.local/bin')}:/usr/local/bin:/usr/bin")
    try:
        res = subprocess.run([_RBW, "get", entry_id], env=env, capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            return res.stdout.splitlines()[0] if res.stdout else ""
    except Exception:
        pass
    return ""


def _entry_exists(page_url: str, username: str) -> bool:
    """Return True if rbw already has a login for this host+port and username."""
    host, port = _norm_host(page_url)
    env = dict(os.environ, PATH=f"{os.path.expanduser('~/.local/bin')}:/usr/local/bin:/usr/bin")
    try:
        res = subprocess.run([_RBW, "list", "--raw"], env=env, capture_output=True, text=True, timeout=3)
        if res.returncode != 0:
            return True
        for entry in json.loads(res.stdout):
            if (entry.get("type") or "").lower() != "login":
                continue
            for u in entry.get("uris") or []:
                uri_str = u.get("uri") if isinstance(u, dict) else str(u)
                if _norm_host(uri_str) == (host, port):
                    existing_user = str(entry.get("user") or "").lower()
                    if not username or existing_user == username.lower():
                        return True
    except Exception:
        return True
    return False


def _save_to_rbw(page_url: str, username: str, password: str) -> None:
    """Ask via rofi, then save new login to Vaultwarden via rbw add."""
    host, _port = _norm_host(page_url)
    if not host or not password:
        return
    env = dict(os.environ, PATH=f"{os.path.expanduser('~/.local/bin')}:/usr/local/bin:/usr/bin")
    try:
        chk = subprocess.run([_RBW, "unlocked"], env=env, capture_output=True, timeout=2)
        if chk.returncode != 0 or _entry_exists(page_url, username):
            return
    except Exception:
        return

    label = f"{host} ({username})" if username else host
    theme = os.path.expanduser("~/.config/rofi/menu.rasi")
    rofi_cmd = [
        "rofi", "-dmenu", "-format", "i",
        "-p", f"󰌾 Save {label}?",
        "-theme-str", "listview { lines: 2; }",
    ]
    if os.path.exists(theme):
        rofi_cmd.extend(["-theme", theme])
    try:
        pick = subprocess.run(
            rofi_cmd,
            input="Save to Vaultwarden\nSkip\n",
            text=True,
            capture_output=True,
            timeout=30,
        )
        if pick.returncode != 0 or pick.stdout.strip() != "0":
            return
    except Exception:
        return

    writer = os.path.expanduser("~/.local/bin/rbw-pw-editor")
    add_env = dict(env, EDITOR=writer, VISUAL=writer, _QB_PW=password)
    cmd = [_RBW, "add", "--uri", page_url, host]
    if username:
        cmd.append(username)
    try:
        r = subprocess.run(cmd, env=add_env, capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            err = (r.stderr or r.stdout or f"exit {r.returncode}").strip()
            print(f"[autofill] rbw add failed: {err}", flush=True)
            subprocess.run(["hyprctl", "notify", "3", "5000", "0xFFf38ba8", f"Vaultwarden save failed: {err}"], capture_output=True)
            return
        subprocess.run([_RBW, "sync"], env=env, capture_output=True, timeout=10)
        subprocess.run(["hyprctl", "notify", "0", "3500", "0xFFa6e3a1", f"Saved {label} to Vaultwarden"], capture_output=True)
    except Exception as exc:
        print(f"[autofill] rbw add error: {exc}", flush=True)


def _capture_pending(tab) -> None:
    """Capture any non-empty password form strictly into Python memory before unload."""
    try:
        url = tab.url().toString()
    except Exception:
        return
    if not url.startswith(("http://", "https://")):
        return

    tid = id(tab)

    def _on_captured(raw: str) -> None:
        if not raw:
            return
        try:
            data = json.loads(raw)
        except Exception:
            return
        pw = str(data.get("pw") or "")
        if pw:
            _PENDING_SAVES[tid] = (
                str(data.get("url") or url),
                str(data.get("user") or ""),
                pw,
            )

    try:
        tab.run_js_async(_CAPTURE_FORM_JS, callback=_on_captured, world=_JS_WORLD)
    except Exception as exc:
        print(f"[autofill] capture error: {exc}", flush=True)


def _try_autofill(tab) -> None:
    # Always pop any pending save immediately from Python memory
    pending = _PENDING_SAVES.pop(id(tab), None)
    if pending is not None:
        p_url, p_user, p_pw = pending
        QTimer.singleShot(150, lambda: _save_to_rbw(p_url, p_user, p_pw))

    try:
        url = tab.url().toString()
    except Exception:
        return
    if not url.startswith(("http://", "https://")):
        return

    def _on_detect(has_pw: bool) -> None:
        if not has_pw:
            return
        match = _find_unique_entry(url)
        if match is None:
            return
        entry_id, username = match
        password = _get_password(entry_id)
        if not password:
            return
        try:
            tab.run_js_async(_fill_js(username, password), world=_JS_WORLD)
        except Exception as exc:
            print(f"[autofill] fill error: {exc}", flush=True)

    try:
        tab.run_js_async(_DETECT_JS, callback=_on_detect, world=_JS_WORLD)
    except Exception as exc:
        print(f"[autofill] detect error: {exc}", flush=True)


def _hook_tab(tab) -> None:
    tid = id(tab)
    if tid in _HOOKED_TABS:
        return
    _HOOKED_TABS.add(tid)

    def _on_load_started() -> None:
        _capture_pending(tab)

    def _on_load_finished(ok: bool) -> None:
        if ok:
            QTimer.singleShot(350, lambda: _try_autofill(tab))

    def _on_url_changed(_url) -> None:
        # Handle SPA login transitions (e.g. Google email -> challenge/pwd)
        QTimer.singleShot(700, lambda: _try_autofill(tab))

    try:
        tab.load_started.connect(_on_load_started)
        tab.load_finished.connect(_on_load_finished)
        tab.url_changed.connect(_on_url_changed)
    except Exception:
        pass


def _scan_windows() -> None:
    try:
        win_ids = list(objreg.window_registry)
    except Exception:
        return
    for wid in win_ids:
        if wid in _HOOKED_WINS:
            continue
        try:
            tb = objreg.get("tabbed-browser", scope="window", window=wid)
            _HOOKED_WINS.add(wid)
            tb.new_tab.connect(lambda tab, _idx: _hook_tab(tab))
            for tab in tb.widgets():
                _hook_tab(tab)
        except Exception:
            pass


def install() -> None:
    """Hook TabbedBrowser.tabopen (safe before QApplication exists, idempotent)."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True

    from qutebrowser.mainwindow import tabbedbrowser

    orig_tabopen = tabbedbrowser.TabbedBrowser.tabopen

    def _wrapped_tabopen(self, *args, **kwargs):
        tab = orig_tabopen(self, *args, **kwargs)
        _hook_tab(tab)
        return tab

    tabbedbrowser.TabbedBrowser.tabopen = _wrapped_tabopen  # type: ignore[method-assign]

    try:
        _scan_windows()
    except Exception:
        pass
