r"""Tiny JSON-backed config for SSHDeck (theme, recent sessions, preferences).

Never raises.  Stores the chosen theme ("light"/"dark"), a short list of
recently-connected session names, the text size preset and the SFTP sort
preference.  On Windows the file lives at
``%LOCALAPPDATA%\SSHDeck\config.json``; elsewhere it falls back to
``~/.sshdeck/config.json``.  The same directory is used by :mod:`sshdeck.sessions`
for the session store, so :func:`config_dir` is the one shared location.

Every function is defensive -- a corrupt or unreadable config must never stop the
app from starting.
"""

from __future__ import annotations

import json
import os

APP_DIRNAME = "SSHDeck"
CONFIG_NAME = "config.json"
MAX_RECENT = 10
VALID_THEMES = ("light", "dark")
#: UI/terminal text size presets (see :func:`get_font_size`).
FONT_SIZES = ("small", "medium", "large")
#: SFTP pane sort keys: name, size, modified time, type (file extension).
SORT_KEYS = ("name", "size", "mtime", "type")
SFTP_PANES = ("local", "remote")


def config_dir():
    r"""Directory that holds config + session data (created on demand).

    ``%LOCALAPPDATA%\SSHDeck`` on Windows, ``~/.sshdeck`` otherwise.  Honours an
    ``SSHDECK_CONFIG_DIR`` override (handy for tests and portable installs).
    """
    override = os.environ.get("SSHDECK_CONFIG_DIR")
    if override:
        return override
    local = os.environ.get("LOCALAPPDATA")
    if local and os.name == "nt":
        return os.path.join(local, APP_DIRNAME)
    return os.path.join(os.path.expanduser("~"), "." + APP_DIRNAME.lower())


def config_path():
    return os.path.join(config_dir(), CONFIG_NAME)


def _defaults():
    return {"theme": "light", "recent": [], "global_key": "",
            "master_prompt_seen": False, "font_size": "medium",
            "sftp_sort": _default_sort()}


def _default_sort():
    return {"local": {"key": "name", "desc": False},
            "remote": {"key": "name", "desc": False},
            "dirs_first": True}


def _clean_sort(data):
    """Validate a stored SFTP sort preference, falling back per field."""
    out = _default_sort()
    if not isinstance(data, dict):
        return out
    for pane in SFTP_PANES:
        pref = data.get(pane)
        if isinstance(pref, dict):
            if pref.get("key") in SORT_KEYS:
                out[pane]["key"] = pref["key"]
            out[pane]["desc"] = bool(pref.get("desc", False))
    if "dirs_first" in data:
        out["dirs_first"] = bool(data.get("dirs_first"))
    return out


def load():
    """Return the config dict, always with ``theme`` and ``recent`` keys."""
    cfg = _defaults()
    try:
        with open(config_path(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            theme = data.get("theme")
            if theme in VALID_THEMES:
                cfg["theme"] = theme
            recent = data.get("recent")
            if isinstance(recent, list):
                cfg["recent"] = [p for p in recent if isinstance(p, str)][:MAX_RECENT]
            gk = data.get("global_key")
            if isinstance(gk, str):
                cfg["global_key"] = gk
            cfg["master_prompt_seen"] = bool(data.get("master_prompt_seen", False))
            if data.get("font_size") in FONT_SIZES:
                cfg["font_size"] = data["font_size"]
            cfg["sftp_sort"] = _clean_sort(data.get("sftp_sort"))
    except Exception:
        pass  # missing/corrupt -> defaults; never fatal
    return cfg


def save(cfg):
    """Persist *cfg* (best-effort; failures are swallowed)."""
    try:
        os.makedirs(config_dir(), exist_ok=True)
        clean = {
            "theme": cfg.get("theme") if cfg.get("theme") in VALID_THEMES else "light",
            "recent": [p for p in cfg.get("recent", []) if isinstance(p, str)][:MAX_RECENT],
            "global_key": cfg.get("global_key", "") if isinstance(cfg.get("global_key", ""), str) else "",
            "master_prompt_seen": bool(cfg.get("master_prompt_seen", False)),
            "font_size": (cfg.get("font_size")
                          if cfg.get("font_size") in FONT_SIZES else "medium"),
            "sftp_sort": _clean_sort(cfg.get("sftp_sort")),
        }
        tmp = config_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(clean, fh, indent=2)
        os.replace(tmp, config_path())
    except Exception:
        pass


def get_theme():
    return load().get("theme", "light")


def set_theme(theme):
    if theme not in VALID_THEMES:
        return
    cfg = load()
    cfg["theme"] = theme
    save(cfg)


def get_recent():
    return load().get("recent", [])


def add_recent(name):
    """Push a session *name* to the front of the recent list (dedup, capped)."""
    if not name:
        return
    cfg = load()
    recent = [p for p in cfg.get("recent", []) if p != name]
    recent.insert(0, name)
    cfg["recent"] = recent[:MAX_RECENT]
    save(cfg)


def clear_recent():
    cfg = load()
    cfg["recent"] = []
    save(cfg)


def get_global_key():
    """Path of the identity key new sessions inherit ("" when unset).

    A session's own ``key_path`` always takes precedence; this is the
    fall-back, equivalent to SecureCRT's global public key.
    """
    return load().get("global_key", "")


def set_global_key(path):
    cfg = load()
    cfg["global_key"] = str(path or "")
    save(cfg)


def get_master_prompt_seen():
    """True once the first-run master-password offer has been shown.

    Asking every launch would be nagging; asking once is an offer.
    """
    return bool(load().get("master_prompt_seen", False))


def set_master_prompt_seen(flag):
    cfg = load()
    cfg["master_prompt_seen"] = bool(flag)
    save(cfg)


def get_font_size():
    """The chosen text size preset: "small", "medium" (default) or "large"."""
    size = load().get("font_size", "medium")
    return size if size in FONT_SIZES else "medium"


def set_font_size(size):
    if size not in FONT_SIZES:
        return
    cfg = load()
    cfg["font_size"] = size
    save(cfg)


def get_sftp_sort():
    """The SFTP sort preference: per-pane ``{"key", "desc"}`` + ``dirs_first``."""
    return _clean_sort(load().get("sftp_sort"))


def set_sftp_sort(pane=None, key=None, desc=None, dirs_first=None):
    """Update part of the SFTP sort preference (unknown values are ignored)."""
    cfg = load()
    pref = _clean_sort(cfg.get("sftp_sort"))
    if pane in SFTP_PANES:
        if key in SORT_KEYS:
            pref[pane]["key"] = key
        if desc is not None:
            pref[pane]["desc"] = bool(desc)
    if dirs_first is not None:
        pref["dirs_first"] = bool(dirs_first)
    cfg["sftp_sort"] = pref
    save(cfg)
    return pref
