"""Private-file permissions that OpenSSH accepts on every platform.

POSIX: chmod 600. Windows ignores the mode bits: a new file inherits its
folder's ACL (on a profile that includes OWNER RIGHTS, Administrators and
SYSTEM entries), and Windows' own OpenSSH refuses a private key whose ACL lets
anyone but the owner in ("Bad permissions ... Failed to load key"). There the
inherited entries are removed and the current user is granted full control,
which is what ``icacls`` documents and what OpenSSH for Windows accepts.
"""
from __future__ import annotations

import os
import subprocess


def restrict_to_owner(path: str) -> bool:
    """Make ``path`` readable by its owner only. Best effort: never raises."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
            return True
        except OSError:
            return False
    user = os.environ.get("USERNAME")
    if not user:
        return False
    domain = os.environ.get("USERDOMAIN")
    who = f"{domain}\\{user}" if domain else user
    # Explicit entries survive /inheritance:r: a file created inside a folder
    # made with mode 0o700 (Python's mkdir on Windows, pytest's tmp dirs)
    # carries its own OWNER RIGHTS entry, which OpenSSH also refuses. So the
    # broad well-known principals are removed by SID as well.
    broad = ["*S-1-3-4",       # OWNER RIGHTS
             "*S-1-1-0",       # Everyone
             "*S-1-5-11",      # Authenticated Users
             "*S-1-5-32-545"]  # BUILTIN\Users
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        for args in (["/inheritance:r", "/grant:r", f"{who}:F"],
                     ["/remove:g"] + broad):
            r = subprocess.run(["icacls", path] + args, capture_output=True,
                               text=True, timeout=30, creationflags=flags)
            if r.returncode != 0:
                return False
        return True
    except Exception:
        return False
