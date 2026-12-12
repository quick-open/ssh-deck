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
    try:
        r = subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", f"{who}:F"],
            capture_output=True, text=True, timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode == 0
    except Exception:
        return False
