# SSHDeck

A fast, **offline**, **100% open-source** SSH & SFTP client for Windows. Nothing is uploaded anywhere. Built entirely by AI with human testing and guidance, and published on [QuickOpen](https://quickopen.ai/projects/ssh-deck).

> **100% AI-built and open source.** Apache-2.0.

## What it does

Connect to servers over SSH with saved session profiles and key management, run an interactive shell, transfer files with a dual-pane SFTP browser, and set up local/remote port forwards. A friendly PuTTY/Termius alternative that keeps all credentials on your machine.

## Install

Download **`SSHDeck-Setup.exe`** from the [QuickOpen page](https://quickopen.ai/projects/ssh-deck) or the [GitHub release](https://github.com/quickpod/ssh-deck/releases/latest) and double-click it. It installs per-user, adds Desktop and Start Menu shortcuts, and can optionally trust the QuickOpen Root CA. Authenticode-signed by the QuickOpen Code Signing CA — verify at [quickopen.ai/trust](https://quickopen.ai/trust).

## Run from source

```sh
pip install -r requirements.txt
python ssh_deck_app.py          # GUI
python -m sshdeck --help    # CLI
```


## Features

- **Session profiles** — save host, port, user, auth method (key / password / agent), private-key path and an optional jump host. Profiles are plain JSON at `%LOCALAPPDATA%\SSHDeck\config.json`. Passwords and key passphrases are prompted for at connect time; they are written to disk only if you choose to keep them behind a security key (below). Reorder them by dragging in the navigator, with **Move up / Move down** (right-click or the Session menu) or **Alt+Up / Alt+Down**; the order is saved with the profiles (also inside the encrypted vault when a master password is set).
- **Security keys (FIDO2 / YubiKey)** — with a master password set, register up to two keys (primary + backup) under *File → Security keys*. One touch plus the key's PIN opens your saved sessions; the master password always works as the fallback. Stored SSH passwords / key passphrases are sealed so that **each connect that uses one needs a key touch** (typing them still works when the key is absent). Built on the CTAP2 *hmac-secret* (WebAuthn PRF) extension: the key derives real key material that wraps the profile's data key. Slots and settings live inside the encrypted `sessions.vault`, so copying that one file carries them. Diagnostics: `quickopen-ssh-deck --key-check`. Older SSHDeck versions refuse a profile with registered keys ("written by a newer SSHDeck") rather than misread it; removing the last key returns it to the old format.
- **Security-key SSH keys (YubiKey)** — OpenSSH FIDO2 keys `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`. Point a profile at an existing `id_ed25519_sk` / `id_ecdsa_sk` handle file (plain or passphrase-protected), or create one under *Keys → New security-key SSH key…* (Ed25519, ECDSA P-256 when the token lacks Ed25519; options: require PIN / `verify-required`, resident, application string, comment). The files are byte-compatible with `ssh-keygen -t ed25519-sk`. At connect time SSHDeck asks for the key's PIN (showing the tries left) and to touch the key, with Cancel and a timeout. If the key is not plugged in it offers the server password instead. Resident keys are used through their handle file; export them with `ssh-keygen -K` (no in-app import from the token yet).
- **Interactive terminal** — a real login shell over the connection, in a threaded read loop so the UI never freezes. The terminal grid always matches the visible area and the remote pty follows every window, pane or font change, so `vi`, `less` and `top` fit without scrolling.
- **Copy and paste in the terminal** — selecting text copies it and a right-click (or middle-click) pastes it, *inside SSHDeck only*: the selection goes to an SSHDeck buffer shared by its terminals, never to the system clipboard or the X11 primary selection. To move text to or from other programs use the explicit commands: **Ctrl+Shift+C** / **Ctrl+Insert** copy to the system clipboard, **Ctrl+Shift+V** / **Shift+Insert** paste from it, or **Shift+right-click** (or the Menu key) for the menu with *Copy to system clipboard*, *Copy as single line*, *Paste from system clipboard* and *Paste SSHDeck selection*. Until something has been selected in SSHDeck, right-click pastes the system clipboard. A long line that wrapped across several terminal rows — an `authorized_keys` entry in `vi`, a URL — copies as the single line it is; *Copy as single line* also joins text that a program broke over several lines. Pasted line ends are sent as Enter (CR), so a Windows clipboard's CR LF does not double them.
- **Text size** — Small / Medium / Large (View menu or Preferences), applied to the terminal and the rest of the window and remembered across restarts.
- **Dual-pane SFTP browser** — local files on the left, remote on the right; upload, download, make folders and delete, with background transfers. Sort either pane by name, size, modified date or type, ascending or descending (click a column header or right-click for the menu), folders first; the choice is remembered.
- **Key management** — generate `ed25519` / `rsa` / `ecdsa` key pairs (optionally passphrase-encrypted), and copy the `authorized_keys` public line to the clipboard.
- **Port forwards** — describe and set up local (`-L`) and remote (`-R`) tunnels over the current connection.
- **Jump hosts** — connect through a bastion with an OpenSSH-style `ProxyJump` (`user@bastion:22`).
- **Clean errors everywhere** — auth rejections, unreachable hosts and bad input surface as a one-line message, never a traceback. Dark mode included.

Everything the GUI does is available on the command line, and the core logic (`sshdeck` package) is a small, importable library.

## CLI examples

```sh
# Saved sessions (host/user/key only — never a password)
python -m sshdeck session add web example.com --user deploy --auth key --key ~/.ssh/id_ed25519
python -m sshdeck session add db 203.0.113.5 --user admin --auth password --jump ops@bastion:22
python -m sshdeck session list
python -m sshdeck session remove web

# Run a command (prompts for a password/passphrase only if the session needs one)
python -m sshdeck run web "uptime"

# SFTP: list, download, upload, mkdir, remove
python -m sshdeck sftp web ls /var/log
python -m sshdeck sftp web get /etc/hostname ./hostname
python -m sshdeck sftp web put ./deploy.tar.gz /tmp/deploy.tar.gz

# Keys
python -m sshdeck keygen --type ed25519 --out ~/.ssh/id_ed25519 --comment me@laptop
python -m sshdeck pubkey ~/.ssh/id_ed25519

# Describe a port-forward spec
python -m sshdeck forward 8080:localhost:80
python -m sshdeck forward 0.0.0.0:5432:db.internal:5432 --kind remote
```

## License

Apache-2.0 — see [LICENSE](LICENSE). A 100% AI-built project published on QuickOpen.
