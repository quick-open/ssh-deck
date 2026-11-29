r"""Copy and paste in the terminal widget (needs a display; runs under xvfb).

Owner requirement (1.4.8, reverting 1.4.7's SSHDeck-only buffer):

* select -> the system CLIPBOARD (wrapped rows joined into one line);
  right/middle-click pastes the system clipboard.
* explicit Copy (Ctrl+Shift+C, Ctrl+Insert, menu) -> system clipboard;
  explicit Paste (Ctrl+Shift+V, Shift+Insert, menu) <- system clipboard.
* the widget does not export PRIMARY (Tk would give out the raw rows).
"""

from __future__ import annotations

import os

import pytest

tk = pytest.importorskip("tkinter")

from sshdeck.termview import SelectionBuffer, TerminalView  # noqa: E402

KEY = ("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "x7Kq9" * 70
       + " owner@laptop-test")


class Key:
    def __init__(self, keysym, char="", state=0):
        self.keysym, self.char, self.state = keysym, char, state


CTRL, SHIFT = 0x4, 0x1


@pytest.fixture
def root():
    if not os.environ.get("DISPLAY") and os.name != "nt":
        pytest.skip("no display")
    try:
        r = tk.Tk()
    except tk.TclError:
        pytest.skip("no usable display")
    r.withdraw()
    SelectionBuffer.clear()
    r.clipboard_clear()
    r.clipboard_append("SYSTEM-CLIP")
    yield r
    SelectionBuffer.clear()
    try:
        r.destroy()
    except tk.TclError:
        pass


def make_view(root, sent=None, cols=80):
    sent = [] if sent is None else sent
    v = TerminalView(root, rows=24, cols=cols, on_input=sent.append)
    v.pack()
    return v, sent


def show_key(v):
    """vi-style: the key auto-wraps over several rows, then a short line."""
    v.feed("\x1b[?1049h\x1b[H\x1b[2J" + KEY + "\r\nshort line\r\n")
    v._redraw()
    v.update()


def select_key_rows(v):
    rows = (len(KEY) + 79) // 80
    tail = len(KEY) - 80 * (rows - 1)
    v.text.tag_add("sel", "1.0", f"{rows}.{tail}")
    v.update()


def test_the_widget_does_not_export_its_selection_as_primary(root):
    v, _ = make_view(root)
    assert str(v.text.cget("exportselection")) in ("0", "False", "false")


def test_selection_copies_a_wrapped_key_as_one_line(root):
    v, _ = make_view(root)
    show_key(v)
    select_key_rows(v)
    assert v.selected_text() == KEY


def test_selection_spanning_lines_keeps_real_newlines(root):
    v, _ = make_view(root)
    show_key(v)
    rows = (len(KEY) + 79) // 80
    v.text.tag_add("sel", "1.0", f"{rows + 1}.end")
    assert v.selected_text() == KEY + "\nshort line"


def test_select_copies_to_the_system_clipboard_as_one_line(root):
    v, _ = make_view(root)
    show_key(v)
    select_key_rows(v)
    v._copy_selection()
    assert root.clipboard_get() == KEY
    assert "\n" not in root.clipboard_get()


def test_select_event_fires_copy_on_select(root):
    v, _ = make_view(root)
    show_key(v)
    select_key_rows(v)           # tag_add raises <<Selection>>
    root.update()
    assert root.clipboard_get() == KEY


def test_right_click_pastes_the_system_clipboard(root):
    v, sent = make_view(root)
    SelectionBuffer.set("older-sshdeck-selection")
    v._paste()
    assert sent == ["SYSTEM-CLIP"]


def test_right_click_pastes_text_copied_in_another_program_after_a_select(root):
    v, sent = make_view(root)
    show_key(v)
    select_key_rows(v)
    v._copy_selection()
    root.clipboard_clear()
    root.clipboard_append("copied-elsewhere")   # e.g. a browser, later
    v._paste()
    assert sent == ["copied-elsewhere"]


def test_select_in_one_terminal_pastes_in_another(root):
    a, _ = make_view(root)
    b, sent_b = make_view(root)
    show_key(a)
    select_key_rows(a)
    a._copy_selection()
    b._paste()
    assert sent_b == [KEY.replace("\n", "\r")]


@pytest.mark.parametrize("keysym, state", [
    ("C", CTRL | SHIFT), ("c", CTRL | SHIFT), ("Insert", CTRL)])
def test_explicit_copy_writes_the_system_clipboard(root, keysym, state):
    v, sent = make_view(root)
    show_key(v)
    select_key_rows(v)
    v._on_key(Key(keysym, "", state))
    assert root.clipboard_get() == KEY
    assert sent == [], "Ctrl+Shift+C must not send ^C to the shell"


@pytest.mark.parametrize("keysym, state", [
    ("V", CTRL | SHIFT), ("v", CTRL | SHIFT), ("Insert", SHIFT)])
def test_explicit_paste_reads_the_system_clipboard(root, keysym, state):
    v, sent = make_view(root)
    SelectionBuffer.set("internal")
    v._on_key(Key(keysym, "", state))
    assert sent == ["SYSTEM-CLIP"]


def test_plain_ctrl_c_still_reaches_the_shell(root):
    v, sent = make_view(root)
    v._on_key(Key("c", "\x03", CTRL))
    assert sent == ["\x03"]


def test_copy_as_single_line_joins_hard_broken_text(root):
    v, _ = make_view(root, cols=40)
    v.feed("ssh-ed25519 AAAAC3Nza   \r\n    C1lZDI1NTE5 me@x\r\n")
    v._redraw()
    v.text.tag_add("sel", "1.0", "2.end")
    assert v.copy_single_line()
    assert root.clipboard_get() == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 me@x"


def test_explicit_copy_without_a_selection_uses_the_last_one(root):
    v, _ = make_view(root)
    SelectionBuffer.set("held")
    assert v.copy_to_clipboard()
    assert root.clipboard_get() == "held"


def test_paste_converts_windows_crlf_to_one_cr_per_line(root):
    v, sent = make_view(root)
    root.clipboard_clear()
    root.clipboard_append("echo 1\r\necho 2\n")
    v.paste_clipboard()
    assert sent == ["echo 1\recho 2\r"]


def test_copied_key_has_no_line_break_for_any_clipboard(root):
    """Tk turns \\n into CR LF on Windows; a one-line copy has none to turn."""
    v, _ = make_view(root)
    show_key(v)
    select_key_rows(v)
    v.copy_to_clipboard()
    got = root.clipboard_get()
    assert "\n" not in got and "\r" not in got


def test_context_menu_has_the_new_labels_and_states(root):
    v, _ = make_view(root)
    menu = v.context_menu()
    labels = [menu.entrycget(i, "label") for i in (0, 1, 3)]
    assert labels == ["Copy", "Copy as single line", "Paste"]
    assert menu.index("end") == 3
    assert menu.entrycget(0, "state") == "disabled"     # nothing to copy yet
    SelectionBuffer.set("x")
    menu = v.context_menu()
    assert menu.entrycget(0, "state") == "normal"


def test_shift_right_click_is_bound_to_the_menu_not_paste(root):
    v, _ = make_view(root)
    assert v.text.bind("<Shift-Button-3>")
    assert v.text.bind("<Button-3>")
    assert TerminalView._shortcut(Key("Menu")) == "menu"
    assert TerminalView._shortcut(Key("F10", "", SHIFT)) == "menu"
