r"""The terminal fits its viewport: grid maths, resize rules, rendering.

Full-screen programs (vi, less, top) draw to exactly rows x cols and expect
the last row to be visible. These tests pin down every piece of that chain:
the cell arithmetic, the screen resize rules, the alternate screen, and --
with a display -- that the rendered text puts the grid's first row at the
top of the widget and its last row inside it.
"""

from __future__ import annotations

import os

import pytest

from sshdeck import termview
from sshdeck.screen import Screen
from sshdeck.termview import compute_grid, terminal_font


# --------------------------------------------------------------------------- #
# Cell arithmetic (no display)
# --------------------------------------------------------------------------- #
def test_grid_subtracts_padding_and_border_on_both_sides():
    # 812 = 2*6 pad + 100*8; 488 = 2*4 pad + 30*16
    assert compute_grid(812, 488, 8, 16, 6, 4, 0) == (30, 100)
    # one pixel less in either direction loses a whole cell, never overflows
    assert compute_grid(811, 487, 8, 16, 6, 4, 0) == (29, 99)
    # a 1px border on each side costs 2px per axis
    assert compute_grid(812, 488, 8, 16, 6, 4, 1) == (29, 99)


def test_grid_unlaid_widget_is_none():
    assert compute_grid(1, 1, 8, 16) is None
    assert compute_grid(0, 400, 8, 16) is None


def test_grid_has_a_floor_for_tiny_windows():
    rows, cols = compute_grid(30, 30, 8, 16)
    assert rows >= termview.MIN_ROWS and cols >= termview.MIN_COLS


def test_grid_never_exceeds_the_area():
    for w in range(200, 1400, 37):
        for h in range(120, 900, 41):
            rows, cols = compute_grid(w, h, 9, 17, 6, 4, 0)
            assert cols * 9 + 12 <= w and rows * 17 + 8 <= h


def test_font_presets_grow_and_default_to_medium():
    sizes = [terminal_font(n)[1] for n in ("small", "medium", "large")]
    assert sizes == sorted(sizes) and len(set(sizes)) == 3
    assert terminal_font("bogus") == terminal_font("medium")
    assert terminal_font("medium")[0] == termview.MONO_FAMILY


# --------------------------------------------------------------------------- #
# Screen resize rules (no display)
# --------------------------------------------------------------------------- #
def test_shrinking_keeps_the_cursor_line_visible():
    s = Screen(rows=10, cols=20)
    for i in range(10):
        s.feed(f"line{i}" + ("\r\n" if i < 9 else ""))
    assert s.row == 9
    s.resize(4, 20)
    assert s.row == 3
    assert s.text_rows()[-1] == "line9"            # the prompt line survived
    assert "line5" in "".join("".join(c for c, _ in r) for r in s.scrollback)


def test_growing_keeps_content_top_left():
    s = Screen(rows=3, cols=5)
    s.feed("abc")
    s.resize(6, 10)
    assert s.text_rows()[0] == "abc" and len(s.grid) == 6
    assert all(len(r) == 10 for r in s.grid)


def test_resize_in_alt_screen_resizes_the_saved_main_screen():
    s = Screen(rows=10, cols=40)
    s.feed("$ vi\r\n")
    s.feed("\x1b[?1049h")
    s.resize(5, 20)
    s.feed("\x1b[5;1H~")                           # write on the new last row
    assert s.text_rows()[4] == "~"
    s.feed("\x1b[?1049l")
    assert not s.in_alt_screen
    assert len(s.grid) == 5 and all(len(r) == 20 for r in s.grid)
    assert s.text_rows()[0] == "$ vi"
    s.feed("next")                                 # still writable, no IndexError
    assert "next" in s.text()


def test_erase_saved_lines_clears_history_only():
    s = Screen(rows=2, cols=10)
    s.feed("a\r\nb\r\nc\r\nd")
    assert len(s.scrollback) == 2
    s.feed("\x1b[3J")
    assert len(s.scrollback) == 0
    assert s.text_rows() == ["c", "d"]


def test_vpa_moves_row_and_keeps_column():
    s = Screen(rows=5, cols=10)
    s.feed("\x1b[1;4H\x1b[3dX")
    assert s.text_rows()[2] == "   X"


# --------------------------------------------------------------------------- #
# Rendering against a real Tk widget
# --------------------------------------------------------------------------- #
tk = pytest.importorskip("tkinter")


def _settle(root, seconds=0.5):
    import time as _t
    end = _t.time() + seconds
    while _t.time() < end:
        root.update()
        _t.sleep(0.02)


@pytest.fixture
def term():
    if not os.environ.get("DISPLAY") and os.name != "nt":
        pytest.skip("no display")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no usable display")
    root.geometry("700x420+0+0")
    resizes = []
    v = termview.TerminalView(root, on_resize=lambda r, c: resizes.append((r, c)))
    v.pack(fill="both", expand=True)
    _settle(root)
    yield root, v, resizes
    try:
        root.destroy()
    except tk.TclError:
        pass


def _visible(v, line):
    return v.text.dlineinfo(f"{line}.0") is not None


def test_fit_matches_the_widget_and_tells_the_pty(term):
    root, v, resizes = term
    rows, cols = v.grid_size()
    assert (v.screen.rows, v.screen.cols) == (rows, cols)
    assert resizes and resizes[-1] == (rows, cols)
    root.geometry("560x300")
    _settle(root)
    assert resizes[-1] == v.grid_size() == (v.screen.rows, v.screen.cols)


def test_full_screen_program_last_row_is_visible_without_scrolling(term):
    root, v, _ = term
    # plenty of shell history first, so there is scrollback above the grid
    v.feed("".join(f"history {i}\r\n" for i in range(200)))
    _settle(root)
    rows = v.screen.rows
    v.feed("\x1b[?1049h\x1b[H\x1b[2J")
    v.feed("TOP" + f"\x1b[{rows};1H" + "-- INSERT --")
    _settle(root)
    assert v.screen.in_alt_screen
    # alt screen draws no history: exactly the grid
    assert int(v.text.index("end-1c").split(".")[0]) == rows
    first = v.text.dlineinfo("1.0")
    pady = int(float(v.text.cget("pady")))
    assert first is not None and first[1] <= pady + 1  # first row at the top
    assert _visible(v, rows)                           # status row on screen
    assert v.text.get(f"{rows}.0", f"{rows}.end").startswith("-- INSERT --")


def test_main_screen_follows_output_with_grid_pinned(term):
    root, v, _ = term
    v.feed("".join(f"out {i}\r\n" for i in range(300)) + "$ ")
    _settle(root)
    hist = v._history_lines
    assert hist > 0
    pady = int(float(v.text.cget("pady")))
    # the grid's first row is the first visible line -- no history sliver
    assert v.text.dlineinfo(f"{hist + 1}.0")[1] <= pady + 1
    above = v.text.dlineinfo(f"{hist}.0")
    # at most a 1px rounding sliver of the last history line (odd slack)
    assert above is None or above[1] + above[3] <= pady + 1
    assert _visible(v, hist + v.screen.rows)
    # no stray blank line after the last grid row
    assert int(v.text.index("end-1c").split(".")[0]) == hist + v.screen.rows


def test_scrolled_back_view_is_left_alone_until_typing(term):
    root, v, _ = term
    v.feed("".join(f"out {i}\r\n" for i in range(300)))
    _settle(root)
    v.text.yview_moveto(0.0)
    v._after_user_scroll()
    _settle(root, 0.2)
    assert v.follow is False
    v.feed("more\r\n")
    _settle(root)
    assert v.text.yview()[0] == 0.0                   # reading history: kept

    class Key:
        keysym, char, state = "a", "a", 0
    v._on_input = lambda data: None
    v._on_key(Key())
    _settle(root)
    assert v.follow is True
    assert _visible(v, v._history_lines + v.screen.rows)


def test_font_change_refits_and_resizes_the_pty(term):
    root, v, resizes = term
    before = (v.screen.rows, v.screen.cols)
    v.set_font(terminal_font("large"))
    _settle(root)
    after = (v.screen.rows, v.screen.cols)
    assert after[0] < before[0] and after[1] < before[1]
    assert resizes[-1] == after == v.grid_size()
    v.set_font(terminal_font("small"))
    _settle(root)
    assert v.screen.rows > before[0] and resizes[-1] == v.grid_size()
