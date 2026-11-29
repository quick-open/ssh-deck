r"""Copying a long line must give one line, not one line per screen row.

The owner's bug: ``vi ~/.ssh/authorized_keys``, select a key that wraps over
several rows, copy -- and the pasted key had a line break at every row
boundary.  The screen now remembers soft wraps (:attr:`Screen.wrapped`) and
copy joins them (:func:`join_rows`).  These tests pin the flag's life cycle
and replay real ``vim`` output recorded from a pty (TERM=xterm, 80x24).
"""

from __future__ import annotations

import os

import pytest

from sshdeck.screen import Screen, join_rows
from sshdeck.termview import paste_payload, single_line

DATA = os.path.join(os.path.dirname(__file__), "data")


def rows_text(s: Screen):
    return ["".join(ch for ch, _ in row) for row in s.display_rows()]


def copy_all(s: Screen) -> str:
    return join_rows(rows_text(s), s.display_wrapped())


# --------------------------------------------------------------------------- #
# Setting the flag
# --------------------------------------------------------------------------- #
def test_auto_wrap_marks_the_row_and_copy_joins_it():
    s = Screen(rows=5, cols=10)
    s.feed("abcdefghijKLMNOPQRSTuv\r\n$ ")
    assert s.wrapped[:3] == [True, True, False]
    assert copy_all(s).split("\n")[:2] == ["abcdefghijKLMNOPQRSTuv", "$"]


def test_full_width_line_then_crlf_is_not_a_wrap():
    """Exactly cols wide, then CR LF: two lines (pending wrap never fired)."""
    s = Screen(rows=4, cols=10)
    s.feed("0123456789\r\nnext")
    assert s.wrapped == [False] * 4
    assert copy_all(s).split("\n")[:2] == ["0123456789", "next"]


def test_rewriting_the_last_column_ends_the_wrap():
    s = Screen(rows=4, cols=10)
    s.feed("abcdefghijKL")
    assert s.wrapped[0]
    s.feed("\x1b[1;10HZ")          # repaint the row's end by itself
    assert not s.wrapped[0]


def test_wrap_flag_survives_cr_lf_and_cursor_moves():
    """Moving about (readline uses LF and CUU to edit a wrapped line) does
    not end the line -- only rewriting its end does."""
    s = Screen(rows=4, cols=10)
    s.feed("abcdefghijKL\x1b[A\r\n\x1b[1;3H\x1b[2B\b\t")
    assert s.wrapped[0]


def test_auto_wrap_on_the_bottom_row_keeps_the_flag_through_the_scroll():
    s = Screen(rows=3, cols=5, scrollback=10)
    s.feed("1\r\n2\r\nabcdefgh")
    assert rows_text(s) == ["2    ", "abcde", "fgh  "]
    assert s.wrapped == [False, True, False]
    assert copy_all(s) == "2\nabcdefgh"


def test_auto_wrap_at_the_bottom_of_a_scroll_region():
    s = Screen(rows=5, cols=5)
    s.feed("\x1b[1;3r\x1b[3;1Habcdefg")
    assert rows_text(s)[1:3] == ["abcde", "fg   "]
    assert s.wrapped[1] and not s.wrapped[2]


# --------------------------------------------------------------------------- #
# Clearing the flag
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("seq, kept", [
    ("\x1b[K", False),        # EL 0 from mid-row: the line ends here now
    ("\x1b[2K", False),
    ("\x1b[1K", True),        # EL 1 blanks the start only
    ("\x1b[J", False),
    ("\x1b[2J", False),
    ("\x1b[3X", False),       # ECH reaching the last column
    ("\x1b[1X", True),        # ECH in the middle
    ("\x1b[P", False),        # DCH: the row now ends in blanks
    ("\x1b[@", False),        # ICH: its last glyph fell off
])
def test_erasing_the_end_of_a_row_clears_its_flag(seq, kept):
    s = Screen(rows=4, cols=10)
    s.feed("abcdefghijKL\x1b[1;8H" + seq)
    assert s.wrapped[0] is kept


def test_erase_display_above_clears_rows_above():
    s = Screen(rows=4, cols=5)
    s.feed("abcdefgh\r\n\r\n\x1b[1J")
    assert s.wrapped == [False] * 4


def test_lines_scrolled_into_scrollback_keep_their_flags():
    s = Screen(rows=3, cols=10, scrollback=50)
    key = "ssh-rsa " + "A" * 30 + " me@host"
    s.feed(key + "\r\n" + "".join(f"l{i}\r\n" for i in range(5)))
    assert any(s.scrollback_wrapped)
    assert key in s.logical_text().split("\n")


def test_erase_saved_lines_clears_scrollback_flags():
    s = Screen(rows=2, cols=5, scrollback=50)
    s.feed("abcdefghij\r\n1\r\n2\r\n3")
    assert any(s.scrollback_wrapped)
    s.feed("\x1b[3J")
    assert len(s.scrollback_wrapped) == len(s.scrollback) == 0


def test_region_scroll_unlinks_rows_whose_continuation_moved():
    s = Screen(rows=6, cols=5)
    s.feed("abcdefgh")                    # row 0 -> row 1
    s.feed("\x1b[2;4r\x1b[4;1H\n")        # scroll rows 2..4 up by one
    assert not s.wrapped[0], "row 0's continuation scrolled away"


def test_scroll_down_and_scroll_up_keep_flags_with_their_rows():
    s = Screen(rows=5, cols=5)
    s.feed("\x1b[2;1Habcdefgh")           # row 1 -> row 2
    s.feed("\x1b[T")                      # SD: everything moves down one
    assert s.wrapped == [False, False, True, False, False]
    s.feed("\x1b[S")                      # SU: and back
    assert s.wrapped == [False, True, False, False, False]


@pytest.mark.parametrize("seq", ["\x1b[L", "\x1b[M"])
def test_insert_or_delete_lines_unlinks_the_row_above(seq):
    s = Screen(rows=5, cols=5)
    s.feed("abcdefgh\x1b[2;1H" + seq)
    assert not s.wrapped[0]


def test_insert_lines_moves_wrapped_pairs_together():
    s = Screen(rows=6, cols=5)
    s.feed("\x1b[3;1Habcdefgh\x1b[1;1H\x1b[2L")
    assert s.wrapped == [False, False, False, False, True, False]
    assert "abcdefgh" in copy_all(s).split("\n")


def test_resize_keeps_flags_when_only_the_height_changes():
    s = Screen(rows=4, cols=5, scrollback=20)
    s.feed("abcdefgh\r\n\r\nx")          # cursor on the last row
    s.resize(2, 5)                        # retires two rows into scrollback
    assert list(s.scrollback_wrapped) == [True, False]
    assert "abcdefgh" in s.logical_text().split("\n")


def test_resize_to_another_width_drops_grid_flags():
    """No reflow: a narrower row lost its tail, a wider one ends in padding
    that is not part of the line.  The remote redraws on SIGWINCH."""
    s = Screen(rows=4, cols=5)
    s.feed("abcdefgh")
    s.resize(4, 8)
    assert s.wrapped == [False] * 4


def test_alt_screen_has_its_own_flags_and_restores_the_shells():
    s = Screen(rows=4, cols=5)
    s.feed("abcdefgh\r\n")
    s.feed("\x1b[?1049h")
    assert s.wrapped == [False] * 4
    s.feed("123456789")
    assert s.wrapped[0]
    s.feed("\x1b[?1049l")
    assert s.wrapped == [True, False, False, False]


# --------------------------------------------------------------------------- #
# Copy join
# --------------------------------------------------------------------------- #
def test_join_keeps_blanks_inside_a_wrapped_row_and_strips_hard_ends():
    assert join_rows(["ab  ", "cd  ", "ef  "], [True, False, False]) == "ab  cd\nef"


def test_join_never_appends_a_newline_after_the_last_row():
    assert join_rows(["abc  "], [True]) == "abc"
    assert join_rows(["abc", ""], [False, False]) == "abc\n"


def test_ls_output_keeps_its_newlines():
    s = Screen(rows=6, cols=40)
    out = ("total 8\r\n"
           "-rw-r--r-- 1 me me 948 Nov 29 a.txt\r\n"
           "drwxr-xr-x 2 me me 4096 Nov 29 dir\r\n")
    s.feed(out)
    assert copy_all(s).rstrip("\n") == out.replace("\r\n", "\n").rstrip("\n")


def test_full_width_box_drawn_by_cursor_positioning_keeps_its_newlines():
    """dialog/whiptail/htop paint full-width rows by explicit positioning;
    those are separate lines even though every row reaches the margin."""
    s = Screen(rows=4, cols=10)
    s.feed("\x1b[1;1H┌────────┐\x1b[2;1H│ menu   │\x1b[3;1H└────────┘")
    assert s.wrapped == [False] * 4
    assert copy_all(s).split("\n")[:3] == ["┌────────┐", "│ menu   │", "└────────┘"]


def test_rows_repositioned_without_a_wrap_are_not_joined():
    """The chosen rule: only a real auto-wrap links rows.  No guessing from
    "row is full and the next was positioned at column 1"."""
    s = Screen(rows=3, cols=5)
    s.feed("\x1b[1;1Habcde\x1b[2;1Hfgh")
    assert copy_all(s).split("\n")[:2] == ["abcde", "fgh"]


# --------------------------------------------------------------------------- #
# Real vim output (recorded from a pty: vim 9.1, defaults.vim, TERM=xterm)
# --------------------------------------------------------------------------- #
def _replay(name):
    s = Screen(rows=24, cols=80)
    with open(os.path.join(DATA, name), "rb") as fh:
        s.feed(fh.read().decode("utf-8", "replace"))
    return s


def _lines(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return fh.read().split("\n")


def test_vim_draws_wrapped_lines_through_the_margin():
    """What vim does: it writes the row's 80 cells plus one more glyph, so
    the terminal auto-wraps, then positions to the next row and repaints it.
    That extra glyph is what makes the flag appear."""
    raw = open(os.path.join(DATA, "vim_open_authorized_keys.bin"), "rb").read()
    assert b"\x1b[5;1H" in raw
    s = _replay("vim_open_authorized_keys.bin")
    assert s.in_alt_screen
    assert sum(s.wrapped) >= 9


@pytest.mark.parametrize("name, source", [
    ("vim_open_authorized_keys.bin", "authorized_keys"),
    ("vim_scroll_authorized_keys.bin", "authorized_keys_long"),
])
def test_vim_key_lines_copy_as_exactly_one_line(name, source):
    s = _replay(name)
    copied = copy_all(s).split("\n")
    rsa = [ln for ln in _lines(source) if ln.startswith("ssh-rsa ")]
    assert rsa and len(rsa[0]) > 380
    assert rsa[0] in copied
    for ln in _lines(source):
        last = ln[(len(ln) - 1) // 80 * 80:]
        visible = rows_text(s)
        if (len(ln) > 80 and ln[:80] in visible
                and any(r.rstrip() == last for r in visible)):
            assert ln in copied


def test_selecting_just_the_key_rows_gives_the_file_line():
    """A selection from the key's first cell to its last: one line."""
    s = _replay("vim_open_authorized_keys.bin")
    rows = rows_text(s)
    key = next(ln for ln in _lines("authorized_keys") if ln.startswith("ssh-rsa "))
    start = rows.index(key[:80])
    count = (len(key) + 79) // 80
    tail = len(key) - 80 * (count - 1)
    pieces = rows[start:start + count]
    pieces[-1] = pieces[-1][:tail]
    got = join_rows(pieces, s.wrapped[start:start + count])
    assert got == key and "\n" not in got and len(got) == 398


# --------------------------------------------------------------------------- #
# Single line / paste helpers
# --------------------------------------------------------------------------- #
def test_single_line_removes_breaks_and_the_whitespace_around_them():
    assert single_line("ssh-rsa AAAA  \n   BBBB\r\nCCC me@x") == "ssh-rsa AAAABBBBCCC me@x"
    assert single_line("one line  ") == "one line  "


def test_paste_sends_cr_for_line_ends_including_windows_crlf():
    assert paste_payload("a\r\nb\nc") == "a\rb\rc"
    assert paste_payload("ssh-rsa AAAA me@x") == "ssh-rsa AAAA me@x"
