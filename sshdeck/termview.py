r"""The terminal widget: renders a :class:`~sshdeck.screen.Screen` into Tk.

Kept apart from :mod:`sshdeck.gui` so the emulation and the rendering can be
reasoned about (and changed) separately, and so the parsing/buffer layers stay
importable without a display.

What it does beyond drawing characters:

* **Styles become tags.**  Each distinct colour/attribute combination gets one
  Tk tag, created on demand and reused, so a screen full of ``ls`` colour does
  not create thousands of tags.
* **Copy on select, right-click paste -- inside SSHDeck only.**  Selecting
  text copies it at once and a right-click (or middle-click) pastes it into
  the shell, the behaviour terminal users have muscle memory for.  That
  selection goes to an SSHDeck-internal buffer shared by all SSHDeck
  terminals, never to the system clipboard or the X11 PRIMARY selection, so
  whatever is highlighted in a session does not leak into other programs.
  The system clipboard is only written by an explicit Copy (Ctrl+Shift+C,
  Ctrl+Insert, or the context menu) and only read by an explicit Paste
  (Ctrl+Shift+V, Shift+Insert, or the context menu).  Ctrl+C itself must
  reach the remote program, which is why it is not Copy here.
* **Copy follows lines, not rows.**  Rows the remote output soft-wrapped at
  the margin are joined back into one line (see :func:`sshdeck.screen.join_rows`),
  so a long ``authorized_keys`` entry copied out of ``vi`` pastes as one line.
* **Redraw is coalesced.**  Output arrives in small bursts; repainting per
  chunk makes a busy screen crawl. Repaints are scheduled on the Tk loop and
  collapsed, so a flood costs one redraw per frame rather than one per read.
"""

from __future__ import annotations

import sys
import time
import tkinter as tk
import tkinter.font as tkfont
from typing import Callable, Optional

from .ansi import DEFAULT_BG, DEFAULT_FG, Style
from .screen import Screen, join_rows

if sys.platform == "win32":
    MONO_FAMILY = "Consolas"          # ships with every Windows since Vista
elif sys.platform == "darwin":
    MONO_FAMILY = "Menlo"
else:
    MONO_FAMILY = "DejaVu Sans Mono"
#: Point sizes behind the Small / Medium / Large text-size preference.
FONT_SIZES = {"small": 9, "medium": 11, "large": 14}
DEFAULT_FONT = (MONO_FAMILY, FONT_SIZES["medium"])
#: Inner padding of the text area, in pixels (part of the fit arithmetic).
PAD_X = 6
PAD_Y = 4
MIN_ROWS = 2
MIN_COLS = 10


def terminal_font(size_name: str = "medium"):
    """The terminal font tuple for a Small/Medium/Large preset name."""
    return (MONO_FAMILY, FONT_SIZES.get(size_name, FONT_SIZES["medium"]))


def compute_grid(width: int, height: int, char_w: int, line_h: int,
                 pad_x: int = PAD_X, pad_y: int = PAD_Y, border: int = 0):
    """How many whole character cells fit in a *width* x *height* widget.

    Returns ``(rows, cols)`` or ``None`` while the widget is not laid out.
    Everything that eats into the drawable area is subtracted -- the inner
    padding on both sides and the border/highlight ring on both sides --
    because over-counting by even one row is what pushed the bottom line of
    ``vi``/``less``/``top`` out of view and forced a scroll to see it.
    """
    if width <= 1 or height <= 1:
        return None
    char_w = max(1, int(char_w))
    line_h = max(1, int(line_h))
    inner_w = width - 2 * (pad_x + border)
    inner_h = height - 2 * (pad_y + border)
    cols = max(MIN_COLS, inner_w // char_w)
    rows = max(MIN_ROWS, inner_h // line_h)
    return int(rows), int(cols)
CURSOR_TAG = "term_cursor"
#: Longest a selection may hold back a repaint before output wins.
MAX_DEFER_SECONDS = 5.0
REDRAW_MS = 16                     # ~60fps ceiling on repaints


class SelectionBuffer:
    """SSHDeck's own copy-on-select buffer, shared by every terminal view.

    Kept apart from the system clipboard on purpose: highlighting text in a
    session should not hand it to every other program on the desktop.
    """

    text: str = ""

    @classmethod
    def set(cls, text: str) -> None:
        cls.text = text or ""

    @classmethod
    def get(cls) -> str:
        return cls.text

    @classmethod
    def clear(cls) -> None:
        cls.text = ""


def single_line(text: str) -> str:
    """*text* with its line breaks removed, for "Copy as single line".

    Whitespace around each break goes too, so a key or token that some
    program hard-broke across lines (with indentation or trailing blanks)
    comes back in one piece.  Spaces inside a line are left alone.
    """
    parts = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(parts) == 1:
        return text
    out = [parts[0].rstrip()]
    out += [p.strip() for p in parts[1:-1]]
    out.append(parts[-1].lstrip())
    return "".join(out)


def paste_payload(data: str) -> str:
    """Clipboard text as the bytes a terminal sends for it.

    Line ends become CR, as xterm does: Enter is CR on the wire, and a
    Windows clipboard's CR LF must not arrive as two line breaks.
    """
    return data.replace("\r\n", "\r").replace("\n", "\r")


class TerminalView(tk.Frame):
    """A read-mostly terminal display bound to one :class:`Screen`."""

    def __init__(self, master, *, rows: int = 24, cols: int = 80,
                 font=DEFAULT_FONT,
                 on_input: Optional[Callable[[str], None]] = None,
                 on_title: Optional[Callable[[str], None]] = None,
                 on_activity: Optional[Callable[[], None]] = None,
                 on_resize: Optional[Callable[[int, int], None]] = None, **kw):
        super().__init__(master, **kw)
        self.screen = Screen(rows=rows, cols=cols)
        self._on_input = on_input
        self._on_title = on_title
        self._on_activity = on_activity
        self._on_resize = on_resize
        self._fit_job = None
        self._last_grid = (rows, cols)
        self._redraw_pending = False   # output arrived while text was selected
        self._defer_started = 0.0      # when the current deferral began
        self._tags: set = set()
        self._redraw_job = None
        self._last_title = ""
        self._history_lines = 0        # scrollback lines drawn above the grid
        self._drawn_wrapped: list = []  # soft-wrap flag per drawn line
        # Follow output (keep the live grid in view) unless the user has
        # deliberately scrolled back into history. Guessing this from the
        # scroll position after the fact was unreliable: a resize or font
        # change moves the position, after which the view stopped following
        # and the bottom of vi/less/top was off screen until scrolled to.
        self.follow = True

        self._font = tkfont.Font(font=font)
        self.text = tk.Text(self, wrap="none", font=self._font, relief="flat",
                            background=DEFAULT_BG, foreground=DEFAULT_FG,
                            insertbackground=DEFAULT_FG, borderwidth=0,
                            highlightthickness=0, padx=PAD_X, pady=PAD_Y,
                            spacing1=0, spacing2=0, spacing3=0,
                            state="disabled", cursor="xterm",
                            selectbackground="#3465a4", selectforeground="#ffffff",
                            # Do not offer the selection as the X11 PRIMARY
                            # selection: copy-on-select stays inside SSHDeck.
                            exportselection=False)
        self.scroll = tk.Scrollbar(self, orient="vertical",
                                   command=self._scrollbar)
        self.text.configure(yscrollcommand=self.scroll.set)
        self.scroll.pack(side="right", fill="y")
        self.text.pack(side="left", fill="both", expand=True)

        self.text.bind("<Key>", self._on_key)
        self.text.bind("<<Selection>>", self._copy_selection)
        # Button-3 on X11 / Button-2 on some setups: paste into the shell.
        self.text.bind("<Button-3>", self._paste)
        self.text.bind("<Button-2>", self._paste)
        # Plain right-click pastes, so the menu (Copy to the system
        # clipboard, Copy as single line, Paste from the system clipboard)
        # sits on Shift/Ctrl + right-click and the keyboard menu keys.
        for seq in ("<Shift-Button-3>", "<Control-Button-3>",
                    "<Shift-Button-2>", "<Control-Button-2>"):
            self.text.bind(seq, self._context_menu)
        self._menu: Optional[tk.Menu] = None
        self.text.bind("<Button-1>", lambda e: self.text.focus_set(), add="+")
        # Without this the grid stays at its initial 80x24 no matter how big
        # the window gets, so a maximised window shows a narrow column of text
        # and full-screen programs wrap in the wrong place.
        self.text.bind("<Configure>", self._on_configure)
        # Wheel scrolling: Windows/macOS send <MouseWheel>, X11 Button-4/5.
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.text.bind(seq, self._after_user_scroll, add="+")

    # -- output ------------------------------------------------------------ #
    def feed(self, data: str) -> None:
        """Push shell output into the buffer and schedule a repaint."""
        self.screen.feed(data)
        if self._on_title and self.screen.title != self._last_title:
            self._last_title = self.screen.title
            try:
                self._on_title(self.screen.title)
            except Exception:
                pass
        if self._on_activity:
            try:
                self._on_activity()
            except Exception:
                pass
        self._schedule_redraw()

    def clear(self) -> None:
        self.screen = Screen(rows=self.screen.rows, cols=self.screen.cols)
        self._schedule_redraw()

    def _schedule_redraw(self) -> None:
        if self._redraw_job is not None:
            return
        try:
            self._redraw_job = self.after(REDRAW_MS, self._redraw)
        except Exception:
            self._redraw_job = None

    def _tag_for(self, style: Style) -> str:
        name = style.key()
        if name not in self._tags:
            fg, bg = style.resolved()
            cfg = {"foreground": fg, "background": bg}
            if style.underline:
                cfg["underline"] = True
            if style.strike:
                cfg["overstrike"] = True
            self.text.tag_configure(name, **cfg)
            self._tags.add(name)
            # Tk gives a newly created tag higher priority than existing ones,
            # and every cell carries a colour tag with a background -- so
            # without this the ANSI tags paint over the selection and a drag
            # highlights nothing visible, even though the text really is
            # selected and does reach the clipboard.
            try:
                self.text.tag_raise("sel")
            except tk.TclError:
                pass
        return name

    def has_selection(self) -> bool:
        try:
            return bool(self.text.tag_ranges("sel"))
        except tk.TclError:
            return False

    def _redraw(self) -> None:
        self._redraw_job = None
        widget = self.text
        # Repainting rebuilds the whole buffer, which would drop the user's
        # selection mid-drag and make copy-on-select unusable on a chatty
        # terminal. Hold the repaint until the selection is released; the
        # screen buffer keeps accumulating either way, so nothing is lost.
        if self.has_selection() and not self._defer_expired():
            if not self._redraw_pending:
                self._defer_started = time.monotonic()
            self._redraw_pending = True
            try:
                self.after(250, self._redraw_if_free)
            except tk.TclError:
                pass
            return
        self._redraw_pending = False
        try:
            rows = self.render_rows()
            self._drawn_wrapped = self.render_wrapped()
            history = len(rows) - self.screen.rows
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            for index, row in enumerate(rows):
                # Coalesce equal-styled runs; one insert per run, not per cell.
                start = 0
                while start < len(row):
                    style = row[start][1]
                    end = start + 1
                    while end < len(row) and row[end][1] == style:
                        end += 1
                    chunk = "".join(ch for ch, _ in row[start:end])
                    if chunk.strip() or style.bg is not None:
                        widget.insert("end", chunk, self._tag_for(style))
                    else:
                        widget.insert("end", chunk)
                    start = end
                # No newline after the last row: Tk already ends the buffer
                # with one, and an extra one is a blank line under the grid
                # that "see(end)" scrolls into view -- pushing the top row
                # off and hiding the bottom of every full-screen program.
                if index < len(rows) - 1:
                    widget.insert("end", "\n")
            self._history_lines = history
            self._draw_cursor(widget)
            widget.configure(state="disabled")
            if self.follow or self.screen.in_alt_screen:
                self._pin_to_grid(widget, history)
        except tk.TclError:
            pass       # widget went away mid-redraw (tab closed)

    def render_rows(self):
        """The rows the widget shows: history + grid, or just the grid.

        The alternate screen (vi, less, top) has no history by definition, so
        none is drawn above it; otherwise main-buffer scrollback sat above the
        program's grid and the view could land part-way through it.
        """
        if self.screen.in_alt_screen:
            return self.screen.display_rows()
        return self.screen.all_rows()

    def render_wrapped(self):
        """Soft-wrap flags matching :meth:`render_rows`, line for line."""
        if self.screen.in_alt_screen:
            return self.screen.display_wrapped()
        return self.screen.all_wrapped()

    def _pin_to_grid(self, widget, history: int) -> None:
        """Scroll so the grid's first row is the widget's first visible line.

        The grid is sized to the visible area, so with its top row at the top
        every row -- including the last one, where vi's command line and
        less's prompt live -- is on screen without scrolling.
        """
        widget.yview(f"{history + 1}.0")

    def _scrollbar(self, *args) -> None:
        self.text.yview(*args)
        self._after_user_scroll()

    def _after_user_scroll(self, _event=None) -> None:
        """Stop following while history is being read; resume at the bottom."""
        def check():
            try:
                self.follow = self.text.yview()[1] >= 0.999
            except tk.TclError:
                pass
        try:
            self.after_idle(check)
        except tk.TclError:
            pass

    def scroll_to_live(self) -> None:
        """Jump back to the live grid and follow output again."""
        self.follow = True
        try:
            self._pin_to_grid(self.text, self._history_lines)
        except tk.TclError:
            pass

    def set_font(self, font) -> None:
        """Change the terminal font, then refit the grid and the remote pty."""
        try:
            self._font.configure(**tkfont.Font(font=font).actual())
            self.text.configure(font=self._font)
        except tk.TclError:
            return
        self._last_grid = None           # force a refit even at equal size
        try:
            self.after_idle(self.fit)
        except tk.TclError:
            pass

    # -- input -------------------------------------------------------------- #
    def _clear_selection(self) -> None:
        """Drop any selection and let held-back output paint.

        Sending input means the user has finished with what they highlighted;
        holding the screen frozen after that makes the terminal look dead --
        the pasted command goes to the shell but nothing appears until
        something else happens to clear the selection.
        """
        try:
            if self.text.tag_ranges("sel"):
                self.text.tag_remove("sel", "1.0", "end")
        except tk.TclError:
            return
        if self._redraw_pending:
            self._schedule_redraw()

    #: Explicit clipboard shortcuts, checked before keys go to the shell.
    #: Ctrl+Shift+C/V rather than Ctrl+C/V: those belong to the remote side.
    @staticmethod
    def _shortcut(event) -> Optional[str]:
        keysym, state = event.keysym, event.state
        ctrl, shift = bool(state & 0x4), bool(state & 0x1)
        if ctrl and shift and keysym in ("C", "c"):
            return "copy"
        if ctrl and shift and keysym in ("V", "v"):
            return "paste"
        if keysym in ("Insert", "KP_Insert"):
            if ctrl and not shift:
                return "copy"
            if shift and not ctrl:
                return "paste"
        if keysym in ("Menu", "App") or (shift and keysym == "F10"):
            return "menu"
        return None

    def _on_key(self, event) -> str:
        action = self._shortcut(event)
        if action == "copy":
            self.copy_to_clipboard()
            return "break"
        if action == "paste":
            self.paste_clipboard()
            return "break"
        if action == "menu":
            self._context_menu(None)
            return "break"
        if self._on_input is None:
            return "break"
        data = self._encode(event)
        if data:
            self._clear_selection()
            if not self.follow:
                self.scroll_to_live()
            try:
                self._on_input(data)
            except Exception:
                pass
        return "break"          # the shell echoes; never insert locally

    @staticmethod
    def _encode(event) -> str:
        """Translate a Tk key event into the bytes a shell expects."""
        keysym, ch, state = event.keysym, event.char, event.state
        ctrl = bool(state & 0x4)
        simple = {
            "Return": "\r", "KP_Enter": "\r", "Tab": "\t", "BackSpace": "\x7f",
            "Escape": "\x1b", "Delete": "\x1b[3~", "Up": "\x1b[A",
            "Down": "\x1b[B", "Right": "\x1b[C", "Left": "\x1b[D",
            "Home": "\x1b[H", "End": "\x1b[F", "Prior": "\x1b[5~",
            "Next": "\x1b[6~", "Insert": "\x1b[2~",
        }
        if keysym in simple:
            return simple[keysym]
        if keysym.startswith("F") and keysym[1:].isdigit():
            n = int(keysym[1:])
            if 1 <= n <= 4:
                return "\x1bO" + "PQRS"[n - 1]
            codes = {5: "15", 6: "17", 7: "18", 8: "19", 9: "20",
                     10: "21", 11: "23", 12: "24"}
            if n in codes:
                return f"\x1b[{codes[n]}~"
            return ""
        if ctrl and len(keysym) == 1 and keysym.isalpha():
            return chr(ord(keysym.upper()) - 64)      # Ctrl-A..Ctrl-Z
        if ch:
            return ch
        return ""

    # -- clipboard ---------------------------------------------------------- #
    def _draw_cursor(self, widget) -> None:
        """Mark where the shell's cursor is, as a reverse-video block.

        The Text widget's own insertion caret is useless here: the widget is
        read-only and its caret has no relationship to the remote cursor. So
        walking back through a command line to edit it gave no indication of
        where you were. This paints the cell the shell says it is on.
        """
        try:
            widget.tag_remove(CURSOR_TAG, "1.0", "end")
        except tk.TclError:
            return
        screen = self.screen
        if not screen.cursor_visible:
            return
        # Scrollback is rendered above the grid, so the cursor's screen row is
        # offset by however many lines of history precede it.
        line = getattr(self, "_history_lines", 0) + screen.row + 1
        col = min(screen.col, max(0, screen.cols - 1))
        start = f"{line}.{col}"
        try:
            if not widget.tag_ranges(CURSOR_TAG):
                fg, bg = self.screen.style.resolved()
                widget.tag_configure(CURSOR_TAG, background=DEFAULT_FG,
                                     foreground=DEFAULT_BG)
            widget.tag_add(CURSOR_TAG, start, f"{line}.{col + 1}")
            widget.tag_raise(CURSOR_TAG)
            # Keep sel above the cursor: a highlight the user made should not
            # be interrupted by a block they did not.
            widget.tag_raise("sel")
        except tk.TclError:
            pass

    def _defer_expired(self) -> bool:
        """True once output has been held back for too long.

        A selection left sitting must not freeze the screen forever: after
        this the repaint wins and the selection is lost, which is far less
        confusing than a terminal that has stopped responding.
        """
        return (self._redraw_pending
                and time.monotonic() - self._defer_started > MAX_DEFER_SECONDS)

    def _redraw_if_free(self) -> None:
        """Repaint once the user has let go of their selection."""
        if self.has_selection() and not self._defer_expired():
            try:
                self.after(250, self._redraw_if_free)
            except tk.TclError:
                pass
            return
        if self._redraw_pending:
            self._redraw()

    def selected_text(self) -> str:
        """The selection as text, soft-wrapped rows joined into one line.

        Read from what is drawn (the widget), with the wrap flags captured at
        the same repaint, so output that arrived while the selection was held
        cannot shift the rows under it.
        """
        try:
            first = self.text.index("sel.first")
            last = self.text.index("sel.last")
        except tk.TclError:
            return ""
        l1, c1 = (int(x) for x in first.split("."))
        l2, c2 = (int(x) for x in last.split("."))
        pieces = []
        for line in range(l1, l2 + 1):
            start = f"{line}.{c1}" if line == l1 else f"{line}.0"
            end = f"{line}.{c2}" if line == l2 else f"{line}.end"
            pieces.append(self.text.get(start, end))
        flags = [bool(self._drawn_wrapped[line - 1])
                 if 0 <= line - 1 < len(self._drawn_wrapped) else False
                 for line in range(l1, l2 + 1)]
        return join_rows(pieces, flags)

    def _copy_selection(self, _event=None) -> None:
        """Copy on select into SSHDeck's own buffer (not the system one)."""
        selected = self.selected_text()
        if selected:
            SelectionBuffer.set(selected)

    def _set_clipboard(self, text: str) -> bool:
        if not text:
            return False
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
        except tk.TclError:
            return False
        return True

    def copy_to_clipboard(self, single: bool = False) -> bool:
        """Explicit Copy: the selection to the system clipboard.

        With nothing selected, the last SSHDeck selection is used, so the
        menu still works after output repainted the highlight away.
        """
        text = self.selected_text() or SelectionBuffer.get()
        if single:
            text = single_line(text)
        return self._set_clipboard(text)

    def copy_single_line(self) -> bool:
        return self.copy_to_clipboard(single=True)

    def _send_paste(self, data: str) -> None:
        if not data or self._on_input is None:
            return
        self._clear_selection()
        try:
            self._on_input(paste_payload(data))
        except Exception:
            pass

    def _paste(self, _event=None) -> str:
        """Right/middle-click: paste SSHDeck's own selection buffer.

        Falls back to the system clipboard only while nothing has been
        selected in SSHDeck yet, so a first right-click still pastes what was
        copied elsewhere.
        """
        data = SelectionBuffer.get()
        if not data:
            data = self._clipboard_text()
        self._send_paste(data)
        return "break"

    def paste_clipboard(self) -> None:
        """Explicit Paste: the system clipboard into the shell."""
        self._send_paste(self._clipboard_text())

    def _clipboard_text(self) -> str:
        try:
            return self.clipboard_get()
        except tk.TclError:
            return ""

    def context_menu(self) -> tk.Menu:
        """The terminal's menu, built once, entries enabled to suit."""
        if self._menu is None:
            menu = tk.Menu(self, tearoff=0)
            menu.add_command(label="Copy to system clipboard",
                             accelerator="Ctrl+Shift+C",
                             command=self.copy_to_clipboard)
            menu.add_command(label="Copy as single line",
                             command=self.copy_single_line)
            menu.add_separator()
            menu.add_command(label="Paste from system clipboard",
                             accelerator="Ctrl+Shift+V",
                             command=self.paste_clipboard)
            menu.add_command(label="Paste SSHDeck selection",
                             accelerator="Right-click",
                             command=self._paste)
            self._menu = menu
        has_text = bool(self.selected_text() or SelectionBuffer.get())
        state = "normal" if has_text else "disabled"
        self._menu.entryconfigure(0, state=state)
        self._menu.entryconfigure(1, state=state)
        self._menu.entryconfigure(
            4, state="normal" if SelectionBuffer.get() else "disabled")
        return self._menu

    def _context_menu(self, event=None) -> str:
        """Shift/Ctrl + right-click, or the Menu key: pop the menu up."""
        menu = None
        try:
            menu = self.context_menu()
            if event is not None:
                x, y = event.x_root, event.y_root
            else:
                x = self.text.winfo_rootx() + 20
                y = self.text.winfo_rooty() + 20
            menu.tk_popup(x, y)
        except tk.TclError:
            pass
        finally:
            try:
                if menu is not None:
                    menu.grab_release()
            except tk.TclError:
                pass
        return "break"

    # -- geometry ----------------------------------------------------------- #
    def _on_configure(self, _event=None) -> None:
        """Refit after a resize, coalesced.

        A drag fires <Configure> continuously; refitting on each one would
        rebuild the grid dozens of times a second and renegotiate the remote
        pty just as often.
        """
        if self._fit_job is not None:
            try:
                self.after_cancel(self._fit_job)
            except Exception:
                pass
        try:
            self._fit_job = self.after(120, self.fit)
        except Exception:
            self._fit_job = None

    def grid_size(self):
        """The character grid the widget can currently show, as (rows, cols)."""
        fnt = self._font
        return compute_grid(self.text.winfo_width(), self.text.winfo_height(),
                            fnt.measure("M"), fnt.metrics("linespace"),
                            PAD_X, PAD_Y, self._border())

    def _border(self) -> int:
        try:
            return (int(float(self.text.cget("borderwidth")))
                    + int(float(self.text.cget("highlightthickness"))))
        except (tk.TclError, ValueError):
            return 0

    def _absorb_slack(self, rows: int) -> None:
        """Pad away the part-line left under the grid.

        The area is rarely an exact multiple of the line height. Tk keeps the
        last line at the bottom edge, so the leftover pixels showed up as a
        sliver of history above the grid's first row. Growing the vertical
        padding by the slack makes the grid fill the area exactly.
        """
        try:
            line_h = max(1, self._font.metrics("linespace"))
            inner = self.text.winfo_height() - 2 * (PAD_Y + self._border())
            slack = max(0, inner - rows * line_h)
            pady = PAD_Y + slack // 2
            if int(float(self.text.cget("pady"))) != pady:
                self.text.configure(pady=pady)
        except (tk.TclError, ValueError):
            pass

    def fit(self) -> None:
        """Match the buffer, and the remote pty, to the visible area."""
        self._fit_job = None
        try:
            size = self.grid_size()
            if size is None:
                return
            self._absorb_slack(size[0])
            if size == self._last_grid:
                return
            rows, cols = size
            self._last_grid = size
            self.screen.resize(rows, cols)
            if self._on_resize is not None:
                # The remote needs telling too, or it keeps formatting for the
                # old width and `top`/`vi` draw to the wrong edge.
                self._on_resize(rows, cols)
            self._schedule_redraw()
        except Exception:
            pass
