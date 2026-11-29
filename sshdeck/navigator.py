r"""The navigator: session tree on the left, terminal tabs on the right.

This is the layout the app opens into -- the SecureCRT arrangement, where the
saved sessions are always in view and each connection is a tab beside them
rather than a separate window or a mode you switch into.

Two pieces carry the interaction:

* :class:`SessionTree` -- a filterable tree of saved sessions.  Double-click
  connects, which is the gesture people already have; single-click only
  selects, so browsing the list never opens connections by accident.
* :class:`TabStrip` -- one tab per open terminal, each showing a colour-coded
  state dot, a live ``user@host: cwd`` label taken from the shell's own title
  sequence, and a close button.  Tabs that produce output while in the
  background are marked, so a build finishing on another tab is noticeable
  without watching it.

The widgets own no connection logic: they raise callbacks and let the app
decide.  That keeps them testable and keeps connection handling in one place.
"""

from __future__ import annotations

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk
from typing import Callable, Dict, List, Optional

#: Compact metrics for the docked session tree.
ROW_HEIGHT = 19
INDENT = 14

# --- tab states ------------------------------------------------------------ #
CONNECTING = "connecting"
CONNECTED = "connected"
ACTIVITY = "activity"
DISCONNECTED = "disconnected"
FAILED = "failed"

#: Colour-coded indicators. The glyph carries the meaning for anyone who
#: cannot distinguish the colours; the colour makes it readable at a glance.
STATE_STYLE: Dict[str, Dict[str, str]] = {
    CONNECTING:   {"glyph": "◌", "colour": "#e9ad0c", "label": "Connecting"},
    CONNECTED:    {"glyph": "●", "colour": "#26a269", "label": "Connected"},
    ACTIVITY:     {"glyph": "◆", "colour": "#2a7bde", "label": "New output"},
    DISCONNECTED: {"glyph": "○", "colour": "#8d8d8d", "label": "Disconnected"},
    FAILED:       {"glyph": "▲", "colour": "#c01c28", "label": "Failed"},
}


#: Tab chrome. A raised/sunken border is nearly invisible on a dark theme, so
#: the active tab is distinguished by fill and text colour as well, and carries
#: an accent underline -- three cues, not one.
TAB_ACTIVE_BG = "#2a3550"
TAB_ACTIVE_FG = "#ffffff"
TAB_ACTIVE_ACCENT = "#5b86f7"
TAB_IDLE_BG = "#1b1d22"
TAB_IDLE_FG = "#9aa0a6"


def state_style(state: str) -> Dict[str, str]:
    return STATE_STYLE.get(state, STATE_STYLE[DISCONNECTED])


class SessionTree(tk.Frame):
    """Filterable tree of saved sessions; double-click to connect."""

    def __init__(self, master, *,
                 on_connect: Optional[Callable[[str], None]] = None,
                 on_select: Optional[Callable[[str], None]] = None,
                 on_properties: Optional[Callable[[str], None]] = None,
                 on_reorder: Optional[Callable[[List[str]], None]] = None,
                 on_duplicate: Optional[Callable[[str], None]] = None,
                 on_delete: Optional[Callable[[str], None]] = None, **kw):
        super().__init__(master, **kw)
        self._on_connect = on_connect
        self._on_select = on_select
        self._on_properties = on_properties
        self._on_reorder = on_reorder
        self._on_duplicate = on_duplicate
        self._on_delete = on_delete
        self._sessions: List[object] = []
        self._drag: Optional[Dict] = None

        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self.refresh())
        self.filter_entry = ttk.Entry(self, textvariable=self.filter_var)
        self.filter_entry.pack(fill="x", padx=4, pady=(3, 2))

        # A session list is scanned, not read: a compact row height and a
        # smaller face fit far more hosts on screen, which is the whole point
        # of having the tree permanently docked.
        # ttk resolves a style's layout from the trailing component, so the
        # name must END with the widget class or the layout is not found.
        self._style_name = f"Compact{id(self)}.Treeview"
        try:
            style = ttk.Style(self)
            base = tkfont.nametofont("TkDefaultFont").copy()
            base.configure(size=max(7, base.cget("size") - 1))
            self._tree_font = base
            style.configure(self._style_name, font=base, rowheight=ROW_HEIGHT,
                            indent=INDENT)
            tree_kw = {"style": self._style_name}
        except Exception:
            tree_kw = {}
        self.tree = ttk.Treeview(self, show="tree", selectmode="browse",
                                 **tree_kw)
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True, padx=(4, 0),
                       pady=(0, 3))

        self.tree.bind("<Double-1>", self._double_click)
        self.tree.bind("<Return>", self._double_click)
        self.tree.bind("<<TreeviewSelect>>", self._selected)
        self.tree.bind("<Button-3>", self._context)
        # Reordering: drag a session with the left button, or Alt+Up/Down
        # (Alt rather than Ctrl, which Treeview already uses for focus moves).
        self.tree.bind("<ButtonPress-1>", self._drag_start, add="+")
        self.tree.bind("<B1-Motion>", self._drag_motion, add="+")
        self.tree.bind("<ButtonRelease-1>", self._drag_end, add="+")
        self.tree.bind("<Alt-Up>", lambda _e: self._move_selected(-1))
        self.tree.bind("<Alt-Down>", lambda _e: self._move_selected(1))

    # -- data ------------------------------------------------------------- #
    def set_sessions(self, sessions: List[object]) -> None:
        """Replace the list, keeping the current selection when it survives."""
        keep = self.selected_name()
        self._sessions = list(sessions)
        self.refresh()
        if keep:
            self.select(keep)

    def select(self, name: str) -> bool:
        """Select and reveal *name*; False when it is not shown."""
        try:
            if not self.tree.exists(name):
                return False
            self.tree.selection_set(name)
            self.tree.focus(name)
            self.tree.see(name)
            return True
        except tk.TclError:
            return False

    def names(self) -> List[str]:
        """Session names in display (= saved) order, ignoring the filter."""
        return [getattr(s, "name", "") for s in self._sessions]

    def set_font_scale(self, scale: float) -> None:
        """Follow the Small/Medium/Large preference (tree face + row height)."""
        try:
            base = tkfont.nametofont("TkDefaultFont")
            size = abs(int(base.cget("size"))) or 10
            self._tree_font.configure(size=max(7, int(round((size - 1) * scale))))
            ttk.Style(self).configure(
                self._style_name,
                rowheight=max(ROW_HEIGHT,
                              self._tree_font.metrics("linespace") + 4))
        except Exception:
            pass

    def refresh(self) -> None:
        needle = self.filter_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        root = self.tree.insert("", "end", iid="__root__", text="Sessions",
                                open=True)
        folders: Dict[str, str] = {}
        for session in self._sessions:
            name = getattr(session, "name", "")
            host = getattr(session, "host", "")
            if needle and needle not in name.lower() and needle not in host.lower():
                continue
            folder = getattr(session, "folder", "") or ""
            parent = root
            if folder:
                if folder not in folders:
                    folders[folder] = self.tree.insert(
                        root, "end", text=folder, open=True)
                parent = folders[folder]
            self.tree.insert(parent, "end", iid=name, text=name)

    def selected_name(self) -> Optional[str]:
        sel = self.tree.selection()
        if not sel or sel[0] in ("__root__",):
            return None
        name = sel[0]
        return None if self.tree.get_children(name) else name

    # -- events ----------------------------------------------------------- #
    def _double_click(self, _event=None) -> str:
        name = self.selected_name()
        if name and self._on_connect:
            self._on_connect(name)
        return "break"

    def _selected(self, _event=None) -> None:
        name = self.selected_name()
        if name and self._on_select:
            self._on_select(name)

    def _context(self, event) -> str:
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
        name = self.selected_name()
        if not name:
            return "break"
        menu = tk.Menu(self, tearoff=0)
        if self._on_connect:
            menu.add_command(label="Connect",
                             command=lambda: self._on_connect(name))
        if self._on_properties:
            menu.add_command(label="Properties…",
                             command=lambda: self._on_properties(name))
        if self._on_duplicate:
            menu.add_command(label="Duplicate",
                             command=lambda: self._on_duplicate(name))
        if self._on_reorder:
            order = self.names()
            idx = order.index(name) if name in order else -1
            menu.add_separator()
            menu.add_command(label="Move up", accelerator="Alt+Up",
                             state="normal" if idx > 0 else "disabled",
                             command=lambda: self.move(name, -1))
            menu.add_command(label="Move down", accelerator="Alt+Down",
                             state=("normal" if 0 <= idx < len(order) - 1
                                    else "disabled"),
                             command=lambda: self.move(name, 1))
        if self._on_delete:
            menu.add_separator()
            menu.add_command(label="Delete…",
                             command=lambda: self._on_delete(name))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"


    # -- reordering --------------------------------------------------------- #
    @staticmethod
    def moved(order: List[str], name: str, delta: int) -> List[str]:
        """*order* with *name* shifted by *delta* places (clamped)."""
        order = list(order)
        if name not in order:
            return order
        i = order.index(name)
        j = max(0, min(len(order) - 1, i + delta))
        order.insert(j, order.pop(i))
        return order

    @staticmethod
    def dropped(order: List[str], name: str, target: str,
                after: bool) -> List[str]:
        """*order* with *name* placed before (or *after*) *target*."""
        order = list(order)
        if name not in order or target not in order or name == target:
            return order
        order.remove(name)
        j = order.index(target) + (1 if after else 0)
        order.insert(j, name)
        return order

    def move(self, name: str, delta: int) -> None:
        order = self.names()
        new = self.moved(order, name, delta)
        if new != order:
            self._apply_order(new, name)

    def _move_selected(self, delta: int) -> str:
        name = self.selected_name()
        if name:
            self.move(name, delta)
        return "break"

    def _apply_order(self, new: List[str], keep: Optional[str]) -> None:
        """Show *new* immediately, then let the owner persist it."""
        by_name = {getattr(s, "name", ""): s for s in self._sessions}
        self._sessions = [by_name[n] for n in new if n in by_name]
        self.refresh()
        if keep:
            self.select(keep)
        if self._on_reorder:
            self._on_reorder(list(new))

    def _drag_start(self, event) -> None:
        row = self.tree.identify_row(event.y)
        self._drag = None
        if row and row != "__root__" and not self.tree.get_children(row):
            self._drag = {"name": row, "y": event.y, "active": False}

    def _drag_motion(self, event) -> None:
        drag = self._drag
        if not drag or not self._on_reorder:
            return
        if not drag["active"] and abs(event.y - drag["y"]) < 6:
            return                       # a click, not a drag (yet)
        if self.filter_var.get().strip():
            return                       # a filtered view has no stable order
        drag["active"] = True
        self.tree.configure(cursor="sb_v_double_arrow")
        target = self.tree.identify_row(event.y)
        if target and target != "__root__":
            self.tree.selection_set(drag["name"])

    def _drag_end(self, event) -> None:
        drag, self._drag = self._drag, None
        try:
            self.tree.configure(cursor="")
        except tk.TclError:
            pass
        if not drag or not drag["active"]:
            return
        target = self.tree.identify_row(event.y)
        order = self.names()
        if not target or target == "__root__":
            # Dropped below the last row (or above the first): send it there.
            new = list(order)
            new.remove(drag["name"])
            if event.y <= 0:
                new.insert(0, drag["name"])
            else:
                new.append(drag["name"])
        else:
            bbox = self.tree.bbox(target)
            after = bool(bbox) and event.y > bbox[1] + bbox[3] / 2
            new = self.dropped(order, drag["name"], target, after)
        if new != order:
            self._apply_order(new, drag["name"])


class TabStrip(tk.Frame):
    """One row of terminal tabs with colour-coded state indicators."""

    def __init__(self, master, *,
                 on_select: Optional[Callable[[str], None]] = None,
                 on_close: Optional[Callable[[str], None]] = None, **kw):
        super().__init__(master, **kw)
        self._on_select = on_select
        self._on_close = on_close
        self._tabs: Dict[str, Dict] = {}
        self._order: List[str] = []
        self.active: Optional[str] = None

    # -- api --------------------------------------------------------------- #
    def add(self, tab_id: str, label: str, state: str = CONNECTING) -> None:
        if tab_id in self._tabs:
            return
        holder = tk.Frame(self, bd=0, background=TAB_IDLE_BG)
        body = tk.Frame(holder, bd=0, background=TAB_IDLE_BG)
        body.pack(side="top", fill="x")
        dot = tk.Label(body, text=state_style(state)["glyph"],
                       fg=state_style(state)["colour"], background=TAB_IDLE_BG)
        title = tk.Label(body, text=self._elide(label), fg=TAB_IDLE_FG,
                         background=TAB_IDLE_BG)
        close = tk.Label(body, text="✕", cursor="hand2", fg=TAB_IDLE_FG,
                         background=TAB_IDLE_BG)
        dot.pack(side="left", padx=(8, 3))
        title.pack(side="left", padx=(0, 6))
        close.pack(side="left", padx=(0, 8))
        # A 2px accent strip under the active tab, the way a browser marks one.
        accent = tk.Frame(holder, height=2, background=TAB_IDLE_BG)
        accent.pack(side="bottom", fill="x")
        holder.pack(side="left", padx=(0, 2))

        for widget in (holder, body, dot, title):
            widget.bind("<Button-1>", lambda _e, i=tab_id: self.select(i))
        close.bind("<Button-1>", lambda _e, i=tab_id: self._close(i))

        self._tabs[tab_id] = {"frame": holder, "body": body, "dot": dot,
                              "title": title, "close": close, "accent": accent,
                              "state": state, "label": label}
        self._order.append(tab_id)
        if self.active is None:
            self.select(tab_id)

    def remove(self, tab_id: str) -> None:
        tab = self._tabs.pop(tab_id, None)
        if not tab:
            return
        try:
            tab["frame"].destroy()
        except tk.TclError:
            pass
        if tab_id in self._order:
            self._order.remove(tab_id)
        if self.active == tab_id:
            self.active = None
            if self._order:
                self.select(self._order[-1])

    def select(self, tab_id: str) -> None:
        if tab_id not in self._tabs:
            return
        self.active = tab_id
        # Selecting a tab clears its activity mark -- the user has now seen it.
        if self._tabs[tab_id]["state"] == ACTIVITY:
            self.set_state(tab_id, CONNECTED)
        self._restyle()
        if self._on_select:
            self._on_select(tab_id)

    def set_state(self, tab_id: str, state: str) -> None:
        tab = self._tabs.get(tab_id)
        if not tab:
            return
        tab["state"] = state
        style = state_style(state)
        try:
            tab["dot"].configure(text=style["glyph"], fg=style["colour"])
        except tk.TclError:
            pass

    def mark_activity(self, tab_id: str) -> None:
        """Flag background output.  The active tab is being watched already."""
        if tab_id == self.active:
            return
        if self._tabs.get(tab_id, {}).get("state") == CONNECTED:
            self.set_state(tab_id, ACTIVITY)

    def set_label(self, tab_id: str, label: str) -> None:
        tab = self._tabs.get(tab_id)
        if not tab:
            return
        tab["label"] = label
        try:
            tab["title"].configure(text=self._elide(label))
        except tk.TclError:
            pass

    def state_of(self, tab_id: str) -> Optional[str]:
        tab = self._tabs.get(tab_id)
        return tab["state"] if tab else None

    def label_of(self, tab_id: str) -> Optional[str]:
        tab = self._tabs.get(tab_id)
        return tab["label"] if tab else None

    def ids(self) -> List[str]:
        return list(self._order)

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _elide(label: str, limit: int = 34) -> str:
        """Keep the tail: the path end identifies a tab better than the host."""
        return label if len(label) <= limit else "…" + label[-(limit - 1):]

    def _restyle(self) -> None:
        for tab_id, tab in self._tabs.items():
            active = tab_id == self.active
            bg = TAB_ACTIVE_BG if active else TAB_IDLE_BG
            fg = TAB_ACTIVE_FG if active else TAB_IDLE_FG
            try:
                tab["frame"].configure(background=bg)
                tab["body"].configure(background=bg)
                tab["title"].configure(background=bg, fg=fg)
                tab["close"].configure(background=bg, fg=fg)
                # The state dot keeps its own colour -- it means something
                # different from "this is the tab you are looking at".
                tab["dot"].configure(background=bg)
                tab["accent"].configure(
                    background=TAB_ACTIVE_ACCENT if active else bg)
            except tk.TclError:
                pass

    def _close(self, tab_id: str) -> str:
        if self._on_close:
            self._on_close(tab_id)
        else:
            self.remove(tab_id)
        return "break"
