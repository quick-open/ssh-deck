r"""SFTP pane sorting: keys, directions, folders-first, and local listing."""

from __future__ import annotations

import os

import pytest

from sshdeck import guiconfig
from sshdeck.errors import SSHDeckError
from sshdeck.sftp import (Entry, entry_type, local_listdir, sort_entries)


def E(name, is_dir=False, size=0, mtime=0):
    return Entry(name, is_dir, size, 0, mtime)


ENTRIES = [
    E("b.txt", size=300, mtime=30),
    E("A.log", size=100, mtime=10),
    E("zeta", is_dir=True, mtime=5),
    E("c.bin", size=200, mtime=20),
    E("Alpha", is_dir=True, mtime=50),
    E("README", size=100, mtime=40),
]


def names(entries):
    return [e.name for e in entries]


def test_name_ascending_is_case_insensitive_with_folders_first():
    assert names(sort_entries(ENTRIES)) == \
        ["Alpha", "zeta", "A.log", "b.txt", "c.bin", "README"]


def test_name_descending_keeps_folders_first():
    assert names(sort_entries(ENTRIES, "name", True)) == \
        ["zeta", "Alpha", "README", "c.bin", "b.txt", "A.log"]


def test_size_ascending_breaks_ties_by_name():
    # A.log and README are both 100 bytes: name order decides.
    assert names(sort_entries(ENTRIES, "size")) == \
        ["Alpha", "zeta", "A.log", "README", "c.bin", "b.txt"]


def test_size_descending_keeps_ties_in_name_order():
    assert names(sort_entries(ENTRIES, "size", True)) == \
        ["Alpha", "zeta", "b.txt", "c.bin", "A.log", "README"]


def test_modified_both_directions():
    assert names(sort_entries(ENTRIES, "mtime")) == \
        ["zeta", "Alpha", "A.log", "c.bin", "b.txt", "README"]
    assert names(sort_entries(ENTRIES, "mtime", True)) == \
        ["Alpha", "zeta", "README", "b.txt", "c.bin", "A.log"]


def test_type_sorts_by_extension_with_extensionless_first():
    assert names(sort_entries(ENTRIES, "type")) == \
        ["Alpha", "zeta", "README", "c.bin", "A.log", "b.txt"]
    assert names(sort_entries(ENTRIES, "type", True)) == \
        ["Alpha", "zeta", "b.txt", "A.log", "c.bin", "README"]


def test_folders_can_be_mixed_in():
    out = names(sort_entries(ENTRIES, "mtime", False, dirs_first=False))
    assert out == ["zeta", "A.log", "c.bin", "b.txt", "README", "Alpha"]


def test_unknown_key_falls_back_to_name():
    assert names(sort_entries(ENTRIES, "bogus")) == names(sort_entries(ENTRIES))


def test_sort_does_not_mutate_the_input():
    before = names(ENTRIES)
    sort_entries(ENTRIES, "size", True)
    assert names(ENTRIES) == before


@pytest.mark.parametrize("entry,expected", [
    (E("x.TAR"), "tar"), (E("archive.tar.gz"), "gz"), (E(".bashrc"), ""),
    (E("Makefile"), ""), (E("pics", is_dir=True), "folder"),
])
def test_entry_type(entry, expected):
    assert entry_type(entry) == expected


def test_local_listdir_reads_sizes_and_dates(tmp_path):
    (tmp_path / "small.txt").write_bytes(b"x" * 3)
    (tmp_path / "big.bin").write_bytes(b"x" * 5000)
    (tmp_path / "sub").mkdir()
    os.utime(tmp_path / "small.txt", (1_000_000, 1_000_000))
    got = {e.name: e for e in local_listdir(str(tmp_path))}
    assert set(got) == {"small.txt", "big.bin", "sub"}
    assert got["big.bin"].size == 5000 and not got["big.bin"].is_dir
    assert got["sub"].is_dir and got["sub"].size == 0
    assert int(got["small.txt"].mtime) == 1_000_000
    assert names(sort_entries(got.values(), "size", True)) == \
        ["sub", "big.bin", "small.txt"]


def test_local_listdir_missing_dir_is_a_clean_error(tmp_path):
    with pytest.raises(SSHDeckError):
        local_listdir(str(tmp_path / "nope"))


# --------------------------------------------------------------------------- #
# Remembered preference
# --------------------------------------------------------------------------- #
@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("SSHDECK_CONFIG_DIR", str(tmp_path))
    return tmp_path


def test_sort_preference_defaults(cfg):
    pref = guiconfig.get_sftp_sort()
    assert pref["local"] == {"key": "name", "desc": False}
    assert pref["remote"] == {"key": "name", "desc": False}
    assert pref["dirs_first"] is True


def test_sort_preference_round_trips_per_pane(cfg):
    guiconfig.set_sftp_sort("remote", "size", True)
    guiconfig.set_sftp_sort("local", "mtime", False)
    guiconfig.set_sftp_sort(dirs_first=False)
    pref = guiconfig.get_sftp_sort()
    assert pref["remote"] == {"key": "size", "desc": True}
    assert pref["local"] == {"key": "mtime", "desc": False}
    assert pref["dirs_first"] is False
    # other settings untouched
    guiconfig.set_theme("dark")
    assert guiconfig.get_sftp_sort()["remote"]["key"] == "size"


def test_sort_preference_ignores_garbage(cfg):
    import json
    with open(guiconfig.config_path(), "w", encoding="utf-8") as fh:
        json.dump({"sftp_sort": {"local": {"key": "evil", "desc": "yes"},
                                 "remote": "nonsense"}}, fh)
    pref = guiconfig.get_sftp_sort()
    assert pref["local"] == {"key": "name", "desc": True}
    assert pref["remote"] == {"key": "name", "desc": False}
    guiconfig.set_sftp_sort("local", "bogus", None)
    assert guiconfig.get_sftp_sort()["local"]["key"] == "name"


def test_font_size_preference(cfg):
    assert guiconfig.get_font_size() == "medium"
    guiconfig.set_font_size("large")
    assert guiconfig.get_font_size() == "large"
    guiconfig.set_font_size("gigantic")            # ignored
    assert guiconfig.get_font_size() == "large"
    guiconfig.add_recent("x")                      # other writes keep it
    assert guiconfig.get_font_size() == "large"
