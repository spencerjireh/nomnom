"""The repo bundler: scanning, the picker's pure logic, rendering, rebuild, registering file types."""

from __future__ import annotations

import base64
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from ._target import nomnom
from .support import (
    _FEED_KW,
    NOMNOM_PATH,
    _capture_blobs,
    _sent_file,
    make_fixture,
    make_repo,
    rels,
)

# ---------- _glob_to_regex / GitignoreMatcher ----------


class TestGlobToRegex:
    @pytest.mark.parametrize(
        "pattern,path,expected",
        [
            ("*.log", "foo.log", True),
            ("*.log", "src/foo.log", True),
            ("*.log", "foo.txt", False),
            ("foo", "foo", True),
            ("foo", "bar/foo", True),
            ("foo", "foobar", False),
            ("foo?", "fooz", True),
            ("foo?", "foozz", False),
            ("foo[12]", "foo1", True),
            ("foo[12]", "foo3", False),
        ],
    )
    def test_unanchored(self, pattern, path, expected):
        regex = nomnom._glob_to_regex(pattern, anchored=False)
        assert bool(regex.match(path)) is expected

    @pytest.mark.parametrize(
        "pattern,path,expected",
        [
            ("build", "build", True),
            ("build", "src/build", False),
            ("a/b", "a/b", True),
            ("a/b", "x/a/b", False),
        ],
    )
    def test_anchored(self, pattern, path, expected):
        regex = nomnom._glob_to_regex(pattern, anchored=True)
        assert bool(regex.match(path)) is expected

    @pytest.mark.parametrize(
        "pattern,path,expected",
        [
            ("**/foo", "foo", True),
            ("**/foo", "a/foo", True),
            ("**/foo", "a/b/foo", True),
            ("a/**/b", "a/b", True),
            ("a/**/b", "a/x/b", True),
            ("a/**/b", "a/x/y/b", True),
        ],
    )
    def test_double_star(self, pattern, path, expected):
        regex = nomnom._glob_to_regex(pattern, anchored=True)
        assert bool(regex.match(path)) is expected

    def test_path_with_descendants_is_treated_as_match(self):
        # The matcher uses (?:/.*)?$ so "build" matches "build/anything"
        regex = nomnom._glob_to_regex("build", anchored=True)
        assert regex.match("build/x.txt")

    @pytest.mark.parametrize(
        "pattern,path,expected",
        [
            # `[!...]` is gitignore-style negation; translates to Python `[^...]`.
            ("foo[!12]", "foo3", True),
            ("foo[!12]", "foo1", False),
            ("foo[!12]", "foo2", False),
            ("[!a-c]", "d", True),
            ("[!a-c]", "b", False),
            # Regression: literal char-class still works after the translation.
            ("foo[12]", "foo1", True),
            ("foo[12]", "foo3", False),
        ],
    )
    def test_bracket_negation(self, pattern, path, expected):
        regex = nomnom._glob_to_regex(pattern, anchored=True)
        assert bool(regex.match(path)) is expected


class TestGitignoreMatcher:
    def test_simple_glob_unanchored(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("foo.log", is_dir=False)
        assert gi.is_ignored("src/foo.log", is_dir=False)
        assert not gi.is_ignored("foo.txt", is_dir=False)

    def test_anchored_pattern(self, tmp_path):
        (tmp_path / ".gitignore").write_text("/build\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("build", is_dir=True)
        assert not gi.is_ignored("src/build", is_dir=True)

    def test_dir_only_matches_dir_not_file(self, tmp_path):
        (tmp_path / ".gitignore").write_text("foo/\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("foo", is_dir=True)
        assert not gi.is_ignored("foo", is_dir=False)

    def test_negation(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\n!keep.log\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("debug.log", is_dir=False)
        assert not gi.is_ignored("keep.log", is_dir=False)

    def test_blank_lines_and_comments(self, tmp_path):
        (tmp_path / ".gitignore").write_text("\n# comment\n\n*.tmp\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("x.tmp", is_dir=False)
        assert not gi.is_ignored("x.txt", is_dir=False)

    def test_nested_gitignore_is_scoped_to_subtree(self, tmp_path):
        (tmp_path / ".gitignore").write_text("a.txt\n")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / ".gitignore").write_text("b.txt\n")
        gi = nomnom.load_gitignore(tmp_path)
        assert gi.is_ignored("a.txt", is_dir=False)
        assert gi.is_ignored("sub/a.txt", is_dir=False)
        assert gi.is_ignored("sub/b.txt", is_dir=False)
        assert not gi.is_ignored("b.txt", is_dir=False)

    def test_no_gitignore_means_nothing_ignored(self, tmp_path):
        gi = nomnom.load_gitignore(tmp_path)
        assert not gi.is_ignored("anything.txt", is_dir=False)
        assert not gi.is_ignored("any/dir", is_dir=True)


# ---------- is_binary ----------


class TestIsBinary:
    def test_text_file_is_not_binary(self, tmp_path):
        p = tmp_path / "t.txt"
        p.write_text("hello world\n")
        assert nomnom.is_binary(p) is False

    def test_null_byte_makes_binary(self, tmp_path):
        p = tmp_path / "b.bin"
        p.write_bytes(b"hello\x00world")
        assert nomnom.is_binary(p) is True

    def test_unreadable_treated_as_binary(self, tmp_path):
        # A path that doesn't exist returns True (treated as skip).
        assert nomnom.is_binary(tmp_path / "missing") is True


# ---------- scan_repo ----------


class TestScanRepo:
    def test_basic_layout_dirs_first_dfs(self, tmp_path):
        make_repo(
            tmp_path,
            {
                "src": {
                    "api": {"handlers.py": "x"},
                    "utils.py": "y",
                },
                "README.md": "readme",
            },
        )
        gi = nomnom.load_gitignore(tmp_path)
        items = nomnom.scan_repo(tmp_path, gi)
        assert rels(items) == [
            "src",
            "src/api",
            "src/api/handlers.py",
            "src/utils.py",
            "README.md",
        ]

    def test_junk_dirs_pruned(self, tmp_path):
        make_repo(
            tmp_path,
            {
                "src": {"main.py": "x"},
                "node_modules": {"pkg.txt": "junk"},
                "__pycache__": {"a.pyc": "junk"},
                ".git": {"HEAD": "ref"},
                ".venv": {"bin": {"activate": "junk"}},
            },
        )
        gi = nomnom.load_gitignore(tmp_path)
        items = nomnom.scan_repo(tmp_path, gi)
        paths = rels(items)
        assert "node_modules" not in paths
        assert "__pycache__" not in paths
        assert ".git" not in paths
        assert ".venv" not in paths
        assert "src/main.py" in paths

    def test_gitignore_respected(self, tmp_path):
        make_repo(
            tmp_path,
            {
                ".gitignore": "secrets/\n*.log\n",
                "secrets": {"key.txt": "shh"},
                "app.log": "noise",
                "app.py": "code",
            },
        )
        gi = nomnom.load_gitignore(tmp_path)
        paths = rels(nomnom.scan_repo(tmp_path, gi))
        assert "secrets" not in paths
        assert "secrets/key.txt" not in paths
        assert "app.log" not in paths
        assert "app.py" in paths

    def test_include_ignored_bypasses_gitignore(self, tmp_path):
        make_repo(
            tmp_path,
            {
                ".gitignore": "secrets/\n*.log\n",
                "secrets": {"key.txt": "shh"},
                "app.log": "noise",
                "app.py": "code",
            },
        )
        paths = rels(nomnom.scan_repo(tmp_path, nomnom.GitignoreMatcher([])))
        assert "secrets" in paths
        assert "secrets/key.txt" in paths
        assert "app.log" in paths
        assert "app.py" in paths

    def test_binary_files_skipped(self, tmp_path):
        make_repo(
            tmp_path,
            {
                "code.py": "print('hi')",
                "blob.bin": b"\x00\x01\x02\x03",
            },
        )
        gi = nomnom.load_gitignore(tmp_path)
        paths = rels(nomnom.scan_repo(tmp_path, gi))
        assert "code.py" in paths
        assert "blob.bin" not in paths

    def test_zip_files_kept(self, tmp_path):
        make_repo(tmp_path, {"code.py": "print('hi')"})
        with zipfile.ZipFile(tmp_path / "assets.zip", "w") as zf:
            zf.writestr("data.txt", "inside")
        gi = nomnom.load_gitignore(tmp_path)
        items = nomnom.scan_repo(tmp_path, gi)
        paths = rels(items)
        assert "code.py" in paths
        assert "assets.zip" in paths
        # Stats come from stat() alone: loc=0, tokens estimated on the
        # base64 expansion (size * 4/3 / 4 ~= size // 3).
        stats = nomnom.collect_stats(tmp_path, items)
        size = (tmp_path / "assets.zip").stat().st_size
        assert stats["assets.zip"] == (size, 0, size * 4 // 3 // 4)
        assert stats["code.py"][1] == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks unreliable on Windows")
    def test_symlinks_skipped(self, tmp_path):
        make_repo(tmp_path, {"real.py": "x"})
        os.symlink(tmp_path / "real.py", tmp_path / "link.py")
        gi = nomnom.load_gitignore(tmp_path)
        paths = rels(nomnom.scan_repo(tmp_path, gi))
        assert "real.py" in paths
        assert "link.py" not in paths

    def test_empty_repo(self, tmp_path):
        gi = nomnom.load_gitignore(tmp_path)
        assert nomnom.scan_repo(tmp_path, gi) == []


# ---------- build_tree / visible_indices ----------


class TestBuildTree:
    def _items(self, *pairs):
        return [nomnom.ScanItem(rel=r, is_dir=is_dir) for r, is_dir in pairs]

    def test_parent_child_links(self):
        nodes = nomnom.build_tree(
            self._items(
                ("src", True),
                ("src/api", True),
                ("src/api/handlers.py", False),
                ("README.md", False),
            )
        )
        by_rel = {n.rel: i for i, n in enumerate(nodes)}
        assert nodes[by_rel["src"]].parent is None
        assert nodes[by_rel["src/api"]].parent == by_rel["src"]
        assert nodes[by_rel["src/api/handlers.py"]].parent == by_rel["src/api"]
        assert nodes[by_rel["README.md"]].parent is None
        assert by_rel["src/api"] in nodes[by_rel["src"]].children
        assert by_rel["src/api/handlers.py"] in nodes[by_rel["src/api"]].children

    def test_depth(self):
        nodes = nomnom.build_tree(
            self._items(
                ("a", True),
                ("a/b", True),
                ("a/b/c.py", False),
            )
        )
        assert [n.depth for n in nodes] == [0, 1, 2]

    def test_default_collapsed(self):
        nodes = nomnom.build_tree(
            self._items(
                ("src", True),
                ("src/main.py", False),
            )
        )
        assert all(not n.expanded for n in nodes)


class TestVisibleIndices:
    def test_root_always_visible(self):
        nodes = nomnom.build_tree(
            [
                nomnom.ScanItem(rel="a", is_dir=True),
                nomnom.ScanItem(rel="b.py", is_dir=False),
            ]
        )
        assert nomnom.visible_indices(nodes) == [0, 1]

    def test_collapsed_dir_hides_children(self):
        nodes = nomnom.build_tree(
            [
                nomnom.ScanItem(rel="src", is_dir=True),
                nomnom.ScanItem(rel="src/a.py", is_dir=False),
                nomnom.ScanItem(rel="src/b.py", is_dir=False),
            ]
        )
        # src collapsed (default) -> only src visible
        assert nomnom.visible_indices(nodes) == [0]
        nodes[0].expanded = True
        assert nomnom.visible_indices(nodes) == [0, 1, 2]


# ---------- cascade_check ----------


class TestCascadeCheck:
    def _three_level(self):
        items = [
            nomnom.ScanItem(rel="src", is_dir=True),
            nomnom.ScanItem(rel="src/api", is_dir=True),
            nomnom.ScanItem(rel="src/api/h.py", is_dir=False),
            nomnom.ScanItem(rel="src/api/m.py", is_dir=False),
            nomnom.ScanItem(rel="src/u.py", is_dir=False),
            nomnom.ScanItem(rel="README.md", is_dir=False),
        ]
        return nomnom.build_tree(items)

    def test_cascade_check_dir_sets_all_descendants(self):
        nodes = self._three_level()
        nomnom.cascade_check(nodes, 0, True)  # src
        for n in nodes[:5]:
            assert n.checked is True
        assert nodes[5].checked is False  # README is sibling

    def test_cascade_uncheck_resets_all_descendants(self):
        nodes = self._three_level()
        for n in nodes:
            n.checked = True
        nomnom.cascade_check(nodes, 1, False)  # src/api
        assert nodes[1].checked is False
        assert nodes[2].checked is False
        assert nodes[3].checked is False
        assert nodes[0].checked is True  # parent untouched
        assert nodes[4].checked is True  # sibling untouched

    def test_cascade_on_leaf_only_affects_leaf(self):
        nodes = self._three_level()
        nomnom.cascade_check(nodes, 5, True)
        assert nodes[5].checked is True
        assert all(n.checked is False for n in nodes[:5])

    def test_cascade_check_iterative_no_recursion_error(self):
        # Realistic repos aren't this deep, but the iterative implementation
        # should not hit Python's recursion limit on a 2000-deep chain.
        items = [nomnom.ScanItem(rel=f"d{i}", is_dir=True) for i in range(1)]
        # Build a 2000-deep linear path: d0/d0/.../d0
        path_parts: list[str] = []
        items = []
        for i in range(2000):
            path_parts.append(f"d{i}")
            items.append(nomnom.ScanItem(rel="/".join(path_parts), is_dir=True))
        nodes = nomnom.build_tree(items)
        nomnom.cascade_check(nodes, 0, True)
        assert all(n.checked for n in nodes)


# ---------- render_ascii_tree ----------


class TestRenderAsciiTree:
    def test_single_file(self):
        out = nomnom.render_ascii_tree(["a.py"], "repo")
        assert out == "repo/\n└── a.py"

    def test_dirs_before_files(self):
        out = nomnom.render_ascii_tree(["README.md", "src/main.py"], "repo")
        lines = out.splitlines()
        assert lines[0] == "repo/"
        # src/ should appear before README.md (dirs first)
        assert lines.index("├── src/") < lines.index("└── README.md")

    def test_nested_indentation(self):
        out = nomnom.render_ascii_tree(["src/api/handlers.py", "src/api/models.py"], "repo")
        assert "repo/" in out
        assert "src/" in out
        assert "api/" in out
        assert "handlers.py" in out
        assert "models.py" in out


# ---------- render_output ----------


class TestRenderOutput:
    def test_includes_header_and_files(self, tmp_path):
        (tmp_path / "a.py").write_text("print('a')\n")
        out = nomnom.render_output("myrepo", tmp_path, ["a.py"], None)
        assert "packed representation of selected files from myrepo" in out
        assert '<file path="a.py">' in out
        assert "print('a')" in out
        assert "</file>" in out

    def test_includes_tree_when_provided(self, tmp_path):
        (tmp_path / "a.py").write_text("x")
        out = nomnom.render_output("myrepo", tmp_path, ["a.py"], "myrepo/\n└── a.py")
        assert "<file_tree>" in out
        assert "</file_tree>" in out
        assert "└── a.py" in out

    def test_omits_tree_when_none(self, tmp_path):
        (tmp_path / "a.py").write_text("x")
        out = nomnom.render_output("myrepo", tmp_path, ["a.py"], None)
        assert "<file_tree>" not in out

    def test_handles_non_utf8(self, tmp_path):
        (tmp_path / "weird.txt").write_bytes(b"valid\xff\xfeinvalid utf8")
        out = nomnom.render_output("r", tmp_path, ["weird.txt"], None)
        assert '<file path="weird.txt">' in out
        # Should not raise; content goes through errors="replace"
        assert "valid" in out

    def test_read_error_inlined(self, tmp_path):
        out = nomnom.render_output("r", tmp_path, ["does-not-exist.py"], None)
        assert "<<read error" in out

    def test_zip_embedded_as_base64(self, tmp_path):
        with zipfile.ZipFile(tmp_path / "assets.zip", "w") as zf:
            zf.writestr("data.bin", bytes(range(256)))
        raw = (tmp_path / "assets.zip").read_bytes()
        out = nomnom.render_output("r", tmp_path, ["assets.zip"], None)
        assert '<file path="assets.zip" encoding="base64">' in out
        block = out.split('encoding="base64">', 1)[1].split("</file>", 1)[0]
        # Wrapped at 76 cols; whitespace must be stripped before decoding.
        for line in block.strip().splitlines():
            assert len(line) <= 76
        assert base64.b64decode("".join(block.split())) == raw

    def test_zip_read_error_inlined(self, tmp_path):
        # A .zip-named path that vanishes still renders a read-error block.
        out = nomnom.render_output("r", tmp_path, ["gone.zip"], None)
        assert "<<read error" in out
        assert 'encoding="base64"' not in out


# ---------- _unique_path ----------


class TestUniquePath:
    def test_returns_base_when_free(self, tmp_path):
        base = tmp_path / "foo.txt"
        assert nomnom._unique_path(base) == base

    def test_appends_minus_n_on_collision(self, tmp_path):
        base = tmp_path / "foo.txt"
        base.touch()
        assert nomnom._unique_path(base) == tmp_path / "foo-1.txt"
        (tmp_path / "foo-1.txt").touch()
        assert nomnom._unique_path(base) == tmp_path / "foo-2.txt"

    def test_respects_start_param(self, tmp_path):
        # File-output callers start at 2 so the first collision suffix is `-2`,
        # not `-1`. The directory callers start at 1.
        base = tmp_path / "out.txt"
        base.touch()
        assert nomnom._unique_path(base, start=2) == tmp_path / "out-2.txt"

    def test_no_suffix_path(self, tmp_path):
        # Directory-style: no extension, suffix is "".
        base = tmp_path / "repo"
        base.mkdir()
        assert nomnom._unique_path(base, start=1) == tmp_path / "repo-1"

    def test_keeps_compound_suffix_as_simple_suffix(self, tmp_path):
        # Path.with_name uses .suffix (single trailing .ext) — confirm this
        # is acceptable for our callers (none rely on `.tar.gz`-style names).
        base = tmp_path / "x.tar.gz"
        base.touch()
        # The suffix is `.gz` and the stem is `x.tar`; collision yields x.tar-1.gz.
        assert nomnom._unique_path(base) == tmp_path / "x.tar-1.gz"


# ---------- pick_output_path ----------


class TestPickOutputPath:
    def test_unique_when_no_collision(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = nomnom.pick_output_path("repo")
        assert p.parent == tmp_path
        assert p.name.startswith("repo-") and p.name.endswith(".txt")

    def test_appends_suffix_on_collision(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        # Freeze the timestamp so both calls collide and the suffix path runs.
        fixed = "20260503-120000"

        class _FrozenDatetime:
            @staticmethod
            def now():
                class _T:
                    def strftime(self, _fmt):
                        return fixed

                return _T()

        monkeypatch.setattr(nomnom, "datetime", _FrozenDatetime)
        p1 = nomnom.pick_output_path("repo")
        assert p1.name == f"repo-{fixed}.txt"
        p1.write_text("first")
        p2 = nomnom.pick_output_path("repo")
        assert p2.name == f"repo-{fixed}-2.txt"
        p2.write_text("second")
        p3 = nomnom.pick_output_path("repo")
        assert p3.name == f"repo-{fixed}-3.txt"


# ---------- picker state helpers ----------


class TestCycleDestination:
    def test_file_to_clipboard(self):
        assert nomnom.cycle_destination(nomnom.Destination.FILE) == nomnom.Destination.CLIPBOARD

    def test_clipboard_to_stdout(self):
        assert nomnom.cycle_destination(nomnom.Destination.CLIPBOARD) == nomnom.Destination.STDOUT

    def test_stdout_to_send(self):
        assert nomnom.cycle_destination(nomnom.Destination.STDOUT) == nomnom.Destination.SEND

    def test_send_wraps_to_file(self):
        assert nomnom.cycle_destination(nomnom.Destination.SEND) == nomnom.Destination.FILE

    def test_allowed_subset_cycles_without_stdout(self):
        allowed = (nomnom.Destination.FILE, nomnom.Destination.CLIPBOARD)
        # FILE → CLIPBOARD → FILE; STDOUT is never hit.
        d = nomnom.Destination.FILE
        for expected in (nomnom.Destination.CLIPBOARD, nomnom.Destination.FILE):
            d = nomnom.cycle_destination(d, allowed)
            assert d == expected

    def test_allowed_snaps_to_first_when_current_not_allowed(self):
        allowed = (nomnom.Destination.FILE, nomnom.Destination.CLIPBOARD)
        # STDOUT is not in allowed → snap to the first allowed entry.
        assert (
            nomnom.cycle_destination(nomnom.Destination.STDOUT, allowed) == nomnom.Destination.FILE
        )


class TestCycleVerb:
    def test_full_cycle(self):
        v = nomnom.Verb.BUNDLE
        for expected in (nomnom.Verb.COMMIT, nomnom.Verb.PR, nomnom.Verb.ITEM, nomnom.Verb.BUNDLE):
            v = nomnom.cycle_verb(v)
            assert v == expected

    def test_allowed_bundle_only_is_a_no_op(self):
        allowed = (nomnom.Verb.BUNDLE,)
        assert nomnom.cycle_verb(nomnom.Verb.BUNDLE, allowed) == nomnom.Verb.BUNDLE

    def test_allowed_snaps_to_first_when_current_not_allowed(self):
        allowed = (nomnom.Verb.BUNDLE,)
        # If we somehow start on COMMIT but only BUNDLE is allowed, snap back.
        assert nomnom.cycle_verb(nomnom.Verb.COMMIT, allowed) == nomnom.Verb.BUNDLE


class TestComputeSummary:
    def _node(self, rel, *, is_dir=False, checked=False, size=0, tokens=0):
        return nomnom.Node(
            rel=rel,
            name=rel.rsplit("/", 1)[-1],
            is_dir=is_dir,
            depth=rel.count("/"),
            parent=None,
            checked=checked,
            size=size,
            tokens=tokens,
        )

    def test_empty_selection(self):
        nodes = [self._node("a.py", size=100), self._node("b.py", size=200)]
        assert nomnom.compute_summary(nodes) == (0, 0, 0)

    def test_mixed_excludes_dirs(self):
        nodes = [
            self._node("src", is_dir=True, checked=True, size=999, tokens=250),
            self._node("src/a.py", checked=True, size=400, tokens=100),
            self._node("src/b.py", checked=False, size=800, tokens=200),
            self._node("c.py", checked=True, size=400, tokens=100),
        ]
        # Two checked files: 800 bytes, tokens summed from the nodes (not
        # recomputed from bytes), so the footer total equals the per-row totals.
        assert nomnom.compute_summary(nodes) == (2, 800, 200)

    def test_all_checked(self):
        nodes = [
            self._node("a.py", checked=True, size=400, tokens=100),
            self._node("b.py", checked=True, size=600, tokens=150),
        ]
        assert nomnom.compute_summary(nodes) == (2, 1000, 250)


class TestFormatFooter:
    def test_each_destination_label(self):
        for dest, label in [
            (nomnom.Destination.FILE, "dest: file"),
            (nomnom.Destination.CLIPBOARD, "dest: clipboard"),
            (nomnom.Destination.STDOUT, "dest: stdout"),
        ]:
            out = nomnom.format_footer(dest, True, (3, 1000, 250), 120)
            assert label in out

    def test_tree_toggle_flips(self):
        on = nomnom.format_footer(nomnom.Destination.FILE, True, (1, 100, 25), 120)
        off = nomnom.format_footer(nomnom.Destination.FILE, False, (1, 100, 25), 120)
        assert "tree: on" in on
        assert "tree: off" in off

    def test_narrow_width_drops_stats_block(self):
        # Wide enough for "selected: 2 files" + gap + the right block
        # (verb: bundle  dest: file  tree: on) but not the size/token block
        # in between.
        narrow = nomnom.format_footer(nomnom.Destination.FILE, True, (2, 1000, 250), 60)
        assert "selected: 2 files" in narrow
        assert "dest: file" in narrow
        assert "verb: bundle" in narrow
        assert len(narrow) <= 60

    def test_wide_width_includes_everything(self):
        out = nomnom.format_footer(nomnom.Destination.FILE, True, (5, 4096, 1024), 120)
        assert "selected: 5 files" in out
        assert "dest: file" in out
        assert "tree: on" in out
        assert "verb: bundle" in out
        assert len(out) <= 120

    def test_verb_label_appears(self):
        for verb, label in [
            (nomnom.Verb.BUNDLE, "verb: bundle"),
            (nomnom.Verb.COMMIT, "verb: commit"),
            (nomnom.Verb.PR, "verb: pr"),
            (nomnom.Verb.ITEM, "verb: item"),
        ]:
            out = nomnom.format_footer(
                nomnom.Destination.FILE,
                True,
                (3, 1000, 250),
                120,
                verb,
            )
            assert label in out

    def test_default_verb_is_bundle(self):
        # Existing callers that don't pass a verb should still get a footer
        # with "verb: bundle" implied by the default.
        out = nomnom.format_footer(nomnom.Destination.FILE, True, (1, 100, 25), 120)
        assert "verb: bundle" in out

    def test_token_block_has_single_tilde(self):
        # _fmt_tokens already prepends "~"; the footer must not add a second
        # one (regression guard against the "~~1.2KT" double-tilde bug).
        out = nomnom.format_footer(nomnom.Destination.FILE, True, (3, 4096, 1024), 120)
        assert "~~" not in out
        assert nomnom._fmt_tokens(1024) in out


# ---------- --include / --exclude filters ----------


class TestApplyIncludeExclude:
    def _items(self, *rels_and_dirs):
        out = []
        for rel, is_dir in rels_and_dirs:
            out.append(nomnom.ScanItem(rel=rel, is_dir=is_dir))
        return out

    def test_empty_patterns_passthrough(self):
        items = self._items(("a.py", False), ("src", True), ("src/b.py", False))
        assert nomnom.apply_include_exclude(items, [], []) == items

    def test_include_filters_files_and_keeps_parent_dirs(self):
        items = self._items(
            ("src", True),
            ("src/a.py", False),
            ("src/a.js", False),
            ("tests", True),
            ("tests/test_a.py", False),
        )
        out = nomnom.apply_include_exclude(items, ["*.py"], [])
        rels = [(it.rel, it.is_dir) for it in out]
        assert ("src/a.py", False) in rels
        assert ("tests/test_a.py", False) in rels
        assert ("src/a.js", False) not in rels
        # Parent dirs survive because their files survive.
        assert ("src", True) in rels
        assert ("tests", True) in rels

    def test_exclude_drops_matching(self):
        items = self._items(
            ("src/a.py", False),
            ("src/test_a.py", False),
        )
        out = nomnom.apply_include_exclude(items, [], ["test_*"])
        rels = [it.rel for it in out]
        assert "src/a.py" in rels
        assert "src/test_a.py" not in rels

    def test_include_then_exclude(self):
        items = self._items(
            ("src/a.py", False),
            ("src/test_a.py", False),
            ("src/b.js", False),
        )
        out = nomnom.apply_include_exclude(items, ["*.py"], ["test_*"])
        rels = [it.rel for it in out]
        assert rels == ["src/a.py"] or "src/a.py" in rels
        assert "src/test_a.py" not in rels
        assert "src/b.js" not in rels

    def test_deep_double_star(self):
        items = self._items(
            ("a", True),
            ("a/b", True),
            ("a/b/c.py", False),
            ("a/d.js", False),
        )
        out = nomnom.apply_include_exclude(items, ["**/*.py"], [])
        rels = [it.rel for it in out if not it.is_dir]
        assert rels == ["a/b/c.py"]

    def test_anchored_pattern(self):
        items = self._items(
            ("src/a.py", False),
            ("nested/src/a.py", False),
        )
        # Leading slash anchors at repo root.
        out = nomnom.apply_include_exclude(items, ["/src/"], [])
        rels = [it.rel for it in out if not it.is_dir]
        assert "src/a.py" in rels
        assert "nested/src/a.py" not in rels


class TestEmitBundle:
    def test_file_destination_writes(self, tmp_path, monkeypatch):
        make_repo(tmp_path, {"a.py": "print('a')\n"})
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc, lines = nomnom._emit_bundle(
            tmp_path.name,
            tmp_path,
            ["a.py"],
            True,
            nomnom.Destination.FILE,
        )
        assert rc == 0
        bundles = list(out_dir.glob(f"{tmp_path.name}-*.txt"))
        assert len(bundles) == 1
        assert "wrote " in lines[-1]

    def test_clipboard_falls_back_to_file_when_no_tool(self, tmp_path, monkeypatch):
        make_repo(tmp_path, {"a.py": "x\n"})
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        monkeypatch.setattr(nomnom, "copy_to_clipboard", lambda _t: False)
        rc, lines = nomnom._emit_bundle(
            tmp_path.name,
            tmp_path,
            ["a.py"],
            True,
            nomnom.Destination.CLIPBOARD,
        )
        assert rc == 0
        assert any("no clipboard tool" in line for line in lines)
        assert any("wrote " in line for line in lines)

    def test_stdout_writes_to_stdout(self, tmp_path, capsys):
        make_repo(tmp_path, {"a.py": "x\n"})
        rc, lines = nomnom._emit_bundle(
            tmp_path.name,
            tmp_path,
            ["a.py"],
            False,
            nomnom.Destination.STDOUT,
        )
        assert rc == 0
        captured = capsys.readouterr()
        assert '<file path="a.py">' in captured.out
        assert any("stdout" in line for line in lines)


# ---------- _resolve_git_repo ----------


class TestResolveGitRepo:
    def test_raises_on_not_a_directory(self, tmp_path):
        missing = tmp_path / "nope"
        with pytest.raises(nomnom.NomnomError, match="not a directory"):
            nomnom._resolve_git_repo(str(missing))

    def test_raises_on_non_git_directory(self, tmp_path):
        # A real dir but no .git — _require_git_repo should raise.
        with pytest.raises(nomnom.NomnomError, match="not a git repository"):
            nomnom._resolve_git_repo(str(tmp_path))

    def test_returns_path_and_name_on_happy_path(self, tmp_path):
        repo = tmp_path / "myrepo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        root, name = nomnom._resolve_git_repo(str(repo))
        assert root == repo.resolve()
        assert name == "myrepo"


# ---------- preview pane ----------


class TestRenderPreview:
    def test_text_head(self, tmp_path):
        p = tmp_path / "a.py"
        p.write_text("line1\nline2\nline3\nline4\n")
        out = nomnom.render_preview(p, max_lines=3, max_cols=80)
        assert out == ["line1", "line2", "line3"]

    def test_binary_returns_stats_only(self, tmp_path):
        p = tmp_path / "blob.png"
        p.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
        out = nomnom.render_preview(p, max_lines=10, max_cols=80)
        assert len(out) == 1
        assert "binary" in out[0]

    def test_oversize_returns_stats_only(self, tmp_path, monkeypatch):
        monkeypatch.setattr(nomnom, "PREVIEW_MAX_BYTES", 10)
        p = tmp_path / "big.txt"
        p.write_text("a" * 100)
        out = nomnom.render_preview(p, max_lines=10, max_cols=80)
        assert len(out) == 1
        assert "too large" in out[0]

    def test_missing_file_returns_unreadable(self, tmp_path):
        out = nomnom.render_preview(tmp_path / "nope.txt", max_lines=10, max_cols=80)
        assert out == ["(unreadable)"]

    def test_truncation_respects_max_cols(self, tmp_path):
        p = tmp_path / "long.txt"
        p.write_text("a" * 200 + "\n")
        out = nomnom.render_preview(p, max_lines=1, max_cols=20)
        assert len(out) == 1
        assert len(out[0]) <= 20

    def test_empty_file_returns_empty_label(self, tmp_path):
        p = tmp_path / "empty.txt"
        p.write_text("")
        out = nomnom.render_preview(p, max_lines=5, max_cols=40)
        assert out == ["(empty)"]


class TestScriptedBundle:
    def test_all_stdout_emits_bundle_to_stdout(self, tmp_path):
        make_repo(tmp_path, {"a.py": "print('a')\n", "b.py": "print('b')\n"})
        r = subprocess.run(
            [sys.executable, str(NOMNOM_PATH), "--all", "--stdout", str(tmp_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert '<file path="a.py">' in r.stdout
        assert '<file path="b.py">' in r.stdout
        assert "wrote " in r.stderr

    def test_all_writes_file_to_cwd(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        make_repo(repo, {"a.py": "print('a')\n"})
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        r = subprocess.run(
            [sys.executable, str(NOMNOM_PATH), "--all", str(repo)],
            capture_output=True,
            text=True,
            cwd=out_dir,
            check=True,
        )
        bundles = list(out_dir.glob("repo-*.txt"))
        assert len(bundles) == 1
        body = bundles[0].read_text()
        assert '<file path="a.py">' in body
        assert "wrote " in r.stderr

    def test_include_filters_via_all_stdout(self, tmp_path):
        make_repo(
            tmp_path,
            {
                "src": {"a.py": "py\n", "b.js": "js\n"},
                "test_a.py": "t\n",
            },
        )
        r = subprocess.run(
            [
                sys.executable,
                str(NOMNOM_PATH),
                "--all",
                "--stdout",
                "--include",
                "*.py",
                "--exclude",
                "test_*",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "src/a.py" in r.stdout
        assert "src/b.js" not in r.stdout
        assert "test_a.py" not in r.stdout

    def test_no_match_exits_cleanly(self, tmp_path):
        make_repo(tmp_path, {"a.js": "js\n"})
        r = subprocess.run(
            [
                sys.executable,
                str(NOMNOM_PATH),
                "--all",
                "--stdout",
                "--include",
                "*.py",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0
        assert "no files matched" in r.stderr
        assert r.stdout == ""

    def test_non_tty_without_flags_errors(self, tmp_path):
        make_repo(tmp_path, {"a.py": "x\n"})
        r = subprocess.run(
            [sys.executable, str(NOMNOM_PATH), str(tmp_path)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )
        assert r.returncode == 1
        assert "needs a TTY" in r.stderr


# ---------- is_binary extension shortcuts ----------


class TestIsBinaryExtensions:
    def test_known_text_extension_skips_byte_sniff(self, tmp_path):
        p = tmp_path / "trick.py"
        p.write_bytes(b"print('hi')\x00")
        assert nomnom.is_binary(p) is False

    def test_known_binary_extension_skipped_without_reading(self, tmp_path):
        assert nomnom.is_binary(tmp_path / "missing.png") is True

    def test_known_text_name_no_extension(self, tmp_path):
        p = tmp_path / "Makefile"
        p.write_text("all:\n\techo hi\n")
        assert nomnom.is_binary(p) is False

    def test_unknown_extension_falls_through_to_sniff(self, tmp_path):
        text = tmp_path / "data.xyz"
        text.write_text("some text content")
        assert nomnom.is_binary(text) is False

        binary = tmp_path / "blob.xyz"
        binary.write_bytes(b"\x00\x01\x02")
        assert nomnom.is_binary(binary) is True


# ---------- secret files ----------


class TestIsSecretFile:
    @pytest.mark.parametrize(
        "name",
        [
            ".env",
            ".env.production",
            ".env.local",
            "cert.pem",
            "private.key",
            "id_rsa",
            "id_ed25519",
            ".netrc",
            ".npmrc",
            ".pypirc",
            "secrets.yaml",
            "credentials",
            "credentials.json",
            "keystore.pfx",
        ],
    )
    def test_secret_names_match(self, name):
        assert nomnom.is_secret_file(name) is True

    @pytest.mark.parametrize(
        "name",
        [
            "env.example",
            "keys.txt",
            "id_rsa.pub",
            "README.md",
            "config.yaml",
        ],
    )
    def test_safe_names_do_not_match(self, name):
        assert nomnom.is_secret_file(name) is False


class TestScanReposSkipSecrets:
    def _layout(self):
        return {
            ".env": "DB_PASS=hunter2",
            "cert.pem": "-----BEGIN-----\n",
            "id_rsa": "-----BEGIN OPENSSH-----\n",
            "id_rsa.pub": "ssh-rsa AAAA...",
            "app.py": "print('hi')",
        }

    def test_secrets_skipped_by_default(self, tmp_path):
        make_repo(tmp_path, self._layout())
        gi = nomnom.load_gitignore(tmp_path)
        paths = rels(nomnom.scan_repo(tmp_path, gi))
        assert ".env" not in paths
        assert "cert.pem" not in paths
        assert "id_rsa" not in paths
        assert "id_rsa.pub" in paths
        assert "app.py" in paths

    def test_include_secrets_returns_them(self, tmp_path):
        make_repo(tmp_path, self._layout())
        gi = nomnom.load_gitignore(tmp_path)
        paths = rels(nomnom.scan_repo(tmp_path, gi, skip_secrets=False))
        assert ".env" in paths
        assert "cert.pem" in paths
        assert "id_rsa" in paths
        assert "id_rsa.pub" in paths
        assert "app.py" in paths


# ---------- clipboard ----------


class TestClipboardDetect:
    def test_pbcopy_wins_when_present(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(
            nomnom.shutil,
            "which",
            lambda c: "/usr/bin/pbcopy" if c == "pbcopy" else None,
        )
        assert nomnom.detect_clipboard_cmd() == ["pbcopy"]

    def test_xclip_on_x11(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        avail = {"xclip": "/usr/bin/xclip"}
        monkeypatch.setattr(nomnom.shutil, "which", lambda c: avail.get(c))
        assert nomnom.detect_clipboard_cmd() == ["xclip", "-selection", "clipboard"]

    def test_wayland_prefers_wl_copy(self, monkeypatch):
        monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
        avail = {"wl-copy": "/usr/bin/wl-copy", "xclip": "/usr/bin/xclip"}
        monkeypatch.setattr(nomnom.shutil, "which", lambda c: avail.get(c))
        assert nomnom.detect_clipboard_cmd() == ["wl-copy"]

    def test_xsel_fallback_when_only_xsel(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        avail = {"xsel": "/usr/bin/xsel"}
        monkeypatch.setattr(nomnom.shutil, "which", lambda c: avail.get(c))
        assert nomnom.detect_clipboard_cmd() == ["xsel", "--clipboard", "--input"]

    def test_returns_none_when_nothing_available(self, monkeypatch):
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        monkeypatch.setattr(nomnom.shutil, "which", lambda c: None)
        assert nomnom.detect_clipboard_cmd() is None


class TestCopyToClipboard:
    def test_passes_text_via_stdin(self, monkeypatch):
        captured = {}

        def fake_run(cmd, input, text, check):
            captured.update(cmd=cmd, input=input, text=text, check=check)

            class R:
                pass

            return R()

        monkeypatch.setattr(nomnom, "detect_clipboard_cmd", lambda: ["pbcopy"])
        monkeypatch.setattr(nomnom.subprocess, "run", fake_run)
        ok = nomnom.copy_to_clipboard("hello world")
        assert ok is True
        assert captured["cmd"] == ["pbcopy"]
        assert captured["input"] == "hello world"
        assert captured["text"] is True
        assert captured["check"] is True

    def test_returns_false_when_no_tool(self, monkeypatch):
        monkeypatch.setattr(nomnom, "detect_clipboard_cmd", lambda: None)
        assert nomnom.copy_to_clipboard("x") is False

    def test_returns_false_on_subprocess_error(self, monkeypatch):
        import subprocess as sp

        def fake_run(*a, **kw):
            raise sp.CalledProcessError(1, ["pbcopy"])

        monkeypatch.setattr(nomnom, "detect_clipboard_cmd", lambda: ["pbcopy"])
        monkeypatch.setattr(nomnom.subprocess, "run", fake_run)
        assert nomnom.copy_to_clipboard("x") is False


class TestRegisterValues:
    """Direct tests of the structured-API surface. The cmd_register tests below
    exercise the printing wrapper; this class pins the underlying contract."""

    def test_adds_new_value(self, tmp_path):
        p = make_fixture(tmp_path)
        result = nomnom.register_values("text", [".new"], path=p)
        assert result.added == [".new"]
        assert result.removed == []
        assert result.no_ops == []
        assert result.conflicts == []
        assert result.wrote is True
        assert result.target_name == "TEXT_EXTENSIONS"

    def test_add_existing_is_no_op(self, tmp_path):
        p = make_fixture(tmp_path)
        before = p.read_bytes()
        result = nomnom.register_values("text", [".py"], path=p)
        assert result.added == []
        assert result.no_ops == [".py"]
        assert result.wrote is False
        assert p.read_bytes() == before  # untouched

    def test_remove_existing(self, tmp_path):
        p = make_fixture(tmp_path, text={".py", ".rs"})
        result = nomnom.register_values("text", [".rs"], remove=True, path=p)
        assert result.removed == [".rs"]
        assert result.wrote is True

    def test_remove_missing_is_no_op(self, tmp_path):
        p = make_fixture(tmp_path)
        before = p.read_bytes()
        result = nomnom.register_values("text", [".never"], remove=True, path=p)
        assert result.removed == []
        assert result.no_ops == [".never"]
        assert result.wrote is False
        assert p.read_bytes() == before

    def test_conflict_returns_early_no_write(self, tmp_path):
        p = make_fixture(tmp_path, text={".py"}, binary={".png"})
        before = p.read_bytes()
        result = nomnom.register_values("text", [".png"], path=p)
        assert result.conflicts == [(".png", "binary")]
        assert result.added == []
        assert result.wrote is False
        assert p.read_bytes() == before

    def test_secret_kind_is_list_preserves_order(self, tmp_path):
        p = make_fixture(tmp_path, secrets=[".env", "*.pem"])
        result = nomnom.register_values("secret", ["*.creds"], path=p)
        assert result.added == ["*.creds"]
        # The list-kind preserves insertion order in the rewritten block.
        content = p.read_text()
        assert content.index("'.env',") < content.index("'*.pem',") < content.index("'*.creds',")

    def test_multi_value_mixes_added_and_no_ops(self, tmp_path):
        p = make_fixture(tmp_path, text={".py"})
        result = nomnom.register_values("text", [".py", ".new"], path=p)
        assert result.no_ops == [".py"]
        assert result.added == [".new"]
        assert result.wrote is True


class TestRegister:
    def test_register_text_adds_and_sorts(self, tmp_path):
        p = make_fixture(tmp_path)
        rc = nomnom.cmd_register("text", [".zzz", ".aaa"], path=p)
        assert rc == 0
        content = p.read_text()
        assert "'.aaa'," in content
        assert "'.zzz'," in content
        # sorted: .aaa before .py before .zzz
        assert content.index("'.aaa',") < content.index("'.py',") < content.index("'.zzz',")

    def test_idempotent_no_rewrite(self, tmp_path, capsys):
        p = make_fixture(tmp_path)
        before = p.read_bytes()
        rc = nomnom.cmd_register("text", [".py"], path=p)
        assert rc == 0
        out = capsys.readouterr().out
        assert "already in TEXT_EXTENSIONS" in out
        assert p.read_bytes() == before

    def test_unregister_removes(self, tmp_path):
        p = make_fixture(tmp_path, text={".py", ".rs"})
        rc = nomnom.cmd_register("text", [".rs"], remove=True, path=p)
        assert rc == 0
        content = p.read_text()
        assert "'.rs'," not in content
        assert "'.py'," in content

    def test_unregister_missing_is_noop(self, tmp_path, capsys):
        p = make_fixture(tmp_path)
        before = p.read_bytes()
        rc = nomnom.cmd_register("text", [".never"], remove=True, path=p)
        assert rc == 0
        out = capsys.readouterr().out
        assert "not in TEXT_EXTENSIONS" in out
        assert p.read_bytes() == before

    def test_conflict_refuses(self, tmp_path, capsys):
        p = make_fixture(tmp_path, text={".py"}, binary={".png"})
        before = p.read_bytes()
        rc = nomnom.cmd_register("text", [".png"], path=p)
        assert rc == 1
        err = capsys.readouterr().err
        assert "already in BINARY_EXTENSIONS" in err
        assert "unregister binary .png" in err
        assert p.read_bytes() == before

    def test_conflict_with_trailing_valid_writes_nothing(self, tmp_path, capsys):
        # A conflicting value followed by a valid one must not write a partial
        # change. After the failure, registering the valid value alone should
        # still succeed.
        p = make_fixture(tmp_path, text={".py"}, binary={".png"})
        before = p.read_bytes()
        rc = nomnom.cmd_register("text", [".png", ".new"], path=p)
        assert rc == 1
        assert p.read_bytes() == before
        rc = nomnom.cmd_register("text", [".new"], path=p)
        assert rc == 0
        assert "'.new'," in p.read_text()

    def test_multi_conflict_reports_all(self, tmp_path, capsys):
        p = make_fixture(tmp_path, text={".py"}, binary={".png", ".jpg"})
        rc = nomnom.cmd_register("text", [".png", ".jpg"], path=p)
        assert rc == 1
        err = capsys.readouterr().err
        assert "'.png'" in err
        assert "'.jpg'" in err

    def test_register_secret_preserves_list_order(self, tmp_path):
        p = make_fixture(tmp_path, secrets=[".env", "*.pem"])
        rc = nomnom.cmd_register("secret", ["*.creds"], path=p)
        assert rc == 0
        content = p.read_text()
        # New entry appended; existing order kept
        assert content.index("'.env',") < content.index("'*.pem',") < content.index("'*.creds',")

    def test_missing_marker_raises(self, tmp_path):
        p = tmp_path / "no_markers.py"
        p.write_text("TEXT_EXTENSIONS = {'.py'}\n")
        with pytest.raises(RuntimeError, match="marker block"):
            nomnom.cmd_register("text", [".x"], path=p)

    def test_multi_value_call(self, tmp_path):
        p = make_fixture(tmp_path)
        rc = nomnom.cmd_register("text", [".a", ".b", ".c"], path=p)
        assert rc == 0
        content = p.read_text()
        for ext in (".a", ".b", ".c"):
            assert f"'{ext}'," in content

    def test_register_name_with_dot(self, tmp_path):
        p = make_fixture(tmp_path)
        rc = nomnom.cmd_register("name", ["MODULE.bazel"], path=p)
        assert rc == 0
        assert "'MODULE.bazel'," in p.read_text()

    def test_round_trip_byte_equal(self, tmp_path):
        p = make_fixture(tmp_path)
        original = p.read_bytes()
        nomnom.cmd_register("text", [".new"], path=p)
        nomnom.cmd_register("text", [".new"], remove=True, path=p)
        assert p.read_bytes() == original

    def test_only_marker_block_modified(self, tmp_path):
        p = make_fixture(
            tmp_path,
            prefix="import os\nFOO = 1\ndef untouched():\n    return 42\n\n",
            suffix="\nBAR = 2\nclass Other:\n    pass\n",
        )
        nomnom.cmd_register("text", [".new"], path=p)
        content = p.read_text()
        assert "import os" in content
        assert "FOO = 1" in content
        assert "def untouched():" in content
        assert "BAR = 2" in content
        assert "class Other:" in content
        assert "'.new'," in content

    def test_real_nomnom_py_has_marker_block(self):
        # Smoke test: the actual shipping nomnom.py must be parseable by our
        # tooling, otherwise running `nomnom register` against it would fail.
        src_lines, start, end = nomnom._read_block(nomnom.SELF_PATH)
        parsed = nomnom._parse_block(src_lines, start, end)
        assert "TEXT_EXTENSIONS" in parsed
        assert "BINARY_EXTENSIONS" in parsed
        assert "KNOWN_TEXT_NAMES" in parsed
        assert "SECRET_PATTERNS" in parsed
        assert ".py" in parsed["TEXT_EXTENSIONS"]
        assert ".png" in parsed["BINARY_EXTENSIONS"]


# ---------- parse_bundle / pick_target_dir / cmd_rebuild ----------


class TestParseBundle:
    def test_round_trip_simple(self, tmp_path):
        make_repo(
            tmp_path,
            {
                "README.md": "# hi\n",
                "src": {"a.py": "print('a')\n"},
            },
        )
        out = nomnom.render_output(
            "myrepo",
            tmp_path,
            ["README.md", "src/a.py"],
            None,
        )
        repo_name, files = nomnom.parse_bundle(out)
        assert repo_name == "myrepo"
        as_dict = dict(files)
        assert as_dict == {
            "README.md": "# hi\n",
            "src/a.py": "print('a')\n",
        }

    def test_round_trip_with_tree(self, tmp_path):
        make_repo(tmp_path, {"a.py": "x\n"})
        tree = nomnom.render_ascii_tree(["a.py"], "myrepo")
        out = nomnom.render_output("myrepo", tmp_path, ["a.py"], tree)
        repo_name, files = nomnom.parse_bundle(out)
        assert repo_name == "myrepo"
        assert files == [("a.py", "x\n")]

    def test_no_trailing_newline_gains_one(self, tmp_path):
        # render_output's output is lossy at the trailing-newline boundary:
        # "x" and "x\n" produce identical bundle bytes. parse_bundle defaults
        # to keeping a trailing newline, so a file written without one will
        # gain one on rebuild. Documented limitation.
        (tmp_path / "a.py").write_text("no-newline")
        out = nomnom.render_output("r", tmp_path, ["a.py"], None)
        _, files = nomnom.parse_bundle(out)
        assert files == [("a.py", "no-newline\n")]

    def test_zip_round_trips_as_bytes(self, tmp_path):
        (tmp_path / "a.py").write_text("x\n")
        with zipfile.ZipFile(tmp_path / "assets.zip", "w") as zf:
            zf.writestr("data.bin", bytes(range(256)))
        raw = (tmp_path / "assets.zip").read_bytes()
        out = nomnom.render_output(
            "myrepo",
            tmp_path,
            ["a.py", "assets.zip"],
            None,
        )
        _, files = nomnom.parse_bundle(out)
        assert files == [("a.py", "x\n"), ("assets.zip", raw)]

    def test_rejects_git_bundle(self):
        out = nomnom.render_git_bundle(
            "repo",
            "commit",
            "main",
            [("status", "clean")],
            tree=None,
        )
        with pytest.raises(ValueError, match="git-context"):
            nomnom.parse_bundle(out)

    def test_rejects_unknown_header(self):
        with pytest.raises(ValueError, match="does not look like"):
            nomnom.parse_bundle("just some random text\n")

    def test_rejects_empty(self):
        with pytest.raises(ValueError, match="empty"):
            nomnom.parse_bundle("")

    def test_rejects_no_files(self):
        # Valid preamble but no <file> blocks.
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
        )
        with pytest.raises(ValueError, match="no <file> blocks"):
            nomnom.parse_bundle(text)

    def test_rejects_absolute_path(self):
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
            '<file path="/etc/passwd">\nx\n</file>\n'
        )
        with pytest.raises(ValueError, match="absolute path"):
            nomnom.parse_bundle(text)

    def test_rejects_parent_traversal(self):
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
            '<file path="../evil">\nx\n</file>\n'
        )
        with pytest.raises(ValueError, match="unsafe path"):
            nomnom.parse_bundle(text)

    def test_unterminated_file_block(self):
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
            '<file path="a.py">\nprint(1)\n'
        )
        with pytest.raises(ValueError, match="unterminated"):
            nomnom.parse_bundle(text)

    def test_rejects_invalid_base64(self):
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
            '<file path="a.zip" encoding="base64">\n!!!not-base64!!!\n</file>\n'
        )
        with pytest.raises(ValueError, match="invalid base64"):
            nomnom.parse_bundle(text)

    def test_rejects_unknown_encoding(self):
        text = (
            "This is a packed representation of selected files from repo, "
            "bundled on 2026-05-11T12:00:00. Each file is wrapped in "
            '<file path="..."> tags.\n\n'
            '<file path="a.zip" encoding="rot13">\nabc\n</file>\n'
        )
        with pytest.raises(ValueError, match="unknown encoding"):
            nomnom.parse_bundle(text)


class TestPickTargetDir:
    def test_returns_base_when_free(self, tmp_path):
        assert nomnom.pick_target_dir(tmp_path, "repo") == tmp_path / "repo"

    def test_suffixes_on_collision(self, tmp_path):
        (tmp_path / "repo").mkdir()
        assert nomnom.pick_target_dir(tmp_path, "repo") == tmp_path / "repo-1"
        (tmp_path / "repo-1").mkdir()
        assert nomnom.pick_target_dir(tmp_path, "repo") == tmp_path / "repo-2"


class TestCmdRebuild:
    def _bundle(self, tmp_path, layout, repo="myrepo"):
        for rel, content in layout.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return nomnom.render_output(repo, tmp_path, list(layout), None)

    def test_writes_files_under_named_folder(self, tmp_path, monkeypatch, capsys):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(
            src,
            {
                "README.md": "# hi\n",
                "pkg/a.py": "print('a')\n",
            },
        )
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), None)
        assert rc == 0
        assert (out_dir / "myrepo" / "README.md").read_text() == "# hi\n"
        assert (out_dir / "myrepo" / "pkg" / "a.py").read_text() == "print('a')\n"
        err = capsys.readouterr().err
        assert "rebuilt 2 files in myrepo/" in err

    @pytest.mark.skipif(os.geteuid() == 0, reason="root ignores dir modes")
    def test_unwritable_cwd_fails_cleanly(self, tmp_path, monkeypatch, capsys):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(src, {"a.py": "x\n"})
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        out_dir.chmod(0o500)  # no write permission
        try:
            rc = nomnom.cmd_rebuild(str(bundle_file), None)
        finally:
            out_dir.chmod(0o700)
        assert rc == 1  # was an unhandled OSError traceback before
        assert "cannot create" in capsys.readouterr().err

    def test_name_override(self, tmp_path, monkeypatch):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(src, {"a.py": "x\n"})
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), "custom")
        assert rc == 0
        assert (out_dir / "custom" / "a.py").read_text() == "x\n"
        assert not (out_dir / "myrepo").exists()

    def test_conflict_suffixes(self, tmp_path, monkeypatch):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(src, {"a.py": "x\n"})
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        (out_dir / "myrepo").mkdir()  # pre-existing collision
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), None)
        assert rc == 0
        assert (out_dir / "myrepo-1" / "a.py").read_text() == "x\n"
        # Original folder untouched.
        assert list((out_dir / "myrepo").iterdir()) == []

    def test_stdin_fallback(self, tmp_path, monkeypatch):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(src, {"a.py": "x\n"})

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        monkeypatch.setattr("sys.stdin", io.StringIO(bundle))
        rc = nomnom.cmd_rebuild(None, None)
        assert rc == 0
        assert (out_dir / "myrepo" / "a.py").read_text() == "x\n"

    def test_rejects_git_bundle(self, tmp_path, monkeypatch, capsys):
        git_out = nomnom.render_git_bundle(
            "repo",
            "commit",
            "main",
            [("status", "clean")],
            tree=None,
        )
        bundle_file = tmp_path / "git.txt"
        bundle_file.write_text(git_out, encoding="utf-8")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), None)
        assert rc == 1
        err = capsys.readouterr().err
        assert "git-context" in err
        # Nothing should have been created.
        assert list(out_dir.iterdir()) == []

    def test_missing_file_arg(self, tmp_path, monkeypatch, capsys):
        monkeypatch.chdir(tmp_path)
        rc = nomnom.cmd_rebuild(str(tmp_path / "nope.txt"), None)
        assert rc == 1
        assert "not a file" in capsys.readouterr().err

    def test_name_with_separator_rejected(self, tmp_path, monkeypatch, capsys):
        src = tmp_path / "src"
        src.mkdir()
        bundle = self._bundle(src, {"a.py": "x\n"})
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), "foo/bar")
        assert rc == 1
        assert "path separator" in capsys.readouterr().err
        assert list(out_dir.iterdir()) == []

    def test_zip_round_trip_byte_identical(self, tmp_path, monkeypatch):
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("x\n", encoding="utf-8")
        with zipfile.ZipFile(src / "assets.zip", "w") as zf:
            zf.writestr("inner/data.txt", "payload")
        raw = (src / "assets.zip").read_bytes()
        bundle = nomnom.render_output("myrepo", src, ["a.py", "assets.zip"], None)
        bundle_file = tmp_path / "bundle.txt"
        bundle_file.write_text(bundle, encoding="utf-8")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)

        rc = nomnom.cmd_rebuild(str(bundle_file), None)
        assert rc == 0
        rebuilt = out_dir / "myrepo" / "assets.zip"
        assert rebuilt.read_bytes() == raw
        assert (out_dir / "myrepo" / "a.py").read_text() == "x\n"
        # The rebuilt zip is a real, readable archive.
        with zipfile.ZipFile(rebuilt) as zf:
            assert zf.read("inner/data.txt") == b"payload"


# ---------- encryption (wire format) ----------


class TestPickDecryptedPath:
    def test_returns_base_when_free(self, tmp_path):
        assert nomnom._pick_decrypted_path(tmp_path, "a.txt") == tmp_path / "a.txt"

    def test_suffixes_on_collision(self, tmp_path):
        (tmp_path / "a.txt").write_text("x")
        assert nomnom._pick_decrypted_path(tmp_path, "a.txt") == tmp_path / "a-1.txt"
        (tmp_path / "a-1.txt").write_text("y")
        assert nomnom._pick_decrypted_path(tmp_path, "a.txt") == tmp_path / "a-2.txt"


class TestHomeEntry:
    """Bare `nomnom` on a TTY opens the feed; the picker is one key away."""

    def test_bare_nomnom_opens_the_feed_as_home(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(sys, "argv", ["nomnom"])
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("sys.stdout.isatty", lambda: True)
        opened = []
        monkeypatch.setattr(nomnom.curses, "wrapper", lambda fn, *a: opened.append((fn, a)))
        assert nomnom.main() == 0
        ((fn, (screen,)),) = opened
        assert fn is nomnom._drive_screens
        assert isinstance(screen, nomnom.FeedScreen) and screen.home

    def test_b_goes_to_the_picker_and_back(self, tmp_path, monkeypatch):
        (tmp_path / "a.py").write_text("x = 1\n")
        opened = []

        def wrapper(fn, *args):
            opened.append(fn)
            if fn is nomnom._drive_screens and len(opened) == 1:
                args[0].want = "bundle"

        monkeypatch.setattr(nomnom.curses, "wrapper", wrapper)
        assert nomnom._run_home(tmp_path) == 0
        assert opened == [nomnom._drive_screens, nomnom._run_picker_loop, nomnom._drive_screens]

    def test_nothing_to_bundle_is_a_note_not_a_picker(self, tmp_path, monkeypatch):
        empty = tmp_path / "empty_repo"
        empty.mkdir()
        assert nomnom._scan_for_picker(empty) == ([], "no files to bundle in empty_repo")
        monkeypatch.setattr(nomnom, "_is_inside_git_repo", lambda root: True)
        assert "nomnom commit" in nomnom._scan_for_picker(empty)[1]
        homes = []

        def wrapper(fn, *args):
            assert fn is nomnom._drive_screens, "entered the picker on an empty dir"
            homes.append(args[0])
            if len(homes) == 1:
                args[0].want = "bundle"

        monkeypatch.setattr(nomnom.curses, "wrapper", wrapper)
        assert nomnom._run_home(empty) == 0
        assert "no files to bundle" in homes[1].status


class TestScanToNodes:
    """`_scan_to_nodes` turns a directory into picker nodes with bundle defaults."""

    def test_returns_nodes_and_file_items(self, tmp_path):
        (tmp_path / "a.py").write_text("x=1\n", encoding="utf-8")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "b.py").write_text("y=2\n", encoding="utf-8")
        nodes, file_items = nomnom._scan_to_nodes(tmp_path)
        rels = {it.rel for it in file_items}
        assert rels == {"a.py", "sub/b.py"}
        assert any(n.rel == "a.py" for n in nodes)

    def test_empty_dir_returns_empty_pair(self, tmp_path):
        nodes, file_items = nomnom._scan_to_nodes(tmp_path)
        assert nodes == []
        assert file_items == []


class TestEmitPickerResult:
    """`_emit_picker_result` runs the picker's action with output captured."""

    def test_bundle_to_file_writes_and_banners(self, tmp_path, monkeypatch):
        repo = tmp_path / "proj"
        repo.mkdir()
        (repo / "a.py").write_text("print('hi')\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)  # pick_output_path writes to cwd
        result = nomnom.PickResult(
            selected={"a.py"},
            destination=nomnom.Destination.FILE,
            include_tree=False,
        )
        messages, error, banner = nomnom._emit_picker_result(None, result, repo)
        assert error == ""
        assert banner.startswith("wrote")
        assert any("wrote" in m for m in messages)
        # The bundle .txt landed in cwd.
        assert list(tmp_path.glob("proj-*.txt"))

    def test_no_selection_returns_notice(self, tmp_path):
        repo = tmp_path / "proj"
        repo.mkdir()
        result = nomnom.PickResult(
            selected=set(),
            destination=nomnom.Destination.FILE,
            include_tree=True,
        )
        messages, error, banner = nomnom._emit_picker_result(None, result, repo)
        assert messages == []
        assert error == ""
        assert banner == "no files selected."


class TestRunPickerLoop:
    """Orchestration of the picker home loop with `_picker_ui` mocked: emit +
    state carry, PICKER_MORE dispatch + rescan, and clean exit on None."""

    def test_emit_carry_more_dispatch_rescan_and_exit(self, monkeypatch):
        first = nomnom.PickResult(
            selected={"a.py"},
            destination=nomnom.Destination.CLIPBOARD,
            include_tree=False,
            verb=nomnom.Verb.PR,
        )
        seq = [first, nomnom.PICKER_MORE, None]
        picker_calls: list = []
        drove: list = []
        scans: list = []
        modals: list = []

        def fake_picker(stdscr, nodes, **kw):
            picker_calls.append((list(nodes), kw))
            return seq.pop(0)

        monkeypatch.setattr(nomnom, "_picker_ui", fake_picker)
        monkeypatch.setattr(nomnom, "_is_inside_git_repo", lambda root: True)
        monkeypatch.setattr(
            nomnom,
            "_emit_picker_result",
            lambda s, r, root: (["wrote /x"], "", "wrote /x"),
        )
        monkeypatch.setattr(nomnom, "_result_modal", lambda s, m, e: modals.append((m, e)))
        monkeypatch.setattr(nomnom, "_more_menu", lambda s: "Extensions")
        monkeypatch.setattr(nomnom, "_open_more_verb", lambda name: f"screen:{name}")
        monkeypatch.setattr(nomnom, "_drive_screens", lambda s, screen: drove.append(screen))
        monkeypatch.setattr(
            nomnom, "_scan_to_nodes", lambda root: scans.append(root) or (["NEW"], ["file"])
        )

        nomnom._run_picker_loop(object(), Path("/repo"), ["OLD"])

        assert len(picker_calls) == 3  # emit(first) → more → None(exit)
        # First call seeds the Bundle default with no banner.
        assert picker_calls[0][1]["initial_verb"] == nomnom.Verb.BUNDLE
        assert picker_calls[0][1]["banner"] is None
        # Second call carries dest/tree/verb from `first` and the emit banner.
        k2 = picker_calls[1][1]
        assert k2["initial_destination"] == nomnom.Destination.CLIPBOARD
        assert k2["initial_include_tree"] is False
        assert k2["initial_verb"] == nomnom.Verb.PR
        assert k2["banner"] == "wrote /x"
        assert modals == []  # single-line success → no modal
        # The more-menu drove Extensions and rescanned; 3rd call sees new nodes.
        assert drove == ["screen:Extensions"]
        assert len(scans) == 1
        assert picker_calls[2][0] == ["NEW"]
        assert picker_calls[2][1]["banner"] is None

    def test_error_result_opens_modal(self, monkeypatch):
        first = nomnom.PickResult(
            selected={"a.py"},
            destination=nomnom.Destination.SEND,
            include_tree=True,
        )
        seq = [first, None]
        modals: list = []
        monkeypatch.setattr(nomnom, "_picker_ui", lambda stdscr, nodes, **kw: seq.pop(0))
        monkeypatch.setattr(nomnom, "_is_inside_git_repo", lambda root: False)
        monkeypatch.setattr(
            nomnom,
            "_emit_picker_result",
            lambda s, r, root: (["line1", "boom"], "boom", "boom"),
        )
        monkeypatch.setattr(nomnom, "_result_modal", lambda s, m, e: modals.append((m, e)))

        nomnom._run_picker_loop(object(), Path("/repo"), ["OLD"])

        assert len(modals) == 1
        msgs, err = modals[0]
        assert err == "boom"
        assert msgs == ["line1", "boom"]


class TestSendDestination:
    """`Destination.SEND` — broadcasting bundle/commit/pr/item to a feed."""

    @pytest.fixture
    def env(self, tmp_path, monkeypatch):
        """Configured default feed + mocked relay PUT/roster. Returns
        (tmp_path, feed, posts) where posts records each Worker PUT."""
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        ident = nomnom._load_identity()
        member_id = "a" * 32
        token = nomnom.secrets.token_urlsafe(9)
        feed = nomnom.Feed(
            name="home",
            feed_id=token,
            **_FEED_KW,
            joined_at=1_700_000_000,
            member_id=member_id,
            members_cache=[
                {
                    "member_id": member_id,
                    "identity_pubkey": ident["sig_pub"],
                    "name": ident["name"],
                },
            ],
        )
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, feed)
        nomnom._save_feeds_config(cfg)
        posts: list = []
        monkeypatch.setattr(
            nomnom,
            "_relay_list_members",
            lambda *a, **k: {"members": feed.members_cache},
        )
        monkeypatch.setattr(
            nomnom,
            "_relay_put_post",
            lambda host, fid, fkey, post_id, body, rev=1: posts.append(
                {"post_id": post_id, "body": body, "feed_id": fid},
            ),
        )
        _capture_blobs(monkeypatch)
        return tmp_path, feed, posts

    def test_label(self):
        footer = nomnom.format_footer(
            nomnom.Destination.SEND,
            True,
            (0, 0, 0),
            120,
        )
        assert "dest: send" in footer

    def test_cycle_includes_send_when_allowed(self):
        D = nomnom.Destination
        allowed = (D.FILE, D.CLIPBOARD, D.SEND)
        assert nomnom.cycle_destination(D.CLIPBOARD, allowed) == D.SEND
        assert nomnom.cycle_destination(D.SEND, allowed) == D.FILE

    def test_cycle_snaps_when_send_not_allowed(self):
        D = nomnom.Destination
        # If we somehow hold SEND but it isn't allowed, snap to the first.
        assert nomnom.cycle_destination(D.SEND, (D.FILE, D.CLIPBOARD)) == D.FILE

    def test_has_send_target_false_without_feed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        assert nomnom._has_send_target() is False

    def test_has_send_target_true_with_default_feed(self, env):
        assert nomnom._has_send_target() is True

    def test_emit_to_feed_no_channel(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        rc, lines = nomnom._emit_to_feed(b"payload", "x.txt")
        assert rc == 1
        assert any("no channel yet" in line for line in lines)

    def test_emit_to_feed_sends(self, env):
        _tmp, feed, posts = env
        rc, lines = nomnom._emit_to_feed(b"payload", "x.txt")
        assert rc == 0
        assert len(posts) == 1
        _opened, fn, body = _sent_file(posts[0], feed)
        assert body == b"payload"
        assert fn == "x.txt"

    def test_emit_bundle_send_destination(self, env, monkeypatch):
        tmp_path, feed, posts = env
        repo = tmp_path / "proj"
        make_repo(repo, {"a.py": "print('a')\n"})
        monkeypatch.chdir(tmp_path)
        rc, lines = nomnom._emit_bundle(
            repo.name,
            repo,
            ["a.py"],
            True,
            nomnom.Destination.SEND,
        )
        assert rc == 0
        assert len(posts) == 1
        assert any("sent " in line for line in lines)
        _opened, _fn, body = _sent_file(posts[0], feed)
        assert b'<file path="a.py">' in body

    def test_emit_git_bundle_send_destination(self, env, capsys):
        _tmp, feed, posts = env
        rc = nomnom._emit_git_bundle(
            "proj",
            "commit",
            "main",
            [("status", "M a.py")],
            None,
            nomnom.Destination.SEND,
        )
        assert rc == 0
        assert len(posts) == 1
        assert "sent " in capsys.readouterr().err

    def test_emit_bundle_send_without_channel_reports(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        repo = tmp_path / "proj"
        make_repo(repo, {"a.py": "x\n"})
        monkeypatch.chdir(tmp_path)
        rc, lines = nomnom._emit_bundle(
            repo.name,
            repo,
            ["a.py"],
            False,
            nomnom.Destination.SEND,
        )
        assert rc == 1
        assert any("no channel yet" in line for line in lines)
