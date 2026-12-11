"""Bundles built from git and GitHub: commit, pr, item."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ._target import nomnom
from .support import (
    _git,
    _make_run_stub,
    _minimal_pr_payload,
    _review_stub,
    make_git_repo,
)

# ---------- cmd_commit ----------


class TestCommitBundle:
    def test_happy_path_writes_bundle(self, tmp_path, monkeypatch, capsys):
        repo = tmp_path / "myrepo"
        make_git_repo(repo, initial={"a.txt": "one\n", "b.txt": "two\n"})
        # Stage one change, leave another unstaged.
        (repo / "a.txt").write_text("one-edited\n")
        _git(["add", "a.txt"], repo)
        (repo / "b.txt").write_text("two-edited\n")

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_commit(str(repo))
        assert rc == 0

        bundles = list(out_dir.glob("myrepo-main-commit-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        assert '<section name="git_status">' in text
        assert '<section name="diff_summary">' in text
        assert '<section name="staged_diff">' in text
        assert '<section name="unstaged_diff">' in text
        assert '<section name="recent_commits">' in text
        assert "<file_tree>" in text
        assert "a.txt" in text and "b.txt" in text

    def test_no_changes_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "clean"
        make_git_repo(repo, initial={"a.txt": "hi\n"})
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="nothing to commit"):
            nomnom.cmd_commit(str(repo))

    def test_untracked_only_errors(self, tmp_path, monkeypatch):
        # Per spec: untracked-only doesn't qualify as "something to commit".
        repo = tmp_path / "ut"
        make_git_repo(repo, initial={"a.txt": "hi\n"})
        (repo / "new.txt").write_text("new\n")
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="nothing to commit"):
            nomnom.cmd_commit(str(repo))

    def test_detached_head_uses_sha_in_filename(
        self,
        tmp_path,
        monkeypatch,
    ):
        repo = tmp_path / "dh"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "second"], repo)
        # Detach.
        _git(["checkout", "-q", "--detach", "HEAD"], repo)
        (repo / "a.txt").write_text("3\n")
        _git(["add", "a.txt"], repo)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_commit(str(repo))
        assert rc == 0
        bundles = list(out_dir.glob("dh-*-commit-*.txt"))
        assert len(bundles) == 1
        # Short SHA is 7 hex chars; filename infix should not be "main".
        assert "main-commit" not in bundles[0].name

    def test_not_a_git_repo_errors(self, tmp_path, monkeypatch):
        plain = tmp_path / "plain"
        plain.mkdir()
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="not a git repository"):
            nomnom.cmd_commit(str(plain))

    def test_stdout_destination_pipes_bundle(self, tmp_path, monkeypatch, capsys):
        repo = tmp_path / "r"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        (repo / "a.txt").write_text("2\n")  # creates unstaged diff
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_commit(str(repo), destination=nomnom.Destination.STDOUT)
        assert rc == 0
        captured = capsys.readouterr()
        assert '<section name="git_status">' in captured.out
        # No file written when piping.
        assert list(out_dir.glob("r-*-commit-*.txt")) == []
        # Status info goes to stderr now.
        assert "wrote" in captured.err


# ---------- cmd_pr ----------


class TestPrBundle:
    def test_missing_gh_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(
            nomnom.shutil, "which", lambda name: None if name == "gh" else "/bin/git"
        )
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="requires gh"):
            nomnom.cmd_pr(str(repo), base=None)

    def test_happy_path_no_existing_pr(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        _git(["checkout", "-q", "-b", "feature"], repo)
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "feature change"], repo)

        # Pretend gh exists.
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        # Stub gh calls; let git calls fall through.
        stub = _make_run_stub(
            {
                ("gh", "repo", "view"): (0, "main\n", ""),
                ("gh", "pr", "view"): (1, "", "no pull requests found"),
                ("gh", "pr", "list"): (0, "[]", ""),
            }
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_pr(str(repo), base=None)
        assert rc == 0
        bundles = list(out_dir.glob("p-feature-pr-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        assert '<section name="existing_pr">\nnone\n\n</section>' in text
        assert '<section name="branch_info">' in text
        assert "base:   main" in text
        assert '<section name="diff">' in text

    def test_existing_pr_renders_body(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        _git(["checkout", "-q", "-b", "feature"], repo)
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "feature change"], repo)

        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        pr_payload = json.dumps(
            {
                "number": 42,
                "url": "https://github.com/x/y/pull/42",
                "title": "Add feature",
                "body": "describe the feature here",
                "headRefName": "feature",
                "baseRefName": "main",
            }
        )
        stub = _make_run_stub(
            {
                ("gh", "repo", "view"): (0, "main\n", ""),
                ("gh", "pr", "view"): (0, pr_payload, ""),
                ("gh", "pr", "list"): (0, "[]", ""),
            }
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_pr(str(repo), base=None)
        assert rc == 0
        text = next(out_dir.glob("p-feature-pr-*.txt")).read_text()
        assert "#42: Add feature" in text
        assert "describe the feature here" in text
        assert "https://github.com/x/y/pull/42" in text

    def test_base_override_skips_default_lookup(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        _git(["checkout", "-q", "-b", "develop"], repo)
        _git(["checkout", "-q", "-b", "feature"], repo)
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "x"], repo)

        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        calls: list[list[str]] = []
        real_run = nomnom._run

        def tracking(cmd: list[str], cwd: Path):
            calls.append(list(cmd))
            if cmd[:3] == ["gh", "repo", "view"]:
                pytest.fail("default base lookup should be skipped when --base given")
            if cmd[:3] == ["gh", "pr", "view"]:
                return 1, "", "no pr"
            if cmd[:3] == ["gh", "pr", "list"]:
                return 0, "[]", ""
            return real_run(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", tracking)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_pr(str(repo), base="develop")
        assert rc == 0
        text = next(out_dir.glob("p-feature-pr-*.txt")).read_text()
        assert "base:   develop" in text

    def test_detached_head_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "second"], repo)
        _git(["checkout", "-q", "--detach", "HEAD"], repo)

        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="detached"):
            nomnom.cmd_pr(str(repo), base="main")

    def test_recent_merged_pr_body_truncation(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        _git(["checkout", "-q", "-b", "feature"], repo)
        (repo / "a.txt").write_text("2\n")
        _git(["add", "a.txt"], repo)
        _git(["commit", "-q", "-m", "x"], repo)

        long_body = "x" * 800
        merged_payload = json.dumps(
            [
                {"title": "Old PR", "body": long_body},
            ]
        )
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        stub = _make_run_stub(
            {
                ("gh", "repo", "view"): (0, "main\n", ""),
                ("gh", "pr", "view"): (1, "", "no pr"),
                ("gh", "pr", "list"): (0, merged_payload, ""),
            }
        )
        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_pr(str(repo), base=None)
        assert rc == 0
        text = next(out_dir.glob("p-feature-pr-*.txt")).read_text()
        # First 500 chars of body kept, rest replaced with ellipsis.
        assert ("x" * 500 + "…") in text
        assert ("x" * 501) not in text


class TestItemPrBundle:
    def test_missing_gh_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(
            nomnom.shutil,
            "which",
            lambda name: None if name == "gh" else "/bin/git",
        )
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="requires gh"):
            nomnom.cmd_item_pr(
                str(repo),
                pr_number=1,
                include_diff=False,
            )

    def test_invalid_pr_number_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="must be positive"):
            nomnom.cmd_item_pr(
                str(repo),
                pr_number=0,
                include_diff=False,
            )

    def test_pr_not_found_surfaces_gh_stderr(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (1, "", "no pull request with this number"),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError) as ei:
            nomnom.cmd_item_pr(
                str(repo),
                pr_number=42,
                include_diff=False,
            )
        msg = str(ei.value)
        assert "no pull request" in msg
        assert "#42" in msg

    def test_repo_view_failure_surfaces_error(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (1, "", "no remote configured"),
                "pr_view": (0, "{}", ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="no remote configured"):
            nomnom.cmd_item_pr(
                str(repo),
                pr_number=1,
                include_diff=False,
            )

    def test_happy_path_minimal_pr(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(7), ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_pr(
            str(repo),
            pr_number=7,
            include_diff=False,
        )
        assert rc == 0
        bundles = list(out_dir.glob("p-pr-7-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in (
            "pr_meta",
            "pr_body",
            "linked_issues",
            "commits",
            "diff_summary",
            "reviews",
            "issue_comments",
            "review_comments",
            "timeline",
            "checks",
        ):
            assert f'<section name="{sec}">' in text
        # All optional sections fall back to (none).
        assert '<section name="linked_issues">\n(none)\n\n</section>' in text
        assert '<section name="diff">' not in text
        # File tree omitted when there are no changed files.
        assert "<file_tree>" not in text

    def test_full_pr_renders_all_sections(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        pr_payload = json.dumps(
            {
                "number": 99,
                "url": "https://github.com/owner/name/pull/99",
                "title": "Big change",
                "body": "describe the change",
                "author": {"login": "alice"},
                "state": "OPEN",
                "headRefName": "feat",
                "baseRefName": "main",
                "labels": [{"name": "bug"}, {"name": "ui"}],
                "milestone": {"title": "v1.0"},
                "isDraft": False,
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-02T00:00:00Z",
                "commits": [
                    {"oid": "abc1234deadbeef", "messageHeadline": "first commit"},
                    {"oid": "def5678cafebabe", "messageHeadline": "second commit"},
                ],
                "files": [
                    {"path": "src/a.py", "additions": 5, "deletions": 1},
                    {"path": "src/b.py", "additions": 3, "deletions": 0},
                ],
                "closingIssuesReferences": [
                    {
                        "number": 12,
                        "title": "old bug",
                        "url": "https://github.com/owner/name/issues/12",
                        "state": "OPEN",
                    },
                ],
            }
        )
        comments_payload = json.dumps(
            [
                {"user": {"login": "bob"}, "body": "lgtm", "created_at": "2026-01-01T01:00:00Z"},
            ]
        )
        reviews_payload = json.dumps(
            [
                {
                    "user": {"login": "carol"},
                    "state": "APPROVED",
                    "submitted_at": "2026-01-01T02:00:00Z",
                    "body": "ship it",
                },
            ]
        )
        threads_payload = json.dumps(
            {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "reviewThreads": {
                                "nodes": [
                                    {
                                        "isResolved": True,
                                        "isOutdated": False,
                                        "path": "src/a.py",
                                        "line": 42,
                                        "comments": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "carol"},
                                                    "body": "rename this",
                                                    "createdAt": "2026-01-01T02:30:00Z",
                                                },
                                            ]
                                        },
                                    },
                                    {
                                        "isResolved": False,
                                        "isOutdated": True,
                                        "path": "src/b.py",
                                        "line": 7,
                                        "comments": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "dave"},
                                                    "body": "old context",
                                                    "createdAt": "2026-01-01T03:00:00Z",
                                                },
                                            ]
                                        },
                                    },
                                ]
                            }
                        }
                    }
                }
            }
        )
        timeline_payload = json.dumps(
            [
                {
                    "event": "labeled",
                    "actor": {"login": "alice"},
                    "created_at": "2026-01-01T00:30:00Z",
                    "label": {"name": "ui"},
                },
                {
                    "event": "review_requested",
                    "actor": {"login": "alice"},
                    "created_at": "2026-01-01T01:30:00Z",
                    "requested_reviewer": {"login": "carol"},
                },
            ]
        )
        checks_payload = json.dumps(
            [
                {
                    "name": "build",
                    "state": "SUCCESS",
                    "workflow": "CI",
                    "link": "https://ci.example/build",
                },
            ]
        )
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, pr_payload, ""),
                "comments": (0, comments_payload, ""),
                "reviews": (0, reviews_payload, ""),
                "graphql": (0, threads_payload, ""),
                "timeline": (0, timeline_payload, ""),
                "checks": (0, checks_payload, ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_pr(
            str(repo),
            pr_number=99,
            include_diff=False,
        )
        assert rc == 0
        text = next(out_dir.glob("p-pr-99-*.txt")).read_text()
        # Meta fields
        assert "Big change" in text
        assert "@alice" in text
        assert "bug, ui" in text
        assert "v1.0" in text
        # Body
        assert "describe the change" in text
        # Linked issues
        assert "#12" in text and "old bug" in text
        # Commits (short sha + message)
        assert "abc1234" in text and "first commit" in text
        # Diff summary
        assert "src/a.py" in text and "+5" in text
        assert "total: 2 files" in text
        # Reviews
        assert "@carol" in text and "[APPROVED]" in text and "ship it" in text
        # Issue comments
        assert "@bob" in text and "lgtm" in text
        # Review threads (grouped, tagged)
        assert "## src/a.py:42" in text
        assert "[resolved]" in text
        assert "## src/b.py:7" in text
        assert "[outdated]" in text
        # Timeline filtered: review_requested kept, labeled dropped
        assert "review_requested by @alice" in text
        assert "requested @carol" in text
        assert "labeled" not in text
        # Checks
        assert "build" in text and "SUCCESS" in text
        # File tree built from changed files
        assert "<file_tree>" in text
        assert "src/" in text

    def test_review_comments_grouped_by_file_then_line(
        self,
        tmp_path,
        monkeypatch,
    ):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        threads_payload = json.dumps(
            {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "reviewThreads": {
                                "nodes": [
                                    {
                                        "isResolved": False,
                                        "isOutdated": False,
                                        "path": "src/b.py",
                                        "line": 5,
                                        "comments": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "x"},
                                                    "body": "b5",
                                                    "createdAt": "t",
                                                }
                                            ]
                                        },
                                    },
                                    {
                                        "isResolved": False,
                                        "isOutdated": False,
                                        "path": "src/a.py",
                                        "line": 20,
                                        "comments": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "x"},
                                                    "body": "a20",
                                                    "createdAt": "t",
                                                }
                                            ]
                                        },
                                    },
                                    {
                                        "isResolved": False,
                                        "isOutdated": False,
                                        "path": "src/a.py",
                                        "line": 10,
                                        "comments": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "x"},
                                                    "body": "a10",
                                                    "createdAt": "t",
                                                }
                                            ]
                                        },
                                    },
                                ]
                            }
                        }
                    }
                }
            }
        )
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(5), ""),
                "graphql": (0, threads_payload, ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_pr(
            str(repo),
            pr_number=5,
            include_diff=False,
        )
        text = next(out_dir.glob("p-pr-5-*.txt")).read_text()
        i_a10 = text.index("## src/a.py:10")
        i_a20 = text.index("## src/a.py:20")
        i_b5 = text.index("## src/b.py:5")
        assert i_a10 < i_a20 < i_b5

    def test_timeline_filters_noise(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        timeline_payload = json.dumps(
            [
                {"event": "labeled", "actor": {"login": "a"}, "created_at": "t1"},
                {"event": "subscribed", "actor": {"login": "a"}, "created_at": "t2"},
                {"event": "mentioned", "actor": {"login": "a"}, "created_at": "t3"},
                {"event": "ready_for_review", "actor": {"login": "a"}, "created_at": "t4"},
                {
                    "event": "head_ref_force_pushed",
                    "actor": {"login": "a"},
                    "created_at": "t5",
                    "before": "abcdef0aaaaaaaa",
                    "after": "1234567bbbbbbbb",
                },
            ]
        )
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(8), ""),
                "timeline": (0, timeline_payload, ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_pr(
            str(repo),
            pr_number=8,
            include_diff=False,
        )
        text = next(out_dir.glob("p-pr-8-*.txt")).read_text()
        assert "ready_for_review" in text
        assert "head_ref_force_pushed" in text
        assert "abcdef0 -> 1234567" in text
        assert "labeled" not in text
        assert "subscribed" not in text
        assert "mentioned" not in text

    def test_diff_off_by_default(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        diff_called: list = []
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(1), ""),
                "diff": (0, "diff content", ""),
            },
            original_run,
            diff_called=diff_called,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_pr(
            str(repo),
            pr_number=1,
            include_diff=False,
        )
        assert diff_called == []
        text = next(out_dir.glob("p-pr-1-*.txt")).read_text()
        assert '<section name="diff">' not in text

    def test_diff_flag_includes_diff(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        diff_called: list = []
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(2), ""),
                "diff": (0, "diff --git a b\n+x\n", ""),
            },
            original_run,
            diff_called=diff_called,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_pr(
            str(repo),
            pr_number=2,
            include_diff=True,
        )
        assert len(diff_called) == 1
        text = next(out_dir.glob("p-pr-2-*.txt")).read_text()
        assert '<section name="diff">' in text
        assert "diff --git" in text

    def test_copy_flag_writes_to_clipboard(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original_run = nomnom._run
        stub = _review_stub(
            {
                "repo_view": (0, "owner/name\n", ""),
                "pr_view": (0, _minimal_pr_payload(3), ""),
            },
            original_run,
        )
        monkeypatch.setattr(nomnom, "_run", stub)

        captured: list[str] = []
        monkeypatch.setattr(
            nomnom,
            "copy_to_clipboard",
            lambda text: (captured.append(text), True)[1],
        )

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_pr(
            str(repo),
            pr_number=3,
            include_diff=False,
            destination=nomnom.Destination.CLIPBOARD,
        )
        assert rc == 0
        assert list(out_dir.glob("p-pr-3-*.txt")) == []
        assert len(captured) == 1
        assert '<section name="pr_meta">' in captured[0]


# ---------- cmd_item_issue ----------


class TestItemIssueBundle:
    def test_happy_path(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        issue_payload = json.dumps(
            {
                "number": 42,
                "title": "broken thing",
                "html_url": "https://github.com/owner/name/issues/42",
                "body": "describe the issue",
                "user": {"login": "alice"},
                "state": "open",
                "labels": [{"name": "bug"}],
                "milestone": {"title": "v1.0"},
                "assignees": [{"login": "bob"}],
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-02T00:00:00Z",
            }
        )
        comments_payload = json.dumps(
            [
                {"user": {"login": "carol"}, "body": "+1", "created_at": "2026-01-01T01:00:00Z"},
            ]
        )
        timeline_payload = json.dumps(
            [
                {
                    "event": "labeled",
                    "actor": {"login": "alice"},
                    "created_at": "2026-01-01T00:30:00Z",
                    "label": {"name": "bug"},
                },
                {
                    "event": "cross-referenced",
                    "actor": {"login": "bob"},
                    "created_at": "2026-01-01T02:00:00Z",
                    "source": {
                        "issue": {
                            "number": 100,
                            "title": "related pr",
                            "html_url": "https://example.com/pr",
                        }
                    },
                },
            ]
        )
        graphql_payload = json.dumps(
            {
                "data": {
                    "repository": {
                        "issue": {
                            "closedByPullRequestsReferences": {
                                "nodes": [
                                    {
                                        "number": 50,
                                        "title": "fix it",
                                        "url": "https://github.com/owner/name/pull/50",
                                        "state": "OPEN",
                                    },
                                ]
                            }
                        }
                    }
                }
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:3] == ("gh", "api", "graphql"):
                return (0, graphql_payload, "")
            if t[:2] == ("gh", "api"):
                url = t[2]
                if url.endswith("/comments"):
                    return (0, comments_payload, "")
                if url.endswith("/timeline"):
                    return (0, timeline_payload, "")
                return (0, issue_payload, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_issue(str(repo), 42)
        assert rc == 0
        bundles = list(out_dir.glob("p-issue-42-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("issue_meta", "issue_body", "linked_prs", "issue_comments", "timeline"):
            assert f'<section name="{sec}">' in text
        assert "broken thing" in text
        assert "@alice" in text
        assert "#50" in text and "fix it" in text
        assert "+1" in text
        # cross-referenced kept in _ISSUE_TIMELINE_KEEP
        assert "cross-referenced" in text
        # labeled also kept for issues
        assert "labeled" in text

    def test_rejects_pr_number(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        pr_as_issue = json.dumps(
            {
                "number": 5,
                "title": "a pr",
                "pull_request": {"url": "https://example.com"},
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("gh", "api"):
                return (0, pr_as_issue, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="pull request"):
            nomnom.cmd_item_issue(str(repo), 5)


# ---------- cmd_item_discussion ----------


class TestItemDiscussionBundle:
    def test_happy_path(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        graphql_payload = json.dumps(
            {
                "data": {
                    "repository": {
                        "discussion": {
                            "number": 7,
                            "title": "best practices?",
                            "url": "https://github.com/owner/name/discussions/7",
                            "author": {"login": "alice"},
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-02T00:00:00Z",
                            "category": {"name": "Q&A"},
                            "labels": {"nodes": [{"name": "help"}]},
                            "body": "how do I do X?",
                            "answer": {
                                "id": "C_abc",
                                "author": {"login": "bob"},
                                "body": "use the foo flag",
                                "createdAt": "2026-01-01T01:00:00Z",
                            },
                            "comments": {
                                "nodes": [
                                    {
                                        "id": "C_abc",
                                        "author": {"login": "bob"},
                                        "body": "use the foo flag",
                                        "createdAt": "2026-01-01T01:00:00Z",
                                        "replies": {
                                            "nodes": [
                                                {
                                                    "author": {"login": "alice"},
                                                    "body": "thanks",
                                                    "createdAt": "2026-01-01T01:30:00Z",
                                                },
                                            ]
                                        },
                                    },
                                ]
                            },
                        }
                    }
                }
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:3] == ("gh", "api", "graphql"):
                return (0, graphql_payload, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_discussion(str(repo), 7)
        assert rc == 0
        bundles = list(out_dir.glob("p-discussion-7-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("discussion_meta", "discussion_body", "answer", "comments"):
            assert f'<section name="{sec}">' in text
        assert "best practices?" in text
        assert "Q&A" in text
        assert "use the foo flag" in text
        assert "[answer]" in text
        assert "thanks" in text  # nested reply

    def test_not_found_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:3] == ("gh", "api", "graphql"):
                return (0, "{}", "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="not found"):
            nomnom.cmd_item_discussion(str(repo), 999)


# ---------- cmd_item_commit ----------


class TestItemCommitBundle:
    def test_happy_path(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        commit_payload = json.dumps(
            {
                "sha": "abc1234deadbeef0000000000000000000000000",
                "html_url": "https://github.com/owner/name/commit/abc1234",
                "commit": {
                    "author": {
                        "name": "Alice",
                        "email": "a@example.com",
                        "date": "2026-01-01T00:00:00Z",
                    },
                    "committer": {
                        "name": "Alice",
                        "email": "a@example.com",
                        "date": "2026-01-01T00:00:00Z",
                    },
                    "message": "fix the thing",
                },
                "parents": [{"sha": "def5678aaaaaaaaaa"}],
                "stats": {"additions": 10, "deletions": 2, "total": 12},
                "files": [
                    {"filename": "src/a.py", "additions": 5, "deletions": 1},
                    {"filename": "src/b.py", "additions": 5, "deletions": 1},
                ],
            }
        )
        comments_payload = json.dumps(
            [
                {
                    "user": {"login": "bob"},
                    "body": "nice fix",
                    "created_at": "2026-01-01T01:00:00Z",
                    "path": "src/a.py",
                    "line": 10,
                },
            ]
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("git", "show"):
                return (0, "diff --git a b\n+x\n", "")
            if t[:2] == ("gh", "api"):
                url = t[2]
                if url.endswith("/comments"):
                    return (0, comments_payload, "")
                return (0, commit_payload, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_commit(
            str(repo),
            "abc1234deadbeef0000000000000000000000000",
            include_diff=True,
        )
        assert rc == 0
        bundles = list(out_dir.glob("p-commit-abc1234-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("commit_meta", "commit_message", "diff_summary", "diff", "commit_comments"):
            assert f'<section name="{sec}">' in text
        assert "fix the thing" in text
        assert "Alice" in text
        assert "diff --git" in text
        assert "src/a.py" in text and "+5" in text
        assert "nice fix" in text

    def test_invalid_sha_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="7-40 hex"):
            nomnom.cmd_item_commit(str(repo), "xyz", include_diff=False)


# ---------- cmd_item_release ----------


class TestItemReleaseBundle:
    def test_happy_path(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        release_payload = json.dumps(
            {
                "tag_name": "v1.2.3",
                "name": "Version 1.2.3",
                "html_url": "https://github.com/owner/name/releases/tag/v1.2.3",
                "author": {"login": "alice"},
                "target_commitish": "main",
                "published_at": "2026-01-01T00:00:00Z",
                "created_at": "2026-01-01T00:00:00Z",
                "draft": False,
                "prerelease": False,
                "body": "release notes here",
                "assets": [
                    {
                        "name": "binary.tar.gz",
                        "size": 1048576,
                        "download_count": 42,
                        "browser_download_url": "https://example.com/binary.tar.gz",
                    },
                ],
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("gh", "api"):
                return (0, release_payload, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_release(str(repo), "v1.2.3")
        assert rc == 0
        bundles = list(out_dir.glob("p-release-v1.2.3-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("release_meta", "release_notes", "assets"):
            assert f'<section name="{sec}">' in text
        assert "Version 1.2.3" in text
        assert "v1.2.3" in text
        assert "release notes here" in text
        assert "binary.tar.gz" in text
        assert "downloads:42" in text

    def test_not_found_errors(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("gh", "api"):
                return (1, "", "not found")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(nomnom.NomnomError, match="not found"):
            nomnom.cmd_item_release(str(repo), "v9.9.9")

    def test_tag_with_slash_is_url_encoded(self, tmp_path, monkeypatch):
        """Tags with `/` (e.g. `releases/v1.2.3`) must be percent-encoded so
        the slash doesn't break out of the `/releases/tags/{tag}` path."""
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        observed: list[str] = []
        release_payload = json.dumps(
            {
                "tag_name": "releases/v1.2.3",
                "name": "n",
                "html_url": "u",
                "author": {"login": "a"},
                "target_commitish": "main",
                "body": "",
                "assets": [],
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("gh", "api"):
                observed.append(t[2])
                return (0, release_payload, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_release(str(repo), "releases/v1.2.3")
        assert any("releases%2Fv1.2.3" in u for u in observed), observed


# ---------- cmd_item_run / cmd_item_job ----------


class TestItemRunBundle:
    def test_happy_path_failed_logs(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        run_payload = json.dumps(
            {
                "databaseId": 555,
                "number": 12,
                "attempt": 1,
                "status": "completed",
                "conclusion": "failure",
                "event": "push",
                "workflowName": "CI",
                "displayTitle": "Fix things",
                "headBranch": "main",
                "headSha": "abc1234deadbeef",
                "jobs": [
                    {
                        "name": "build",
                        "status": "completed",
                        "conclusion": "failure",
                        "url": "https://ex/build",
                        "startedAt": "2026-01-01T00:00:00Z",
                        "completedAt": "2026-01-01T00:05:00Z",
                    },
                ],
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:05:00Z",
                "url": "https://github.com/owner/name/actions/runs/555",
            }
        )
        # Synthetic log lines with the job/step prefix format
        log_lines = "\n".join(
            f"build\tcompile\t2026-01-01T00:00:{i:02d}Z line {i}" for i in range(5)
        )
        original = nomnom._run
        log_flags: list = []

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "run", "view") and "--json" in cmd:
                return (0, run_payload, "")
            if t[:3] == ("gh", "run", "view"):
                log_flags.append([c for c in cmd if c.startswith("--log")])
                return (0, log_lines, "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_run(str(repo), 555, all_logs=False)
        assert rc == 0
        # Default: failing-step output only via --log-failed
        assert ["--log-failed"] in log_flags
        bundles = list(out_dir.glob("p-run-555-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("run_meta", "jobs", "failed_logs"):
            assert f'<section name="{sec}">' in text
        assert "CI" in text
        assert "build" in text
        assert "failure" in text
        assert "line 0" in text  # log content kept

    def test_all_logs_flag(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        original = nomnom._run
        log_flags: list = []

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "run", "view") and "--json" in cmd:
                return (
                    0,
                    json.dumps(
                        {
                            "databaseId": 1,
                            "number": 1,
                            "status": "completed",
                            "conclusion": "success",
                            "jobs": [],
                        }
                    ),
                    "",
                )
            if t[:3] == ("gh", "run", "view"):
                log_flags.append([c for c in cmd if c.startswith("--log")])
                return (0, "all the logs", "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        nomnom.cmd_item_run(str(repo), 1, all_logs=True)
        assert ["--log"] in log_flags
        text = next(out_dir.glob("p-run-1-*.txt")).read_text()
        assert '<section name="logs">' in text


class TestItemJobBundle:
    def test_happy_path(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        job_payload = json.dumps(
            {
                "id": 9876,
                "name": "build",
                "run_id": 555,
                "run_url": "https://example.com/runs/555",
                "html_url": "https://example.com/jobs/9876",
                "workflow_name": "CI",
                "status": "completed",
                "conclusion": "failure",
                "started_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T00:05:00Z",
                "runner_name": "ubuntu-latest",
                "steps": [
                    {"name": "checkout", "status": "completed", "conclusion": "success"},
                    {"name": "compile", "status": "completed", "conclusion": "failure"},
                ],
            }
        )
        original = nomnom._run

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:3] == ("gh", "repo", "view"):
                return (0, "owner/name\n", "")
            if t[:2] == ("gh", "api"):
                return (0, job_payload, "")
            if t[:3] == ("gh", "run", "view"):
                return (0, "build\tcompile\tt error log\n", "")
            return original(cmd, cwd)

        monkeypatch.setattr(nomnom, "_run", stub)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        monkeypatch.chdir(out_dir)
        rc = nomnom.cmd_item_job(str(repo), 9876, all_logs=False)
        assert rc == 0
        bundles = list(out_dir.glob("p-job-9876-*.txt"))
        assert len(bundles) == 1
        text = bundles[0].read_text()
        for sec in ("job_meta", "steps", "failed_logs"):
            assert f'<section name="{sec}">' in text
        assert "build" in text
        assert "compile" in text
        assert "failure" in text


# ---------- cmd_item dispatcher + id resolver ----------


class TestItemDispatcher:
    def _force_kind_stubs(self, monkeypatch):
        called: dict = {}

        def stub_pr(repo, n, diff, destination=nomnom.Destination.FILE):
            called["pr"] = (repo, n, diff)
            return 0

        def stub_issue(repo, n, destination=nomnom.Destination.FILE):
            called["issue"] = (repo, n)
            return 0

        def stub_commit(repo, sha, diff, destination=nomnom.Destination.FILE):
            called["commit"] = (repo, sha, diff)
            return 0

        def stub_release(repo, tag, destination=nomnom.Destination.FILE):
            called["release"] = (repo, tag)
            return 0

        def stub_run(repo, n, all_logs=False, destination=nomnom.Destination.FILE):
            called["run"] = (repo, n, all_logs)
            return 0

        def stub_job(repo, n, all_logs=False, destination=nomnom.Destination.FILE):
            called["job"] = (repo, n, all_logs)
            return 0

        def stub_discussion(repo, n, destination=nomnom.Destination.FILE):
            called["discussion"] = (repo, n)
            return 0

        monkeypatch.setattr(nomnom, "cmd_item_pr", stub_pr)
        monkeypatch.setattr(nomnom, "cmd_item_issue", stub_issue)
        monkeypatch.setattr(nomnom, "cmd_item_commit", stub_commit)
        monkeypatch.setattr(nomnom, "cmd_item_release", stub_release)
        monkeypatch.setattr(nomnom, "cmd_item_run", stub_run)
        monkeypatch.setattr(nomnom, "cmd_item_job", stub_job)
        monkeypatch.setattr(nomnom, "cmd_item_discussion", stub_discussion)
        monkeypatch.setattr(nomnom.shutil, "which", lambda name: f"/usr/bin/{name}")
        return called

    def test_explicit_kind_routes(self, monkeypatch):
        called = self._force_kind_stubs(monkeypatch)
        nomnom.cmd_item(".", "issue", "42")
        assert called["issue"] == (".", 42)

    def test_explicit_pr_no_id_passes_none(self, monkeypatch):
        called = self._force_kind_stubs(monkeypatch)
        nomnom.cmd_item(".", "pr", None)
        assert called["pr"] == (".", None, False)

    def test_explicit_non_pr_no_id_errors(self, monkeypatch):
        self._force_kind_stubs(monkeypatch)
        with pytest.raises(nomnom.NomnomError, match="requires an id"):
            nomnom.cmd_item(".", "issue", None)

    def test_hex_short_circuits_to_commit(self, monkeypatch):
        called = self._force_kind_stubs(monkeypatch)
        nomnom.cmd_item(".", "abc1234def", None, include_diff=True)
        assert called["commit"] == (".", "abc1234def", True)

    def test_tag_short_circuits_to_release(self, monkeypatch):
        called = self._force_kind_stubs(monkeypatch)
        nomnom.cmd_item(".", "v1.2.3", None)
        assert called["release"] == (".", "v1.2.3")

    def test_unknown_kind_with_ident_errors(self, monkeypatch):
        self._force_kind_stubs(monkeypatch)
        with pytest.raises(nomnom.NomnomError, match="unknown kind"):
            nomnom.cmd_item(".", "foobar", "123")

    def test_non_numeric_pr_id_raises_nomnom_error(self, monkeypatch):
        self._force_kind_stubs(monkeypatch)
        with pytest.raises(nomnom.NomnomError, match="invalid pr id"):
            nomnom.cmd_item(".", "pr", "abc")

    def test_non_numeric_issue_id_raises_nomnom_error(self, monkeypatch):
        self._force_kind_stubs(monkeypatch)
        with pytest.raises(nomnom.NomnomError, match="invalid issue id"):
            nomnom.cmd_item(".", "issue", "x42")


class TestProbeNumericId:
    def test_solo_pr_match(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        issue_as_pr = json.dumps(
            {
                "number": 7,
                "title": "fix",
                "pull_request": {"url": "..."},
            }
        )

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:2] == ("gh", "api") and "/issues/7" in t[2]:
                return (0, issue_as_pr, "")
            if t[:2] == ("gh", "api") and "/actions/runs/7" in t[2]:
                return (1, "", "not found")
            return (1, "", "")

        monkeypatch.setattr(nomnom, "_run", stub)
        matches = nomnom._probe_numeric_id(repo, "owner", "name", 7)
        assert matches == [("pr", "fix")]

    def test_solo_issue_match(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        plain_issue = json.dumps({"number": 8, "title": "bug"})

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:2] == ("gh", "api") and "/issues/8" in t[2]:
                return (0, plain_issue, "")
            return (1, "", "")

        monkeypatch.setattr(nomnom, "_run", stub)
        matches = nomnom._probe_numeric_id(repo, "owner", "name", 8)
        assert matches == [("issue", "bug")]

    def test_no_matches(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})

        def stub(cmd, cwd):
            return (1, "", "")

        monkeypatch.setattr(nomnom, "_run", stub)
        assert nomnom._probe_numeric_id(repo, "owner", "name", 99) == []

    def test_ambiguous_issue_and_run(self, tmp_path, monkeypatch):
        repo = tmp_path / "p"
        make_git_repo(repo, initial={"a.txt": "1\n"})
        issue = json.dumps({"number": 5, "title": "report"})
        run = json.dumps(
            {
                "name": "Release",
                "display_title": "ship",
                "workflow_name": "Release",
            }
        )

        def stub(cmd, cwd):
            t = tuple(cmd)
            if t[:2] == ("gh", "api") and "/issues/5" in t[2]:
                return (0, issue, "")
            if t[:2] == ("gh", "api") and "/actions/runs/5" in t[2]:
                return (0, run, "")
            return (1, "", "")

        monkeypatch.setattr(nomnom, "_run", stub)
        matches = nomnom._probe_numeric_id(repo, "owner", "name", 5)
        kinds = [m[0] for m in matches]
        assert "issue" in kinds and "run" in kinds


class TestClassifyItemId:
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("abc1234", "commit"),
            ("abc1234deadbeef0000000000000000000000000", "commit"),
            ("v1.2.3", "release"),
            ("rel-2026", "release"),
            ("123", None),  # ambiguous numeric
            ("", None),
            ("0123abc1234567", "commit"),  # 14-char hex still counts as commit
        ],
    )
    def test_classify(self, value, expected):
        assert nomnom._classify_item_id(value) == expected


# ---------- pick_item_output_path ----------


class TestPickItemOutputPath:
    def test_includes_kind_and_ident(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = nomnom.pick_item_output_path("repo", "pr", "123")
        assert p.parent == tmp_path
        assert p.name.startswith("repo-pr-123-")
        assert p.suffix == ".txt"

    def test_slugifies_tag(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = nomnom.pick_item_output_path("repo", "release", "v1/2.3")
        # forward slashes become double-underscore via _slug
        assert "v1__2.3" in p.name


# ---------- pick_git_output_path ----------


class TestPickGitOutputPath:
    def test_includes_branch_kind_and_ts(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        p = nomnom.pick_git_output_path("repo", "feature/x", "pr")
        assert p.parent == tmp_path
        # `/` in branch becomes `__` so the path stays in cwd while
        # preserving distinctness from a literal `feature-x` branch.
        assert p.name.startswith("repo-feature__x-pr-")
        assert p.suffix == ".txt"

    def test_collision_handling(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        first = nomnom.pick_git_output_path("r", "main", "commit")
        first.write_text("x")
        second = nomnom.pick_git_output_path("r", "main", "commit")
        assert second != first
        assert second.name.endswith("-2.txt")


# ---------- render_git_bundle ----------


class TestRenderGitBundle:
    def test_preamble_and_sections(self):
        out = nomnom.render_git_bundle(
            "repo",
            "commit",
            "main",
            [("a", "alpha"), ("b", "beta\n")],
            tree=None,
        )
        assert "git context for repo (commit) on main" in out
        assert '<section name="a">\nalpha\n\n</section>' in out
        assert '<section name="b">\nbeta\n\n</section>' in out
        assert "<file_tree>" not in out

    def test_tree_inclusion(self):
        tree = nomnom.render_ascii_tree(["a.txt"], "repo")
        out = nomnom.render_git_bundle(
            "repo",
            "pr",
            "feature",
            [("x", "y")],
            tree=tree,
        )
        assert "<file_tree>" in out
        assert "</file_tree>" in out
