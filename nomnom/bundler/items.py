"""`nomnom item`: bundle a PR, issue, discussion, commit, release or run."""

from __future__ import annotations

import json
import re
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from ..errors import (
    NomnomError,
)
from .git import (
    _emit_git_bundle,
    _require_gh,
    _resolve_git_repo,
    _run,
)
from .output import (
    render_ascii_tree,
)
from .scan import (
    _fmt_size,
)
from .types import (
    Destination,
)

# ---------- item: pr (formerly review) ----------

_PR_TIMELINE_KEEP = frozenset(
    {
        "review_requested",
        "assigned",
        "unassigned",
        "ready_for_review",
        "convert_to_draft",
        "merged",
        "closed",
        "reopened",
        "head_ref_force_pushed",
    }
)

_PR_REVIEW_THREADS_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      reviewThreads(first: 100) {
        nodes {
          isResolved
          isOutdated
          path
          line
          comments(first: 50) {
            nodes {
              author { login }
              body
              createdAt
            }
          }
        }
      }
    }
  }
}
"""


def _kv_block(pairs: list[tuple[str, str]]) -> str:
    """Render aligned `key: value` lines.

    The value column is computed from the longest key, so adding a field can't
    silently misalign the block the way the old hand-counted padding could."""
    width = max((len(k) for k, _ in pairs), default=0)
    return "\n".join(f"{k + ':':<{width + 1}} {v}" for k, v in pairs)


def _format_pr_meta(pr: dict) -> str:
    author = ((pr.get("author") or {}).get("login")) or "?"
    labels = ", ".join(l.get("name", "") for l in (pr.get("labels") or []) if l) or "(none)"
    milestone = ((pr.get("milestone") or {}).get("title")) or "(none)"
    return _kv_block(
        [
            ("number", f"#{pr.get('number', '?')}"),
            ("title", pr.get("title", "")),
            ("url", pr.get("url", "")),
            ("author", f"@{author}"),
            ("state", pr.get("state", "?")),
            ("draft", "true" if pr.get("isDraft") else "false"),
            ("head", pr.get("headRefName", "")),
            ("base", pr.get("baseRefName", "")),
            ("labels", labels),
            ("milestone", milestone),
            ("created", pr.get("createdAt", "")),
            ("updated", pr.get("updatedAt", "")),
        ]
    )


def _format_linked_issues(issues: list) -> str:
    if not issues:
        return ""
    lines: list[str] = []
    for it in issues:
        num = it.get("number", "?")
        title = (it.get("title") or "").strip()
        url = it.get("url") or ""
        state = it.get("state")
        head = f"#{num}"
        if state:
            head += f" [{state}]"
        line = f"{head}: {title}".rstrip()
        if url:
            line += f"  {url}"
        lines.append(line)
    return "\n".join(lines)


def _format_commits(commits: list) -> str:
    if not commits:
        return ""
    lines: list[str] = []
    for c in commits:
        sha = (c.get("oid") or "")[:7]
        head = (c.get("messageHeadline") or "").strip()
        lines.append(f"{sha}  {head}".rstrip())
    return "\n".join(lines)


def _format_diff_summary(files: list) -> str:
    if not files:
        return ""
    width = max((len(f.get("path", "")) for f in files), default=0)
    lines: list[str] = []
    total_add = total_del = 0
    for f in files:
        path = f.get("path", "")
        add = int(f.get("additions") or 0)
        rem = int(f.get("deletions") or 0)
        total_add += add
        total_del += rem
        lines.append(f"{path:<{width}}  +{add}  -{rem}")
    lines.append(f"total: {len(files)} files, +{total_add} -{total_del}")
    return "\n".join(lines)


def _format_comment_blocks(items: list, head_fn) -> str:
    """Render `## <header>\\n<body-or-(no body)>` blocks joined by blank lines.

    Shared by the review/issue-comment/commit-comment formatters, which differ
    only in how each block's header line is built (passed as `head_fn`)."""
    if not items:
        return ""
    parts: list[str] = []
    for c in items:
        body = (c.get("body") or "").rstrip()
        parts.append(head_fn(c) + "\n" + (body or "(no body)"))
    return "\n\n".join(parts)


def _format_reviews(reviews: list) -> str:
    def head(r: dict) -> str:
        login = ((r.get("user") or {}).get("login")) or "?"
        return f"## @{login} [{r.get('state') or ''}] {r.get('submitted_at') or ''}".rstrip()

    return _format_comment_blocks(reviews, head)


def _format_issue_comments(comments: list) -> str:
    def head(c: dict) -> str:
        login = ((c.get("user") or {}).get("login")) or "?"
        return f"## @{login} {c.get('created_at') or ''}".rstrip()

    return _format_comment_blocks(comments, head)


def _format_review_threads(graphql_result: dict) -> str:
    try:
        threads = graphql_result["data"]["repository"]["pullRequest"]["reviewThreads"]["nodes"]
    except (KeyError, TypeError):
        return ""
    if not threads:
        return ""

    def sort_key(t: dict) -> tuple[str, int]:
        return (t.get("path") or "", t.get("line") or 0)

    parts: list[str] = []
    for t in sorted(threads, key=sort_key):
        path = t.get("path") or "?"
        line = t.get("line")
        line_label = str(line) if line is not None else "?"
        tags: list[str] = []
        if t.get("isResolved"):
            tags.append("[resolved]")
        if t.get("isOutdated"):
            tags.append("[outdated]")
        head = f"## {path}:{line_label}"
        if tags:
            head += "  " + " ".join(tags)
        comments = ((t.get("comments") or {}).get("nodes")) or []
        comment_lines: list[str] = []
        for c in comments:
            login = ((c.get("author") or {}).get("login")) or "?"
            when = c.get("createdAt") or ""
            body = (c.get("body") or "").rstrip()
            if body:
                first, *rest = body.split("\n")
                comment_lines.append(f"- @{login} {when}: {first}")
                for line_b in rest:
                    comment_lines.append(f"  {line_b}")
            else:
                comment_lines.append(f"- @{login} {when}: (no body)")
        parts.append(head + "\n" + "\n".join(comment_lines))
    return "\n\n".join(parts)


_ISSUE_TIMELINE_KEEP = frozenset(
    {
        "assigned",
        "unassigned",
        "labeled",
        "unlabeled",
        "milestoned",
        "demilestoned",
        "renamed",
        "cross-referenced",
        "referenced",
        "closed",
        "reopened",
        "locked",
        "unlocked",
        "pinned",
        "unpinned",
        "transferred",
        "moved_columns_in_project",
        "added_to_project",
        "removed_from_project",
    }
)


def _format_timeline(events: list, keep: frozenset[str]) -> str:
    if not events:
        return ""
    lines: list[str] = []
    for ev in events:
        kind = ev.get("event")
        if kind not in keep:
            continue
        actor = ((ev.get("actor") or {}).get("login")) or "?"
        when = ev.get("created_at") or ""
        suffix = ""
        if kind == "review_requested":
            req = ev.get("requested_reviewer") or ev.get("requested_team") or {}
            who = req.get("login") or req.get("name") or "?"
            suffix = f": requested @{who}"
        elif kind in ("assigned", "unassigned"):
            who = ((ev.get("assignee") or {}).get("login")) or "?"
            suffix = f": @{who}"
        elif kind in ("labeled", "unlabeled"):
            label = ((ev.get("label") or {}).get("name")) or "?"
            suffix = f": {label}"
        elif kind in ("milestoned", "demilestoned"):
            title = ((ev.get("milestone") or {}).get("title")) or "?"
            suffix = f": {title}"
        elif kind == "renamed":
            ren = ev.get("rename") or {}
            suffix = f": {ren.get('from', '?')!r} -> {ren.get('to', '?')!r}"
        elif kind == "cross-referenced":
            src = (ev.get("source") or {}).get("issue") or {}
            num = src.get("number")
            ttl = src.get("title") or ""
            url = src.get("html_url") or ""
            suffix = f": #{num} {ttl}  {url}".rstrip()
        elif kind == "referenced":
            sha = (ev.get("commit_id") or "")[:7]
            url = ev.get("commit_url") or ""
            suffix = f": commit {sha}  {url}".rstrip()
        elif kind == "head_ref_force_pushed":
            before = (ev.get("before") or "")[:7]
            after = (ev.get("after") or "")[:7]
            if before or after:
                suffix = f": {before} -> {after}"
        lines.append(f"{when}  {kind} by @{actor}{suffix}")
    return "\n".join(lines)


def _format_checks(checks: list) -> str:
    if not checks:
        return ""
    width = max((len(c.get("name", "")) for c in checks), default=0)
    lines: list[str] = []
    for c in checks:
        name = c.get("name", "")
        state = c.get("state") or c.get("bucket") or "?"
        wf = c.get("workflow") or ""
        link = c.get("link") or ""
        lines.append(f"{state:<10} {name:<{width}}  {wf}  {link}".rstrip())
    return "\n".join(lines)


def _section(name: str, body: str) -> tuple[str, str]:
    return name, body if body else "(none)"


def cmd_item_pr(
    repo: str,
    pr_number: int | None,
    include_diff: bool,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    if pr_number is None:
        rc, view_out, err = _run(
            ["gh", "pr", "view", "--json", "number", "-q", ".number"],
            root,
        )
        if rc != 0 or not view_out.strip():
            raise NomnomError("no PR found for current branch; pass a PR number explicitly")
        try:
            pr_number = int(view_out.strip())
        except ValueError as e:
            raise NomnomError(f"gh pr view returned non-numeric: {view_out.strip()!r}") from e

    _require_positive("pr number", pr_number)

    owner, name = _resolve_owner_repo(root)

    fields = (
        "number,url,title,body,author,state,headRefName,baseRefName,"
        "labels,milestone,isDraft,createdAt,updatedAt,commits,files,"
        "closingIssuesReferences"
    )
    rc, pr_view, err = _run(
        ["gh", "pr", "view", str(pr_number), "--json", fields],
        root,
    )
    if rc != 0:
        raise NomnomError(f"gh pr view #{pr_number} failed: {err.strip() or 'unknown error'}")
    try:
        pr = json.loads(pr_view) if pr_view.strip() else {}
    except json.JSONDecodeError as e:
        raise NomnomError(f"gh pr view returned invalid json: {e}") from e

    issue_comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{pr_number}/comments",
                "--paginate",
            ],
        )
        or []
    )

    reviews = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/pulls/{pr_number}/reviews",
                "--paginate",
            ],
        )
        or []
    )

    threads_result = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={pr_number}",
                "-f",
                f"query={_PR_REVIEW_THREADS_QUERY}",
            ],
        )
        or {}
    )

    timeline = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{pr_number}/timeline",
                "--paginate",
            ],
        )
        or []
    )

    _, checks_json, _ = _run(
        ["gh", "pr", "checks", str(pr_number), "--json", "bucket,name,state,workflow,link"],
        root,
    )
    try:
        checks = json.loads(checks_json) if checks_json.strip() else []
    except json.JSONDecodeError:
        checks = []

    diff_full = ""
    if include_diff:
        _, diff_full, _ = _run(
            ["gh", "pr", "diff", str(pr_number)],
            root,
        )

    sections: list[tuple[str, str]] = [
        _section("pr_meta", _format_pr_meta(pr)),
        _section("pr_body", (pr.get("body") or "").rstrip()),
        _section(
            "linked_issues",
            _format_linked_issues(pr.get("closingIssuesReferences") or []),
        ),
        _section("commits", _format_commits(pr.get("commits") or [])),
        _section("diff_summary", _format_diff_summary(pr.get("files") or [])),
    ]
    if include_diff:
        sections.append(_section("diff", diff_full.rstrip()))
    sections.extend(
        [
            _section("reviews", _format_reviews(reviews)),
            _section("issue_comments", _format_issue_comments(issue_comments)),
            _section("review_comments", _format_review_threads(threads_result)),
            _section("timeline", _format_timeline(timeline, _PR_TIMELINE_KEEP)),
            _section("checks", _format_checks(checks)),
        ]
    )

    changed = sorted({f.get("path") or "" for f in (pr.get("files") or []) if f.get("path")})
    tree = render_ascii_tree(changed, repo_name) if changed else None

    branch_label = f"pr-{pr_number}"
    return _emit_git_bundle(
        repo_name,
        "pr",
        branch_label,
        sections,
        tree,
        destination,
        item_id=str(pr_number),
    )


# ---------- item: shared helpers ----------


def _require_positive(label: str, n: int) -> None:
    """Guard an item id; `label` names the kind (e.g. 'pr number', 'run id')."""
    if n <= 0:
        raise NomnomError(f"{label} must be positive, got {n}")


def _resolve_owner_repo(root: Path) -> tuple[str, str]:
    rc, owner_repo, err = _run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
        root,
    )
    owner_repo = owner_repo.strip()
    if rc != 0 or "/" not in owner_repo:
        raise NomnomError(
            f"could not resolve gh repo: {err.strip() or owner_repo or 'unknown error'}"
        )
    owner, name = owner_repo.split("/", 1)
    return owner, name


def _gh_api_json(root: Path, args: list[str]) -> Any:
    rc, out, err = _run(args, root)
    if rc != 0:
        msg = err.strip() or out.strip() or "(no error message)"
        print(
            f"warn: {' '.join(args[:3])} … exited {rc}: {msg}",
            file=sys.stderr,
        )
        return None
    if not out.strip():
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


# ---------- item: issue ----------


_ISSUE_LINKED_PRS_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    issue(number: $number) {
      closedByPullRequestsReferences(first: 30, includeClosedPrs: true) {
        nodes { number title url state }
      }
    }
  }
}
"""


def _format_issue_meta(issue: dict) -> str:
    user = ((issue.get("user") or {}).get("login")) or "?"
    labels = (
        ", ".join(
            (l.get("name") if isinstance(l, dict) else l) or "" for l in (issue.get("labels") or [])
        )
        or "(none)"
    )
    assignees = (
        ", ".join(f"@{(a.get('login') or '?')}" for a in (issue.get("assignees") or [])) or "(none)"
    )
    milestone = ((issue.get("milestone") or {}).get("title")) or "(none)"
    return _kv_block(
        [
            ("number", f"#{issue.get('number', '?')}"),
            ("title", issue.get("title", "")),
            ("url", issue.get("html_url", "")),
            ("author", f"@{user}"),
            ("state", issue.get("state", "?")),
            ("labels", labels),
            ("milestone", milestone),
            ("assignees", assignees),
            ("created", issue.get("created_at", "")),
            ("updated", issue.get("updated_at", "")),
        ]
    )


def cmd_item_issue(
    repo: str,
    issue_number: int,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    _require_positive("issue number", issue_number)

    owner, name = _resolve_owner_repo(root)

    issue = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/issues/{issue_number}",
        ],
    )
    if not isinstance(issue, dict) or not issue:
        raise NomnomError(f"gh api /issues/{issue_number} returned no data")
    if isinstance(issue.get("pull_request"), dict):
        raise NomnomError(f"#{issue_number} is a pull request; use `nomnom item pr {issue_number}`")

    comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{issue_number}/comments",
                "--paginate",
            ],
        )
        or []
    )

    timeline = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/issues/{issue_number}/timeline",
                "--paginate",
            ],
        )
        or []
    )

    linked_data = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={issue_number}",
                "-f",
                f"query={_ISSUE_LINKED_PRS_QUERY}",
            ],
        )
        or {}
    )
    try:
        linked_prs = (
            (linked_data["data"]["repository"]["issue"]["closedByPullRequestsReferences"]["nodes"])
            or []
        )
    except (KeyError, TypeError):
        linked_prs = []

    sections: list[tuple[str, str]] = [
        _section("issue_meta", _format_issue_meta(issue)),
        _section("issue_body", (issue.get("body") or "").rstrip()),
        _section("linked_prs", _format_linked_issues(linked_prs)),
        _section("issue_comments", _format_issue_comments(comments)),
        _section("timeline", _format_timeline(timeline, _ISSUE_TIMELINE_KEEP)),
    ]

    branch_label = f"issue-{issue_number}"
    return _emit_git_bundle(
        repo_name,
        "issue",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(issue_number),
    )


# ---------- item: discussion ----------


_DISCUSSION_QUERY = """\
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    discussion(number: $number) {
      number
      title
      url
      author { login }
      createdAt
      updatedAt
      category { name }
      labels(first: 20) { nodes { name } }
      body
      answer { id author { login } body createdAt }
      comments(first: 50) {
        nodes {
          id
          author { login }
          body
          createdAt
          replies(first: 20) {
            nodes {
              author { login }
              body
              createdAt
            }
          }
        }
      }
    }
  }
}
"""


def _format_discussion_meta(d: dict) -> str:
    author = ((d.get("author") or {}).get("login")) or "?"
    category = ((d.get("category") or {}).get("name")) or "(none)"
    labels = (
        ", ".join(n.get("name") or "" for n in ((d.get("labels") or {}).get("nodes") or []))
        or "(none)"
    )
    return _kv_block(
        [
            ("number", f"#{d.get('number', '?')}"),
            ("title", d.get("title", "")),
            ("url", d.get("url", "")),
            ("author", f"@{author}"),
            ("category", category),
            ("labels", labels),
            ("created", d.get("createdAt", "")),
            ("updated", d.get("updatedAt", "")),
        ]
    )


def _format_discussion_comments(d: dict) -> str:
    nodes = ((d.get("comments") or {}).get("nodes")) or []
    if not nodes:
        return ""
    answer = d.get("answer") or {}
    answer_id = answer.get("id") if isinstance(answer, dict) else None
    parts: list[str] = []
    for c in nodes:
        login = ((c.get("author") or {}).get("login")) or "?"
        when = c.get("createdAt") or ""
        body = (c.get("body") or "").rstrip()
        tag = "  [answer]" if c.get("id") == answer_id and answer_id else ""
        head = f"## @{login} {when}{tag}".rstrip()
        parts.append(head + "\n" + (body if body else "(no body)"))
        replies = ((c.get("replies") or {}).get("nodes")) or []
        for r in replies:
            r_login = ((r.get("author") or {}).get("login")) or "?"
            r_when = r.get("createdAt") or ""
            r_body = (r.get("body") or "").rstrip()
            indented = "\n".join("    " + line for line in (r_body or "(no body)").split("\n"))
            parts.append(f"    > @{r_login} {r_when}\n{indented}")
    return "\n\n".join(parts)


def _format_discussion_answer(d: dict) -> str:
    answer = d.get("answer")
    if not isinstance(answer, dict) or not answer:
        return ""
    login = ((answer.get("author") or {}).get("login")) or "?"
    when = answer.get("createdAt") or ""
    body = (answer.get("body") or "").rstrip()
    return f"@{login} {when}\n{body if body else '(no body)'}"


def cmd_item_discussion(
    repo: str,
    discussion_number: int,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    _require_positive("discussion number", discussion_number)

    owner, name = _resolve_owner_repo(root)

    result = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                "graphql",
                "-F",
                f"owner={owner}",
                "-F",
                f"repo={name}",
                "-F",
                f"number={discussion_number}",
                "-f",
                f"query={_DISCUSSION_QUERY}",
            ],
        )
        or {}
    )
    try:
        d = result["data"]["repository"]["discussion"]
    except (KeyError, TypeError):
        d = None
    if not isinstance(d, dict) or not d:
        raise NomnomError(
            f"discussion #{discussion_number} not found (or discussions are disabled for this repo)"
        )

    sections: list[tuple[str, str]] = [
        _section("discussion_meta", _format_discussion_meta(d)),
        _section("discussion_body", (d.get("body") or "").rstrip()),
        _section("answer", _format_discussion_answer(d)),
        _section("comments", _format_discussion_comments(d)),
    ]

    branch_label = f"discussion-{discussion_number}"
    return _emit_git_bundle(
        repo_name,
        "discussion",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(discussion_number),
    )


# ---------- item: commit ----------


_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def _format_commit_meta(commit: dict) -> str:
    sha = commit.get("sha", "?")
    info = commit.get("commit") or {}
    author = info.get("author") or {}
    committer = info.get("committer") or {}
    parents = (
        ", ".join((p.get("sha", "") or "")[:7] for p in (commit.get("parents") or [])) or "(none)"
    )
    stats = commit.get("stats") or {}
    return _kv_block(
        [
            ("sha", sha),
            ("short", sha[:7] if sha != "?" else "?"),
            ("url", commit.get("html_url", "")),
            ("author", f"{author.get('name', '?')} <{author.get('email', '')}>"),
            ("authored", author.get("date", "")),
            ("committer", f"{committer.get('name', '?')} <{committer.get('email', '')}>"),
            ("committed", committer.get("date", "")),
            ("parents", parents),
            (
                "stats",
                f"+{stats.get('additions', 0)} -{stats.get('deletions', 0)} "
                f"({stats.get('total', 0)})",
            ),
        ]
    )


def _format_commit_comments(comments: list) -> str:
    def head(c: dict) -> str:
        login = ((c.get("user") or {}).get("login")) or "?"
        when = c.get("created_at") or ""
        path = c.get("path") or ""
        line = c.get("line") or c.get("position")
        if path:
            return f"## {path}:{line if line is not None else '?'}  @{login} {when}".rstrip()
        return f"## @{login} {when}".rstrip()

    return _format_comment_blocks(comments, head)


def _commit_diff(root: Path, owner: str, name: str, sha: str) -> str:
    rc, out, _ = _run(["git", "show", "--format=", sha], root)
    if rc == 0:
        return out
    rc, out, _ = _run(
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/commits/{sha}",
            "-H",
            "Accept: application/vnd.github.diff",
        ],
        root,
    )
    return out if rc == 0 else ""


def cmd_item_commit(
    repo: str,
    sha: str,
    include_diff: bool,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    sha = sha.strip()
    if not _COMMIT_SHA_RE.match(sha):
        raise NomnomError(f"commit sha must be 7-40 hex chars, got {sha!r}")

    owner, name = _resolve_owner_repo(root)

    commit = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/commits/{sha}",
        ],
    )
    if not isinstance(commit, dict) or not commit:
        raise NomnomError(f"gh api /commits/{sha} returned no data")

    comments = (
        _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/commits/{sha}/comments",
                "--paginate",
            ],
        )
        or []
    )

    files_for_summary = [
        {
            "path": f.get("filename", "") or "",
            "additions": f.get("additions", 0),
            "deletions": f.get("deletions", 0),
        }
        for f in (commit.get("files") or [])
    ]

    diff_full = ""
    if include_diff:
        diff_full = _commit_diff(root, owner, name, sha)

    message = ((commit.get("commit") or {}).get("message") or "").rstrip()

    sections: list[tuple[str, str]] = [
        _section("commit_meta", _format_commit_meta(commit)),
        _section("commit_message", message),
        _section("diff_summary", _format_diff_summary(files_for_summary)),
    ]
    if include_diff:
        sections.append(_section("diff", diff_full.rstrip()))
    sections.append(_section("commit_comments", _format_commit_comments(comments)))

    changed = sorted(
        {(f.get("filename") or "") for f in (commit.get("files") or []) if f.get("filename")}
    )
    tree = render_ascii_tree(changed, repo_name) if changed else None

    sha7 = (commit.get("sha") or sha)[:7]
    branch_label = f"commit-{sha7}"
    return _emit_git_bundle(
        repo_name,
        "commit",
        branch_label,
        sections,
        tree,
        destination,
        item_id=sha7,
    )


# ---------- item: release ----------


def _format_release_meta(rel: dict) -> str:
    author = ((rel.get("author") or {}).get("login")) or "?"
    return _kv_block(
        [
            ("tag", rel.get("tag_name", "?")),
            ("name", rel.get("name", "") or "(none)"),
            ("url", rel.get("html_url", "")),
            ("author", f"@{author}"),
            ("target", rel.get("target_commitish", "")),
            ("published", rel.get("published_at", "")),
            ("created", rel.get("created_at", "")),
            ("draft", "true" if rel.get("draft") else "false"),
            ("prerelease", "true" if rel.get("prerelease") else "false"),
        ]
    )


def _format_release_assets(assets: list) -> str:
    if not assets:
        return ""
    lines: list[str] = []
    for a in assets:
        name = a.get("name", "") or "?"
        size = a.get("size", 0) or 0
        url = a.get("browser_download_url", "") or ""
        downloads = a.get("download_count", 0) or 0
        lines.append(f"{name}  ({_fmt_size(size)})  downloads:{downloads}  {url}".rstrip())
    return "\n".join(lines)


def cmd_item_release(
    repo: str,
    tag_or_id: str,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)

    tag_or_id = tag_or_id.strip()
    if not tag_or_id:
        raise NomnomError("release tag must not be empty")

    owner, name = _resolve_owner_repo(root)

    encoded_tag = urllib.parse.quote(tag_or_id, safe="")
    release = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/releases/tags/{encoded_tag}",
        ],
    )
    if not isinstance(release, dict) and tag_or_id.isdigit():
        release = _gh_api_json(
            root,
            [
                "gh",
                "api",
                f"repos/{owner}/{name}/releases/{tag_or_id}",
            ],
        )
    if not isinstance(release, dict) or not release:
        raise NomnomError(f"release {tag_or_id!r} not found")

    sections: list[tuple[str, str]] = [
        _section("release_meta", _format_release_meta(release)),
        _section("release_notes", (release.get("body") or "").rstrip()),
        _section("assets", _format_release_assets(release.get("assets") or [])),
    ]

    tag = release.get("tag_name") or tag_or_id
    branch_label = f"release-{tag}"
    return _emit_git_bundle(
        repo_name,
        "release",
        branch_label,
        sections,
        None,
        destination,
        item_id=tag,
    )


# ---------- item: workflow run / job ----------


def _format_run_meta(run: dict) -> str:
    sha = (run.get("headSha") or "")[:7]
    return _kv_block(
        [
            ("id", f"{run.get('databaseId') or run.get('id', '?')}"),
            ("number", f"{run.get('number', '?')}"),
            ("workflow", run.get("workflowName", "")),
            ("title", run.get("displayTitle", "")),
            ("url", run.get("url", "")),
            ("branch", run.get("headBranch", "")),
            ("sha", sha),
            ("event", run.get("event", "")),
            ("status", run.get("status", "")),
            ("conclusion", run.get("conclusion", "")),
            ("attempt", f"{run.get('attempt', '?')}"),
            ("created", run.get("createdAt", "")),
            ("updated", run.get("updatedAt", "")),
        ]
    )


def _format_run_jobs(jobs: list) -> str:
    if not jobs:
        return ""
    width = max((len(j.get("name", "") or "?") for j in jobs), default=0)
    lines: list[str] = []
    for j in jobs:
        name = j.get("name", "") or "?"
        status = j.get("status", "") or ""
        conclusion = j.get("conclusion", "") or ""
        url = j.get("url", "") or ""
        started = j.get("startedAt", "")
        completed = j.get("completedAt", "")
        label = conclusion or status or "?"
        lines.append(f"{label:<12} {name:<{width}}  {started} -> {completed}  {url}".rstrip())
    return "\n".join(lines)


def _format_job_meta(job: dict) -> str:
    return _kv_block(
        [
            ("id", f"{job.get('id', '?')}"),
            ("name", job.get("name", "")),
            ("run_id", f"{job.get('run_id', '?')}"),
            ("run_url", job.get("run_url", "")),
            ("url", job.get("html_url", "")),
            ("workflow", job.get("workflow_name", "")),
            ("status", job.get("status", "")),
            ("conclusion", job.get("conclusion", "")),
            ("started", job.get("started_at", "")),
            ("completed", job.get("completed_at", "")),
            ("runner", job.get("runner_name", "")),
        ]
    )


def _format_job_steps(steps: list) -> str:
    if not steps:
        return ""
    width = max((len(s.get("name", "") or "?") for s in steps), default=0)
    lines: list[str] = []
    for s in steps:
        n = s.get("name", "") or "?"
        st = s.get("status", "") or ""
        co = s.get("conclusion", "") or ""
        label = co or st or "?"
        lines.append(f"{label:<12} {n:<{width}}")
    return "\n".join(lines)


def _format_log_slice(log_text: str, max_lines_per_step: int = 200) -> str:
    if not log_text.strip():
        return ""
    groups: list[tuple[str, list[str]]] = []
    current_key: str | None = None
    for line in log_text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0]:
            key = f"{parts[0]} / {parts[1]}"
        else:
            key = current_key or "(unknown)"
        if key != current_key:
            groups.append((key, []))
            current_key = key
        groups[-1][1].append(line)

    out: list[str] = []
    for key, lines in groups:
        if len(lines) > max_lines_per_step:
            kept = lines[-max_lines_per_step:]
            out.append(f"--- {key} (last {max_lines_per_step} of {len(lines)} lines) ---")
            out.extend(kept)
        else:
            out.append(f"--- {key} ({len(lines)} lines) ---")
            out.extend(lines)
    return "\n".join(out)


def cmd_item_run(
    repo: str,
    run_id: int,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)
    _require_positive("run id", run_id)

    fields = (
        "databaseId,number,attempt,status,conclusion,event,workflowName,"
        "displayTitle,headBranch,headSha,jobs,createdAt,updatedAt,url"
    )
    rc, run_view, err = _run(
        ["gh", "run", "view", str(run_id), "--json", fields],
        root,
    )
    if rc != 0:
        raise NomnomError(f"gh run view {run_id} failed: {err.strip() or 'unknown error'}")
    try:
        run = json.loads(run_view) if run_view.strip() else {}
    except json.JSONDecodeError as e:
        raise NomnomError(f"gh run view returned invalid json: {e}") from e

    log_flag = "--log" if all_logs else "--log-failed"
    _, log_text, _ = _run(
        ["gh", "run", "view", str(run_id), log_flag],
        root,
    )
    log_section = log_text if all_logs else _format_log_slice(log_text)

    sections: list[tuple[str, str]] = [
        _section("run_meta", _format_run_meta(run)),
        _section("jobs", _format_run_jobs(run.get("jobs") or [])),
        _section("logs" if all_logs else "failed_logs", log_section),
    ]

    branch_label = f"run-{run_id}"
    return _emit_git_bundle(
        repo_name,
        "run",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(run_id),
    )


def cmd_item_job(
    repo: str,
    job_id: int,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()
    root, repo_name = _resolve_git_repo(repo)
    _require_positive("job id", job_id)

    owner, name = _resolve_owner_repo(root)

    job = _gh_api_json(
        root,
        [
            "gh",
            "api",
            f"repos/{owner}/{name}/actions/jobs/{job_id}",
        ],
    )
    if not isinstance(job, dict) or not job:
        raise NomnomError(f"gh api /actions/jobs/{job_id} returned no data")

    log_text = ""
    run_id = job.get("run_id")
    if run_id:
        log_flag = "--log" if all_logs else "--log-failed"
        _, log_text, _ = _run(
            ["gh", "run", "view", str(run_id), "--job", str(job_id), log_flag],
            root,
        )
    log_section = log_text if all_logs else _format_log_slice(log_text)

    sections: list[tuple[str, str]] = [
        _section("job_meta", _format_job_meta(job)),
        _section("steps", _format_job_steps(job.get("steps") or [])),
        _section("logs" if all_logs else "failed_logs", log_section),
    ]

    branch_label = f"job-{job_id}"
    return _emit_git_bundle(
        repo_name,
        "job",
        branch_label,
        sections,
        None,
        destination,
        item_id=str(job_id),
    )


# ---------- item: dispatcher + auto-detect ----------


ITEM_KINDS = ("pr", "issue", "discussion", "commit", "release", "run", "job")


def _classify_item_id(value: str) -> str | None:
    """Infer kind from `value`'s shape. Returns None for ambiguous numeric ids."""
    value = value.strip()
    if not value:
        return None
    if _COMMIT_SHA_RE.match(value):
        return "commit"  # hex-shaped: assume commit; a rare hex tag needs `item release`
    if not value.isdigit():
        return "release"
    return None


def _probe_numeric_id(
    root: Path,
    owner: str,
    name: str,
    n: int,
) -> list[tuple[str, str]]:
    """Probe /issues/{n} and /actions/runs/{n} in parallel. Returns [(kind, label)].

    /issues/{n} serves both issues and PRs (PRs have a `pull_request` key),
    so we don't need a separate /pulls/{n} fetch.
    """
    results: dict[str, Any] = {"issue": None, "run": None}

    def _fetch(key: str, path: str) -> None:
        rc, out, _ = _run(
            ["gh", "api", f"repos/{owner}/{name}/{path}"],
            root,
        )
        if rc != 0 or not out.strip():
            return
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return
        if isinstance(data, dict):
            results[key] = data

    threads = [
        threading.Thread(target=_fetch, args=("issue", f"issues/{n}")),
        threading.Thread(target=_fetch, args=("run", f"actions/runs/{n}")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    matches: list[tuple[str, str]] = []
    issue = results["issue"]
    if isinstance(issue, dict):
        title = issue.get("title") or ""
        if isinstance(issue.get("pull_request"), dict):
            matches.append(("pr", title))
        else:
            matches.append(("issue", title))
    run = results["run"]
    if isinstance(run, dict):
        label = run.get("name") or run.get("display_title") or run.get("workflow_name") or ""
        matches.append(("run", label))
    return matches


def _parse_item_int(kind: str, ident: str) -> int:
    try:
        return int(ident)
    except (TypeError, ValueError) as e:
        raise NomnomError(f"invalid {kind} id: {ident!r}") from e


def _dispatch_item_kind(
    repo: str,
    kind: str,
    ident: str,
    include_diff: bool,
    all_logs: bool,
    destination: Destination,
) -> int:
    if kind == "pr":
        return cmd_item_pr(
            repo,
            _parse_item_int("pr", ident),
            include_diff,
            destination,
        )
    if kind == "issue":
        return cmd_item_issue(
            repo,
            _parse_item_int("issue", ident),
            destination,
        )
    if kind == "discussion":
        return cmd_item_discussion(
            repo,
            _parse_item_int("discussion", ident),
            destination,
        )
    if kind == "commit":
        return cmd_item_commit(repo, ident, include_diff, destination)
    if kind == "release":
        return cmd_item_release(repo, ident, destination)
    if kind == "run":
        return cmd_item_run(
            repo,
            _parse_item_int("run", ident),
            all_logs,
            destination,
        )
    if kind == "job":
        return cmd_item_job(
            repo,
            _parse_item_int("job", ident),
            all_logs,
            destination,
        )
    raise NomnomError(f"unknown item kind: {kind!r}")


def cmd_item(
    repo: str,
    kind_or_id: str,
    ident: str | None = None,
    include_diff: bool = False,
    all_logs: bool = False,
    destination: Destination = Destination.FILE,
) -> int:
    _require_gh()

    if kind_or_id in ITEM_KINDS:
        kind = kind_or_id
        if ident is None:
            if kind == "pr":
                return cmd_item_pr(repo, None, include_diff, destination)
            raise NomnomError(f"`item {kind}` requires an id")
        return _dispatch_item_kind(
            repo,
            kind,
            ident,
            include_diff,
            all_logs,
            destination,
        )

    if ident is not None:
        raise NomnomError(f"unknown kind {kind_or_id!r}; valid: {', '.join(ITEM_KINDS)}")

    value = kind_or_id.strip()
    if not value:
        raise NomnomError("item id required")

    inferred = _classify_item_id(value)
    if inferred == "commit":
        return cmd_item_commit(repo, value, include_diff, destination)
    if inferred == "release":
        return cmd_item_release(repo, value, destination)

    if not value.isdigit():
        raise NomnomError(f"could not infer kind from {value!r}")

    n = int(value)
    root, _ = _resolve_git_repo(repo)
    owner, name = _resolve_owner_repo(root)
    matches = _probe_numeric_id(root, owner, name, n)
    if not matches:
        raise NomnomError(f"no PR, issue, or workflow run found for #{n}")
    if len(matches) > 1:
        opts = " / ".join(f"{k} (#{n}: {label})" for k, label in matches)
        raise NomnomError(
            f"ambiguous: #{n} matches multiple kinds: {opts}. "
            f"Disambiguate with `nomnom item <kind> {n}`"
        )
    kind = matches[0][0]
    return _dispatch_item_kind(
        repo,
        kind,
        value,
        include_diff,
        all_logs,
        destination,
    )
