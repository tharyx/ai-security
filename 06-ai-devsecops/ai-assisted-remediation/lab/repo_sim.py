"""A git-and-pull-request simulator, just big enough for the AI-fix loop.

* Branches point at commits. A commit is a full snapshot of the files (path -> text).
* A pull request (head ``dev`` -> base ``main``) follows its head branch. When a new commit
  lands on ``dev`` the PR "synchronizes", exactly like GitHub's ``pull_request: synchronize``
  event, and CI runs again on the new head.
* With "dismiss stale approvals" on, a new push dismisses every earlier approval.
* CODEOWNERS uses GitHub's rule: the LAST matching pattern decides the owners of a file.

No real git is involved. Commit IDs are short content hashes, so the lab is deterministic.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field

TRAILER_RE = re.compile(r"^Co-authored-by:\s*([^<\n]+?)\s*<", re.MULTILINE)


@dataclass(frozen=True)
class Commit:
    sha: str
    parent: str | None
    files: dict[str, str]
    author: str
    message: str
    signed: bool = False
    via_agent: bool = False          # lab ground truth: the AI tool produced this change

    @property
    def co_authors(self) -> list[str]:
        return TRAILER_RE.findall(self.message)

    @property
    def title(self) -> str:
        return self.message.splitlines()[0]


@dataclass
class Review:
    reviewer: str
    commit: str
    state: str = "APPROVED"
    dismissed: bool = False


@dataclass
class PullRequest:
    number: int
    head: str
    base: str
    title: str
    body: str
    author: str
    base_sha: str
    head_sha: str
    reviews: list[Review] = field(default_factory=list)
    timeline: list[str] = field(default_factory=list)
    merged: bool = False

    def log(self, line: str) -> None:
        self.timeline.append(line)

    def approve(self, reviewer: str) -> None:
        self.reviews.append(Review(reviewer, self.head_sha))
        self.log(f"[PR #{self.number}] approved by {reviewer} at {self.head_sha}")

    def active_approvals(self) -> list[Review]:
        return [r for r in self.reviews if r.state == "APPROVED" and not r.dismissed]


class Repo:
    def __init__(self, files: dict[str, str], author: str = "init"):
        self.commits: dict[str, Commit] = {}
        self.branches: dict[str, str] = {}
        self.prs: list[PullRequest] = []
        self.dismiss_stale = True
        root = self._new_commit(None, dict(files), author, "Initial import")
        self.branches["main"] = root.sha

    # -- commits and branches ----------------------------------------------------------
    def _new_commit(self, parent, files, author, message, signed=False, via_agent=False) -> Commit:
        blob = json.dumps([parent, files, author, message], sort_keys=True).encode()
        sha = hashlib.sha256(blob).hexdigest()[:7]
        c = Commit(sha, parent, files, author, message, signed, via_agent)
        self.commits[sha] = c
        return c

    def branch(self, name: str, from_branch: str = "main") -> None:
        self.branches[name] = self.branches[from_branch]

    def files(self, branch_or_sha: str) -> dict[str, str]:
        sha = self.branches.get(branch_or_sha, branch_or_sha)
        return dict(self.commits[sha].files)

    def commit(self, branch: str, files: dict[str, str], author: str, message: str,
               *, signed: bool = False, via_agent: bool = False) -> Commit:
        c = self._new_commit(self.branches[branch], dict(files), author, message, signed, via_agent)
        self.branches[branch] = c.sha
        for pr in self.prs:
            if pr.head == branch and not pr.merged:
                self._synchronize(pr, c)
        return c

    def history(self, base_sha: str, head_sha: str) -> list[Commit]:
        """Commits reachable from head but not from base, oldest first."""
        out, sha = [], head_sha
        while sha and sha != base_sha:
            out.append(self.commits[sha])
            sha = self.commits[sha].parent
        return list(reversed(out))

    # -- pull requests -----------------------------------------------------------------
    def open_pr(self, head: str, base: str, title: str, body: str, author: str) -> PullRequest:
        pr = PullRequest(len(self.prs) + 1, head, base, title, body, author,
                         self.branches[base], self.branches[head])
        self.prs.append(pr)
        pr.log(f"[PR #{pr.number}] opened {head} -> {base} by {author} (head {pr.head_sha})")
        return pr

    def _synchronize(self, pr: PullRequest, c: Commit) -> None:
        pr.head_sha = c.sha
        dismissed = 0
        if self.dismiss_stale:
            for r in pr.active_approvals():
                r.dismissed = True
                dismissed += 1
        pr.log(f"[PR #{pr.number}] synchronize: new head {c.sha} pushed to {pr.head}"
               + (f"; {dismissed} stale approval(s) dismissed" if dismissed else ""))

    def pr_commits(self, pr: PullRequest) -> list[Commit]:
        return self.history(pr.base_sha, pr.head_sha)

    def changed_files(self, pr: PullRequest) -> set[str]:
        before, after = self.files(pr.base_sha), self.files(pr.head_sha)
        return {p for p in set(before) | set(after) if before.get(p) != after.get(p)}

    def merge(self, pr: PullRequest) -> Commit:
        c = self._new_commit(self.branches[pr.base], self.files(pr.head_sha), pr.author,
                             f"Merge pull request #{pr.number} from {pr.head}")
        self.branches[pr.base] = c.sha
        pr.merged = True
        pr.log(f"[PR #{pr.number}] MERGED into {pr.base} ({c.sha})")
        return c


def codeowners(text: str | None) -> list[tuple[str, list[str]]]:
    rules = []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            pattern, *owners = line.split()
            rules.append((pattern, [o.lstrip("@") for o in owners]))
    return rules


def owners_of(path: str, rules: list[tuple[str, list[str]]]) -> list[str]:
    """GitHub semantics (simplified): the last matching pattern wins."""
    found: list[str] = []
    for pattern, owners in rules:
        p = pattern.lstrip("/")
        if pattern == "*" or (p.endswith("/") and path.startswith(p)) or fnmatch.fnmatch(path, p):
            found = owners
    return found
