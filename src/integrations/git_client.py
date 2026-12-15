"""Git client — wrapper for git operations.

Provides high-level methods for:
- Creating branches
- Applying code changes
- Committing changes
- Creating pull requests
"""

from __future__ import annotations

import asyncio
import base64
import re
from pathlib import Path
from typing import TYPE_CHECKING

from git import Repo

from src.utils.logger import get_logger

if TYPE_CHECKING:
    from src.integrations.github_client import GitHubClient

logger = get_logger(__name__)


class GitClient:
    """High-level git operations client.

    Wraps GitPython to provide async-friendly methods for
    branch management, committing, and PR creation.
    """

    def __init__(
        self,
        repo_path: Path,
        remote_name: str = "origin",
        default_branch: str = "main",
        github_client: GitHubClient | None = None,
    ) -> None:
        """Initialize the git client.

        Args:
            repo_path: Path to the git repository.
            remote_name: Name of the remote.
            default_branch: Default branch name.
            github_client: GitHub App client. When given, branches are pushed
                with an installation token and pull requests are opened through
                the API; without it, pushes use the credentials git already has
                and a pull request can only be linked, not created.
        """
        self.repo_path = repo_path
        self.remote_name = remote_name
        self.default_branch = default_branch
        self.github_client = github_client
        self._repo: Repo | None = None

        logger.info("Git client initialized", repo_path=str(repo_path))

    @property
    def repo(self) -> Repo:
        """Get or initialize the git repository."""
        if self._repo is None:
            self._repo = Repo(self.repo_path)
        return self._repo

    async def create_branch(self, branch_name: str, base_branch: str | None = None) -> str:
        """Create a new branch.

        Args:
            branch_name: Name of the new branch.
            base_branch: Base branch to create from (default: default_branch).

        Returns:
            The created branch name.
        """
        base = base_branch or self.default_branch

        try:
            # Checkout base branch
            self.repo.git.checkout(base)

            # Create and checkout new branch
            self.repo.git.checkout("-b", branch_name)

            logger.info("Created branch", branch=branch_name, base=base)
            return branch_name

        except Exception as e:
            logger.error("Failed to create branch", branch=branch_name, error=str(e))
            raise

    async def apply_fix(
        self,
        file_path: str,
        old_code: str,
        new_code: str,
    ) -> bool:
        """Apply a code fix to a file.

        Args:
            file_path: Path to the file (relative to repo root).
            old_code: Code to replace.
            new_code: Replacement code.

        Returns:
            True if fix was applied.
        """
        from pathlib import Path

        relative_path = Path(file_path)
        full_path = (self.repo_path / relative_path).resolve()
        if relative_path.is_absolute() or not full_path.is_relative_to(self.repo_path.resolve()):
            logger.error("Refusing fix outside repository", file=file_path)
            return False

        original_content: str | None = None
        try:
            content = full_path.read_text()
            original_content = content

            if old_code not in content:
                logger.warning(
                    "Old code not found in file",
                    file=file_path,
                )
                return False

            # A stale or broad code excerpt must never silently patch the first
            # of several matches. Ask the fixer to regenerate a more precise
            # change when the anchor is ambiguous.
            occurrences = content.count(old_code)
            if occurrences != 1:
                logger.warning("Fix anchor is not unique", file=file_path, matches=occurrences)
                return False

            new_content = content.replace(old_code, new_code, 1)
            full_path.write_text(new_content)

            # Catch whitespace/conflict-marker mistakes before a fix is
            # committed or published.
            self.repo.git.diff("--check", "--", file_path)

            logger.info("Applied fix", file=file_path)
            return True

        except Exception as e:
            if original_content is not None:
                try:
                    full_path.write_text(original_content)
                except OSError:
                    logger.error("Failed to restore file after rejected fix", file=file_path)
            logger.error("Failed to apply fix", file=file_path, error=str(e))
            return False

    async def commit(
        self,
        message: str,
        author: str | None = None,
        paths: list[str] | None = None,
    ) -> str:
        """Commit staged changes.

        Args:
            message: Commit message.
            author: Author name (optional).

        Returns:
            Commit hash.
        """
        try:
            # Stage only files generated by this fix. The pipeline runs fixes
            # in an isolated snapshot, and path-scoped staging adds another
            # guard against capturing scanner/tool side effects.
            if paths:
                self.repo.git.add("--", *paths)
            else:
                self.repo.git.add("-A")

            # Commit
            if author:
                self.repo.git.commit("-m", message, "--author", author)
            else:
                self.repo.git.commit("-m", message)

            commit_hash = self.repo.head.commit.hexsha
            logger.info("Committed changes", hash=commit_hash[:7], message=message[:50])

            return commit_hash

        except Exception as e:
            logger.error("Failed to commit", error=str(e))
            raise

    async def discard_fix(self, base_branch: str, paths: list[str]) -> None:
        """Discard an uncommitted fix from its isolated run branch."""
        if paths:
            self.repo.git.checkout(base_branch, "--", *paths)
        self.repo.git.checkout(base_branch)

    def _remote_slug(self) -> tuple[str, str] | None:
        """Derive the owner/repo pair from the remote URL.

        Handles the https and ssh forms GitHub uses:
            https://github.com/owner/repo.git
            git@github.com:owner/repo.git

        Returns:
            (owner, repo), or None when the remote is missing or not GitHub.
        """
        try:
            url = self.repo.remotes[self.remote_name].url
        except (IndexError, AttributeError):
            return None

        match = re.search(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?$", url)
        if not match:
            return None
        return match.group(1), match.group(2)

    async def push(self, branch_name: str | None = None, attempts: int = 3) -> bool:
        """Push branch to remote.

        With a GitHub App client configured, the push is authenticated with a
        short-lived installation token, so it does not depend on credentials
        being stored in the working copy.

        A push is retried on failure: TLS handshakes to GitHub fail
        intermittently on some networks ("GnuTLS, handshake failed"), and a
        push is safe to repeat — sending an already-sent ref is a no-op.

        Args:
            branch_name: Branch to push (default: current branch).
            attempts: How many times to try before giving up.

        Returns:
            True if push succeeded.
        """
        branch = branch_name or self.repo.active_branch.name

        for attempt in range(1, attempts + 1):
            try:
                if self.github_client:
                    slug = self._remote_slug()
                    if not slug:
                        logger.error(
                            "Cannot push with an installation token: remote is not a GitHub repository",
                            remote=self.remote_name,
                        )
                        return False

                    token = await self.github_client._get_installation_token()
                    owner, repo = slug

                    # The token travels in a one-off request header, not in the
                    # URL. A token embedded in the URL gets written to the
                    # credential store by git's helper, leaving a live
                    # credential in a plaintext file — and that stale entry,
                    # which is scoped to one repository and expires within the
                    # hour, then hijacks later pushes to other repositories.
                    #
                    # The header is passed through GIT_CONFIG_* environment
                    # variables rather than `-c`, which would put the token in
                    # the process command line where `ps` can read it.
                    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
                    env = {
                        "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
                    }
                    with self.repo.git.custom_environment(**env):
                        self.repo.git.push(
                            f"https://github.com/{owner}/{repo}.git",
                            f"{branch}:{branch}",
                        )
                else:
                    self.repo.git.push(self.remote_name, branch)

                logger.info("Pushed branch", branch=branch, attempt=attempt)
                return True

            except Exception as e:
                if attempt == attempts:
                    logger.error(
                        "Failed to push",
                        branch=branch,
                        attempts=attempts,
                        error=str(e),
                    )
                    return False
                logger.warning(
                    "Push failed, retrying",
                    branch=branch,
                    attempt=attempt,
                    error=str(e).splitlines()[-1] if str(e) else "",
                )
                await asyncio.sleep(2 * attempt)

        return False

    async def create_pull_request(
        self,
        branch_name: str,
        title: str,
        body: str,
        base_branch: str | None = None,
    ) -> str:
        """Push a branch and open a pull request for it.

        With a GitHub App client, the pull request is created through the API
        and its URL returned. Without one the branch is still pushed, and the
        URL returned is GitHub's "compare" link, which opens the pull request
        form for a human — not a pull request that already exists.

        Args:
            branch_name: Source branch.
            title: PR title.
            body: PR description.
            base_branch: Target branch (default: default_branch).

        Returns:
            Pull request URL, or "" when the branch could not be pushed.
        """
        base = base_branch or self.default_branch

        if not await self.push(branch_name):
            logger.error("Not opening a pull request: the branch was not pushed", branch=branch_name)
            return ""

        slug = self._remote_slug()
        if not slug:
            logger.warning(
                "Cannot open a pull request: remote is not a GitHub repository",
                remote=self.remote_name,
            )
            return ""

        owner, repo = slug

        if self.github_client:
            try:
                pr = await self.github_client.create_pull_request(
                    owner=owner,
                    repo=repo,
                    title=title,
                    body=body,
                    head=branch_name,
                    base=base,
                )
                logger.info("Opened pull request", url=pr["html_url"], number=pr["number"])
                return pr["html_url"]
            except Exception as e:
                logger.error("Failed to open pull request", branch=branch_name, error=str(e))
                return ""

        url = f"https://github.com/{owner}/{repo}/compare/{base}...{branch_name}?expand=1"
        logger.warning(
            "No GitHub App configured: returning a compare link instead of an opened pull request",
            url=url,
        )
        return url

    async def checkout(self, branch_name: str) -> bool:
        """Checkout a branch.

        Args:
            branch_name: Branch to checkout.

        Returns:
            True if checkout succeeded.
        """
        try:
            self.repo.git.checkout(branch_name)
            logger.debug("Checked out branch", branch=branch_name)
            return True

        except Exception as e:
            logger.error("Failed to checkout", branch=branch_name, error=str(e))
            return False

    async def get_current_branch(self) -> str:
        """Get the current branch name.

        Returns:
            Current branch name.
        """
        return self.repo.active_branch.name

    async def get_file_content(self, file_path: str, ref: str = "HEAD") -> str | None:
        """Get file content at a specific ref.

        Args:
            file_path: Path to the file.
            ref: Git ref (default: HEAD).

        Returns:
            File content or None if not found.
        """
        try:
            blob = self.repo.commit(ref).tree / file_path
            return blob.data_stream.read().decode("utf-8", errors="replace")
        except (KeyError, TypeError):
            return None

    async def diff(self, ref1: str = "HEAD", ref2: str | None = None) -> str:
        """Get diff between two refs.

        Args:
            ref1: First ref (default: HEAD).
            ref2: Second ref (default: working directory).

        Returns:
            Diff as string.
        """
        try:
            if ref2:
                return self.repo.git.diff(ref1, ref2)
            else:
                return self.repo.git.diff(ref1)
        except Exception as e:
            logger.error("Failed to get diff", error=str(e))
            return ""
