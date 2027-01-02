# How to contribute

We'd love to accept your patches and contributions to this project.

## Before you begin

### Sign our Contributor License Agreement

Contributions to this project must be accompanied by a
[Contributor License Agreement](https://cla.developers.google.com/about) (CLA).
You (or your employer) retain the copyright to your contribution; this simply
gives us permission to use and redistribute your contributions as part of the
project.

If you or your current employer have already signed the Google CLA (even if it
was for a different project), you probably don't need to do it again.

Visit <https://cla.developers.google.com/> to see your current agreements or to
sign a new one.

### Review our community guidelines

This project follows
[Google's Open Source Community Guidelines](https://opensource.google/conduct/).

## Contribution process

### Code reviews

All submissions, including submissions by project members, require review. We
use GitHub pull requests for this purpose. Consult
[GitHub Help](https://help.github.com/articles/about-pull-requests/) for more
information on using pull requests.

### Git hygiene and pull request scope

This repository uses linear history (rebase and merge), so every commit in a
pull request lands directly on `main`. Keep pull requests clean and focused:

- Keep each pull request focused on one logical change. Do not mix unrelated
  bug fixes, features, drive-by refactors, or formatting changes in the same
  PR.
- Use 1 commit for most changes, or a small stack of up to 10 self-contained
  logical commits where each commit builds and passes tests on its own.
- Keep history linear. Update your branch with `git rebase` instead of
  `git merge main`.
- Fold review fixes, lint fixes, and `fixup!`/`squash!`/`WIP` commits back
  into the commit they belong to with `git rebase -i` before merging, and drop
  empty commits.
- Start each commit subject with `<area>: <summary>` (for example,
  `node: reject expired router leases`) or a Conventional Commit prefix
  `<type>(<scope>): <summary>` (for example,
  `fix(llmgateway): keep explicit Gemini thinking budget of zero`). Aim for 72
  characters or fewer (100 max) and leave a blank line before any body text.
- Leave editor swap files, local `.env` or keystore files, and build outputs
  under `bin/` or `dist/` out of git.

Rebase and tidy your commits before pushing:

```bash
git fetch upstream && git rebase upstream/main
git rebase -i upstream/main
```

For build, test, and local development instructions, see
[site/content/docs/contributing/_index.md](site/content/docs/contributing/_index.md)
and [AGENTS.md](AGENTS.md).
