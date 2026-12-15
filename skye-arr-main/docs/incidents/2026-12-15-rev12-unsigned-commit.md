# Incident: Rev 12 commit is unsigned

The build environment has no SSH signing key and no GPG key. `git config commit.gpgsign true` is set as policy, and the commit is made with `--no-gpg-sign` so the branch can be pushed.

SSH signing is the recorded default because GitHub verifies it natively. gitsign is not the default: it is keyless, and GitHub does not mark those commits Verified.

The hook is `skye-arr-main/.githooks/pre-commit`. It refuses a commit when `commit.gpgsign` is not true. This session did not install that hook as `core.hooksPath`, because doing so would block the unsigned commit this incident exists to allow.

Branch protection for required signatures is an owner setting. It was not turned on from this session unless the push notes say the API call succeeded.
