# Safe Commit Helper

Helps draft concise Conventional Commits messages from your staged `git diff`.

## Workflow

1. Inspect `git diff --staged --stat` to summarize changed files.
2. Propose a commit message using `feat:`, `fix:`, `docs:`, or `refactor:` prefixes.
3. Ask the user to confirm before running `git commit`.
