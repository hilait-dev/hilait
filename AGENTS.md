# Working on Hilait

Read [docs/CODEBASE.md](docs/CODEBASE.md) first: it maps the architecture,
stored files, APIs, and the security invariants (section 14) that changes
must preserve.

For every change:

1. Update `main` before starting, and work on a branch.
2. Add or update tests under `tests/` first, then make the change.
3. Run `python -m pytest -q` (install with `python -m pip install -e '.[test]'`).
   Rebuild the terminal bundle with `npm ci && npm run build` only if
   `src/hilait/static/terminal-entry.js` or xterm dependencies changed.
4. Update `README.md` for user-facing behaviour and `docs/CODEBASE.md` for
   architecture, API, storage, or invariant changes.
5. Commit with a short imperative subject (matching the existing history), and
   open a pull request. Use only example names and addresses, everywhere.

For a release:

1. Bump the version in both `pyproject.toml` and `src/hilait/__init__.py`
   (static assets are cache-busted by version), and add the version with its
   user-facing changes at the top of `releases.json` (shown in
   Settings → Updates).
2. Merge into `main`. Then record that commit's full hash as `commit` for the
   version in `releases.json`, and push again: the in-app updater installs
   releases by commit.
