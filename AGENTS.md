# Working on Hilait

Read [docs/CODEBASE.md](docs/CODEBASE.md) first: it maps the architecture,
stored files, APIs, and the security invariants (section 14) that changes
must preserve.

For every change:

1. Update `main` before starting, and work on a branch.
2. Add or update tests under `tests/` first, then make the change.
3. Run the tests of what you changed: `python -m pytest -q tests/<file>`
   (install with `python -m pip install -e '.[test]'`). All of them together take
   about ten minutes: GitHub runs them, once, on the finished version.
   Rebuild the terminal bundle with `npm ci && npm run build` only if
   `src/hilait/static/terminal-entry.js` or xterm dependencies changed.
4. Update `README.md` for user-facing behaviour and `docs/CODEBASE.md` for
   architecture, API, storage, or invariant changes.
5. Commit with a short imperative subject (matching the existing history), and
   open a pull request. Until the version is finished, the last commit of each push
   has `[skip ci]` in its message. Use only example names and addresses, everywhere.
6. Do not repair anything else that you find. Tell the owner, and never describe a
   security problem in public.

For a release:

1. Bump the version in both `pyproject.toml` and `src/hilait/__init__.py`
   (static assets are cache-busted by version), and add the version with its
   user-facing changes at the top of `releases.json` (shown in
   Settings → Updates).
2. Push the last commit by itself, without `[skip ci]`. Go on only when all tests
   passed on exactly this commit.
3. Move `main` forward to this commit, without a merge commit. Add one commit, with
   `[skip ci]`, that records the full hash of the tested commit as `commit` for the
   version in `releases.json`, and push both together: the in-app updater installs
   releases by commit.
