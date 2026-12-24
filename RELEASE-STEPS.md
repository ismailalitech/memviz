# Release steps (owner)

0. Name check: the PyPI name `memviz` is already taken by another project (LA-10/MemViz, 1.2.3).
   Pick a new distribution name first (for example `memviz-mcu`, `memviz-elf`, both free on
   2026-12-24), change `name` in pyproject.toml, `pip install` lines in README/action.yml, and keep
   the console script `memviz` if you like. Also update the repo owner/name in `action.yml` examples.
1. Create a PyPI account (pypi.org) with 2FA; same on test.pypi.org if you want a dry run.
2. Create the GitHub repo (ismailalitech/memviz), push master and the branch.
3. On PyPI: Account -> Publishing -> add a pending publisher: project name, owner, repo,
   workflow `release.yml`, environment `pypi`.
4. On GitHub: Settings -> Environments -> create `pypi` (optionally require your approval).
5. Tag and push: `git tag v0.3.0 && git push origin v0.3.0`. The workflow builds, runs twine check
   and publishes through trusted publishing (no token stored).
6. Verify: `pip install <name>==0.3.0 && memviz --version`.
Manual alternative: `python -m build && twine upload dist/*` with your own API token.
