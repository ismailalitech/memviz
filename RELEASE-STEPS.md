# Release steps (owner)

0. Names: the PyPI project is `memviz-mcu` (`memviz` belongs to another project, LA-10/MemViz). The
   import package is `memviz_mcu`; the commands are `memviz` and `memviz-mcu`; the repo stays `memviz`.
   `memviz-mcu` was free on 2026-12-24; check again before publishing.
1. Create a PyPI account (pypi.org) with 2FA; same on test.pypi.org if you want a dry run.
2. The GitHub repo is ismailalitech/memviz; check that master is pushed.
3. On PyPI: Account -> Publishing -> add a pending publisher: project name `memviz-mcu`, owner
   `ismailalitech`, repo `memviz`, workflow `release.yml`, environment `pypi`.
4. On GitHub: Settings -> Environments -> create `pypi` (optionally require your approval).
5. Tag and push: `git tag v0.3.0 && git push origin v0.3.0`. The workflow builds, runs twine check
   and publishes through trusted publishing (no token stored).
6. Verify: `pipx install memviz-mcu==0.3.0 && memviz --version`.
Manual alternative: `python -m build && twine upload dist/*` with your own API token.
