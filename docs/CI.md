# memviz in CI: memory budgets and size diffs

Two commands are made for build pipelines:

- `memviz report` prints how much Flash and RAM a build uses and fails the job when a budget is
  exceeded.
- `memviz diff` compares the build of a pull request with the build of its base branch and can
  fail the job when a region or section grew more than allowed.

Both read the linked ELF. Pass the linker map as well (`-Wl,-Map=build/app.map` for GNU ld). The
map gives the region sizes and says which object file each byte came from.

## Exit codes

| code | meaning |
|---|---|
| 0 | report or diff written, all limits kept |
| 1 | usage error or unreadable input (unknown option, missing ELF, unknown budget name) |
| 2 | a `--budget` or a `--fail-on-growth` limit is exceeded |

The report is written before the exit code is returned, so the step summary and the comment
are complete when the job fails. A line that names the exceeded limit also goes to stderr.

## Limits

```sh
memviz report --elf build/app.elf --map build/app.map \
  --budget flash=90% --budget ram=80% --budget .bss=16K
memviz diff base/app.elf build/app.elf --map-old base/app.map --map-new build/app.map \
  --fail-on-growth flash=1K --fail-on-growth ram=0
```

- `NAME` is `flash`, `ram`, a region name from the linker script (`FLASH`, `RAM`, `ER_IROM1`) or
  a section name (`.bss`, `.noinit`). A name that matches nothing is a usage error (exit code 1),
  so a typing error cannot turn a budget off.
- `--budget` values: a percentage of the region size (`90%`, needs `--map` or `--ld`) or bytes
  (`4096`, `0x1000`, `16K`, `1M`, K = 1024). The budget is exceeded when the use is above the value.
- `--fail-on-growth` values: the allowed growth in bytes (`1K`, `0` for no growth at all) or as a
  percentage of the old size (`2%`). A build that got smaller never exceeds a growth limit.

## GitHub Actions

The workflow below builds the firmware, writes the report to the job summary, keeps the ELF and
map as an artifact, and on pull requests compares against the latest successful build of the
base branch and keeps one comment up to date. It expects the build to produce `build/app.elf`
and `build/app.map`. Change the build step and the two paths to match your project.

```yaml
# .github/workflows/firmware-size.yml
name: firmware-size

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  actions: read          # download the artifact of the base build
  pull-requests: write   # write the comment

jobs:
  size:
    runs-on: ubuntu-latest
    env:
      GH_TOKEN: ${{ github.token }}
    steps:
      - uses: actions/checkout@v4

      - name: Install the toolchain and memviz
        run: |
          sudo apt-get update
          sudo apt-get install -y gcc-arm-none-eabi
          pip install memviz-mcu

      - name: Build the firmware
        run: make -j"$(nproc)"

      - name: Memory report with budgets
        id: report
        run: |
          rc=0
          memviz report --elf build/app.elf --map build/app.map \
            --budget flash=90% --budget ram=80% \
            --format md >> "$GITHUB_STEP_SUMMARY" || rc=$?
          echo "rc=$rc" >> "$GITHUB_OUTPUT"

      - name: Keep the ELF and the map
        uses: actions/upload-artifact@v4
        with:
          name: firmware-size
          path: |
            build/app.elf
            build/app.map

      - name: Download the build of the base branch
        id: base
        if: github.event_name == 'pull_request'
        run: |
          run_id=$(gh run list --workflow firmware-size.yml --branch "$GITHUB_BASE_REF" \
            --event push --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')
          if [ -n "$run_id" ] && gh run download "$run_id" --name firmware-size --dir base; then
            echo "found=yes" >> "$GITHUB_OUTPUT"
          else
            echo "No build of $GITHUB_BASE_REF to compare with." >> "$GITHUB_STEP_SUMMARY"
          fi

      - name: Size diff against the base branch
        id: diff
        if: steps.base.outputs.found == 'yes'
        run: |
          rc=0
          memviz diff base/app.elf build/app.elf \
            --map-old base/app.map --map-new build/app.map \
            --fail-on-growth flash=1K --fail-on-growth ram=0 \
            --format md -o size-diff.md || rc=$?
          echo "rc=$rc" >> "$GITHUB_OUTPUT"
          cat size-diff.md >> "$GITHUB_STEP_SUMMARY"

      - name: Update the pull request comment
        if: steps.base.outputs.found == 'yes' && github.event.pull_request.head.repo.full_name == github.repository
        env:
          PR: ${{ github.event.pull_request.number }}
        run: |
          marker='<!-- memviz-size -->'
          {
            echo "$marker"
            echo "### Firmware size against \`$GITHUB_BASE_REF\`"
            echo
            cat size-diff.md
          } > comment.md
          id=$(gh api "repos/$GITHUB_REPOSITORY/issues/$PR/comments" --paginate \
            --jq '.[] | select(.body | startswith("<!-- memviz-size -->")) | .id' | head -n 1)
          if [ -n "$id" ]; then
            gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -F body=@comment.md
          else
            gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$PR/comments" -F body=@comment.md
          fi

      - name: Fail on budget or growth
        env:
          REPORT_RC: ${{ steps.report.outputs.rc }}
          DIFF_RC: ${{ steps.diff.outputs.rc }}
        run: |
          echo "memviz report exit code: $REPORT_RC, memviz diff exit code: ${DIFF_RC:-not run}"
          test "$REPORT_RC" -eq 0
          test "${DIFF_RC:-0}" -eq 0
```

Notes

- `pip install memviz-mcu` needs the package on PyPI. Until it is published, install it from a
  checkout or a wheel instead, for example `pip install ./tools/memviz`.
- The report and diff steps store the exit code and do not fail on their own. The last step
  fails the job, after the summary, the artifact and the comment are written.
- The comment is found again by its first line, the hidden marker `<!-- memviz-size -->`, and
  is updated in place, so a pull request carries one size comment however many times it is
  pushed.
- The base build is the latest successful `push` run of this workflow on the base branch. If the
  pull request branch is behind the base branch, the diff also shows what the base gained since
  the branch point. Rebase or merge the base branch to remove that.
- For pull requests from forks the token is read-only, so the comment step is skipped there. The
  diff is still in the job summary.
- A pull request comment holds 65,536 characters. `--top N` (default 20) limits the symbol table,
  and the file table of a diff lists changed files only.
- File names match between the two builds when both are built at the same path, which is the
  case for two runs of the same workflow.
- Without a map, drop `--map`, `--map-old` and `--map-new` and pass `--ld link.ld` to both
  commands. Per-file numbers then come from DWARF (build with `-g`).

## GitLab CI

The same flow for GitLab: build, report with budgets, and on merge request pipelines a diff
against the last successful build of the target branch, kept as one merge request note.

```yaml
# .gitlab-ci.yml
stages: [build, size]

workflow:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

build:
  stage: build
  image: debian:bookworm
  script:
    - apt-get update && apt-get install -y make gcc-arm-none-eabi libnewlib-arm-none-eabi
    - make -j"$(nproc)"
  artifacts:
    paths:
      - build/app.elf
      - build/app.map

size:
  stage: size
  image: python:3.12
  needs: [build]
  script:
    - apt-get update && apt-get install -y curl jq
    - pip install memviz-mcu
    - report_rc=0
    - memviz report --elf build/app.elf --map build/app.map
        --budget flash=90% --budget ram=80%
        --format md -o size-report.md || report_rc=$?
    - cat size-report.md
    - diff_rc=0
    - |
      if [ -n "$CI_MERGE_REQUEST_IID" ]; then
        base="$CI_API_V4_URL/projects/$CI_PROJECT_ID/jobs/artifacts/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME/raw/build"
        mkdir -p base
        if curl --fail --silent --location --header "JOB-TOKEN: $CI_JOB_TOKEN" "$base/app.elf?job=build" -o base/app.elf &&
           curl --fail --silent --location --header "JOB-TOKEN: $CI_JOB_TOKEN" "$base/app.map?job=build" -o base/app.map; then
          memviz diff base/app.elf build/app.elf \
            --map-old base/app.map --map-new build/app.map \
            --fail-on-growth flash=1K --fail-on-growth ram=0 \
            --format md -o size-diff.md || diff_rc=$?
          cat size-diff.md
          if [ -n "$MEMVIZ_NOTE_TOKEN" ]; then
            { echo '<!-- memviz-size -->'; echo "### Firmware size against \`$CI_MERGE_REQUEST_TARGET_BRANCH_NAME\`"; echo; cat size-diff.md; } > note.md
            notes="$CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes"
            id=$(curl --fail --silent --header "PRIVATE-TOKEN: $MEMVIZ_NOTE_TOKEN" "$notes?per_page=100" |
              jq -r '[.[] | select(.body | startswith("<!-- memviz-size -->"))][0].id // empty')
            if [ -n "$id" ]; then
              curl --fail --silent --request PUT --header "PRIVATE-TOKEN: $MEMVIZ_NOTE_TOKEN" --data-urlencode "body@note.md" "$notes/$id" > /dev/null
            else
              curl --fail --silent --request POST --header "PRIVATE-TOKEN: $MEMVIZ_NOTE_TOKEN" --data-urlencode "body@note.md" "$notes" > /dev/null
            fi
          fi
        else
          echo "No build of $CI_MERGE_REQUEST_TARGET_BRANCH_NAME to compare with."
        fi
      fi
    - echo "memviz report exit code $report_rc, memviz diff exit code $diff_rc"
    - test "$report_rc" -eq 0
    - test "$diff_rc" -eq 0
  artifacts:
    when: always
    paths:
      - size-report.md
      - size-diff.md
```

Notes

- `MEMVIZ_NOTE_TOKEN` is a project access token with the `api` scope, stored as a masked CI/CD
  variable. The job token cannot write merge request notes. Without the variable the job still
  prints the diff in its log and keeps `size-diff.md` as an artifact.
- The base files are read with the job token from the last successful `build` job of the target
  branch (`jobs/artifacts/<branch>/raw/<path>?job=build`). If your GitLab does not allow the job
  token on that endpoint, use the project access token with a `PRIVATE-TOKEN` header there too.
- The note search reads the first 100 notes of the merge request.

## Other CI systems

Any system works the same way: run `memviz report` after the link step, keep the ELF and the
map of the main branch, and run `memviz diff` against them in the merge request build. For
trend tracking, store `memviz report --format json` (or `--format csv`) per build. The fields
are described in [MODEL.md](MODEL.md).

## Composite action and pre-commit

```yaml
- uses: ismailalitech/memviz@v0.3.0
  with:
    command: diff
    base-elf: base/app.elf
    elf: build/app.elf
    args: --fail-on-growth flash=1K --fail-on-growth ram=0
```

`command: report` takes `elf`, optional `map`, and `args` such as `--budget flash=90%`. The
Markdown output goes to the job summary; exit code 2 fails the step on a budget breach.

Pre-commit (`.pre-commit-config.yaml`):

```yaml
- repo: https://github.com/ismailalitech/memviz
  rev: v0.3.0
  hooks:
    - id: memviz-report
      args: [--elf, build/app.elf, --budget, flash=90%]
```
