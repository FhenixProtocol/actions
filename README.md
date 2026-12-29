# actions

## vuln-scan

Lists critical and high vulnerabilities in a repo's lockfiles and container images, in the run's summary.
A pull request shows only what it adds; any other run shows everything. It fails only when a scan cannot run.

```yaml
on:
  schedule:
    - cron: "0 4 * * *"
  pull_request:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: FhenixProtocol/actions/.github/actions/vuln-scan@<commit>
```

Inputs: `images` (extra images for scheduled runs, one per line) and `lockfiles` (`false` skips them).
