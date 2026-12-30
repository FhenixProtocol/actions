# actions

## vuln-scan

Lists critical and high vulnerabilities in a repo's dependencies and container images, in the run's summary.
A pull request shows only what it adds; any other run shows everything. It fails only when a scan
cannot run or Slack cannot be told.
Dependencies are what its lockfiles pin and the actions its workflows use.

Of a Dockerfile it scans only the runtime base image. One it cannot read for sure, such as one with a heredoc before a later `FROM`, fails the scan. Pass the published images in `images` to cover what
the build adds. A repo's own grype and syft configs are ignored, so a pull request cannot hide a finding.

```yaml
on:
  schedule:
    - cron: "0 4 * * *"
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: FhenixProtocol/actions/.github/actions/vuln-scan@<commit>
        with:
          slack-webhook: ${{ secrets.SLACK_SECURITY_WEBHOOK_URL }}
```

Inputs: `images` (extra images for runs outside pull requests, one per line), `lockfiles` (`false` skips the dependencies)
and `slack-webhook`. Outside pull requests Slack gets the critical vulnerabilities that have a fix and are new since
the last alert, and hears when a scan fails. Without a webhook the results are only in the run's summary.
