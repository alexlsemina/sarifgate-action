# SarifGate action

Sends security-scanner results (SARIF 2.1.0) from your CI to the **SarifGate** Jira Cloud app. SarifGate removes duplicates, keeps a fix-deadline clock per finding, creates Jira issues above a threshold you set, closes them when a complete re-scan no longer reports the finding, and exports an evidence CSV.

This step only reads your SARIF files and posts them. It does not scan code. SarifGate is provided as is: a tracking and reporting tool, with no promise of coverage and no compliance or audit-outcome claim.

## Use it

In the Jira app, open **SarifGate > Setup** and copy the web trigger URL and the signing secret (the secret is shown once). Save both as repository secrets, for example `SARIFGATE_URL` and `SARIFGATE_SECRET`.

```yaml
- name: Scan with Trivy
  uses: aquasecurity/trivy-action@master
  with:
    scan-type: fs
    format: sarif
    output: trivy.sarif

- name: Send findings to SarifGate
  if: always()
  uses: alexlsemina/sarifgate-action@v1
  with:
    sarif: trivy.sarif
    url: ${{ secrets.SARIFGATE_URL }}
    secret: ${{ secrets.SARIFGATE_SECRET }}
```

## Inputs

| Input | Required | Meaning |
|---|---|---|
| `sarif` | yes | One or more SARIF paths or simple patterns such as `results/*.sarif`, one per line. |
| `url` | yes | The web trigger URL from the app's Setup tab. |
| `secret` | yes | The signing secret from the Setup tab. Store it as a secret. |
| `repo` | no | Name used to group findings. Defaults to the GitHub repository. |
| `tool-label` | no | Suffix for the scanner name when one scanner runs twice on different targets (for example `image`). |
| `complete` | no | `true` means this is a full scan, so findings it no longer reports are closed. Default: true only on the default branch. |
| `enrich` | no | `true` (default) adds CISA KEV and FIRST EPSS data. `false` skips the lookups. |

Run a full scan of the default branch with `complete` left at its default. A partial or pull-request scan must not close findings, and by default it does not.

## What leaves your CI

- Findings: scanner, rule, title, severity, CVE id, file location, message and fixed version, plus the repository name, branch and commit. Nothing else from your repository is sent.
- Batches are signed with HMAC-SHA256 using your secret and a timestamp, and are sent only to the URL you give.
- Two public lookups run in your CI, not in the Jira app: the CISA Known Exploited Vulnerabilities list (`cisa.gov`) and FIRST EPSS scores (`api.first.org`) for the CVE ids found. They fail soft: if a lookup fails, the scan is still sent. Set `enrich: false` to skip them.

## Requirements and limits

- Runs on Node 24 (`using: node24`, the JavaScript action runtime on current GitHub-hosted runners). Outside GitHub, Node 20 or later works. No dependencies and no build step.
- Batches stay under 75 KB and 400 findings each; large scans are split automatically.
- Failures print a warning or error without printing the URL or secret.

## Run it outside GitHub

```sh
node src/cli.js --url "$SARIFGATE_URL" --secret "$SARIFGATE_SECRET" --repo owner/name --complete true results.sarif
```

## Support and licence

Support: support@paduaworks.com. MIT licence, see `LICENSE`. Made by Padua Works LLC.
