# Fixed upstream, still clean in your scanner: a proof

This repository pins seven real packages at versions with a **security advisory published by the package's own maintainers**, and a **fix already released**. The advisories wait for GitHub's review, so they aren't in GitHub's reviewed Advisory Database or in OSV, and the scanners that read those databases say nothing about them.

Six of the seven are still waiting. The seventh, mustache's, was reviewed on 2026-11-18, 90 days after its maintainers published it. It stays here to show what review changes: the other scanners now report it, and Limbowatch, which reports only advisories in limbo, no longer does.

**[Open the latest run of the `proof` workflow →](../../actions/workflows/proof.yml)** Its job summary is the evidence: Limbowatch, OSV-Scanner, npm audit, pip-audit and bundler-audit run on the same files, and GitHub is asked about each advisory. It runs on every push and daily, so the table stays current. When GitHub reviews an advisory, its row shows it.

## The packages (checked 2026-12-03)

| Package | Severity | Fix released | Maintainers' advisory | GitHub Advisory Database | OSV |
|---|---|---|---|---|---|
| `@sinclair/typebox` 0.34.51 (npm) | high | 0.34.52, 2026-07-11 | [GHSA-976x-prgx-qv35](https://github.com/sinclairzx81/sinclair-typebox/security/advisories/GHSA-976x-prgx-qv35) | [not found](https://github.com/advisories/GHSA-976x-prgx-qv35) | [not found](https://api.osv.dev/v1/vulns/GHSA-976x-prgx-qv35) |
| `github.com/nats-io/nats-server/v2` v2.12.6 (Go) | high | v2.12.7, 2026-04-14 | [GHSA-38x3-76xf-cq45](https://github.com/nats-io/nats-server/security/advisories/GHSA-38x3-76xf-cq45) | [not found](https://github.com/advisories/GHSA-38x3-76xf-cq45) | [not found](https://api.osv.dev/v1/vulns/GHSA-38x3-76xf-cq45) |
| `github.com/go-openapi/spec` v0.22.4 (Go) | critical | v0.22.9, 2026-07-20 | [GHSA-gqhc-vf4h-h7hg](https://github.com/go-openapi/spec/security/advisories/GHSA-gqhc-vf4h-h7hg) | [not found](https://github.com/advisories/GHSA-gqhc-vf4h-h7hg) | [not found](https://api.osv.dev/v1/vulns/GHSA-gqhc-vf4h-h7hg) |
| `github.com/pelletier/go-toml/v2` v2.4.2 (Go) | high | v2.4.3, 2026-07-05 | [GHSA-frc4-6h9q-39fq](https://github.com/pelletier/go-toml/security/advisories/GHSA-frc4-6h9q-39fq) | [not found](https://github.com/advisories/GHSA-frc4-6h9q-39fq) | [not found](https://api.osv.dev/v1/vulns/GHSA-frc4-6h9q-39fq) |
| `mustache` 1.1.2 (RubyGems) | critical | 1.1.3, 2026-08-20 | [GHSA-5hrj-7fc3-cmx9](https://github.com/mustache/mustache/security/advisories/GHSA-5hrj-7fc3-cmx9) | [reviewed 2026-11-18](https://github.com/advisories/GHSA-5hrj-7fc3-cmx9) | [found](https://api.osv.dev/v1/vulns/GHSA-5hrj-7fc3-cmx9) |
| `rubyntlm` 0.6.5 (RubyGems) | critical | 0.6.6, 2026-09-09 | [GHSA-cx24-f932-rr55](https://github.com/winrb/rubyntlm/security/advisories/GHSA-cx24-f932-rr55) | [not found](https://github.com/advisories/GHSA-cx24-f932-rr55) | [not found](https://api.osv.dev/v1/vulns/GHSA-cx24-f932-rr55) |
| `scapy` 2.7.0 (PyPI) | high | 2.8.0, 2026-10-02 | [GHSA-c547-xwrv-q9jm](https://github.com/secdev/scapy/security/advisories/GHSA-c547-xwrv-q9jm) | [not found](https://github.com/advisories/GHSA-c547-xwrv-q9jm) | [not found](https://api.osv.dev/v1/vulns/GHSA-c547-xwrv-q9jm) |

Check it yourself: each "Maintainers' advisory" link opens the published advisory. The "GitHub Advisory Database" link gives a 404 page until GitHub reviews it; a reviewed one, such as [lodash's GHSA-35jh-r3h4-6jhm](https://github.com/advisories/GHSA-35jh-r3h4-6jhm), opens. The OSV link returns "not found" until OSV imports it. mustache's links show both after review. Dependabot alerts only on advisories in GitHub's reviewed database.

For five of the six still in limbo, neither GitHub's reviewed database nor OSV has any other advisory at these versions, so no scanner points people to the fix by another route. nats-server is the exception: between 2026-11-19 and 2026-12-01 GitHub reviewed seven other advisories that affect v2.12.6, fixed on its line in v2.12.8 to v2.12.12. Scanners that read those databases, such as OSV-Scanner, now report them, and upgrading for them also fixes GHSA-38x3-76xf-cq45, fixed in v2.12.7. They still don't report GHSA-38x3-76xf-cq45 itself.

## Controls

The same files also pin old versions with **reviewed** advisories: lodash 4.17.20, requests 2.31.0, rack 2.2.0, golang.org/x/net v0.17.0 and jackson-databind 2.9.10. Every scanner reports those, so its silence on the six advisories still in limbo isn't a broken tool.

A control can gain advisories in limbo too. rack's maintainers published two medium advisories on 2026-11-20 ([GHSA-mhj6-xc86-54m8](https://github.com/rack/rack/security/advisories/GHSA-mhj6-xc86-54m8), [GHSA-f7cc-57h7-qrcg](https://github.com/rack/rack/security/advisories/GHSA-f7cc-57h7-qrcg), fixed in 2.2.26), and GitHub reviewed them on 2026-12-03. In between, the workflow showed Limbowatch reporting them on rack 2.2.0. After review, they join rack's reviewed advisories, which every scanner reports. Limbowatch reads its feed, which is rebuilt once a day, so it can go on reporting an advisory for up to a day after review.

## Dependabot

Dependabot alerts are on for this repository, but GitHub shows them only to its maintainers, and the workflow's token can't read them. A maintainer's snapshot from 2026-11-12, after Dependabot processed these files: **95 alerts, all on the controls** (jackson-databind 50, rack 34, lodash 4, golang.org/x/net 4, requests 3), **none for the seven advisories above**, all of them in limbo on that date. The full list is in [proof/dependabot-snapshot.json](proof/dependabot-snapshot.json). The snapshot predates mustache's review and nats-server's seven reviewed advisories.

## One scanner that does see one still in limbo

bundler-audit reads the community [ruby-advisory-db](https://github.com/rubysec/ruby-advisory-db), which already has rubyntlm's advisory, so the workflow shows it reporting rubyntlm 0.6.5. GitHub's reviewed database and OSV still don't have it, so Dependabot, OSV-Scanner and the other tools reading those don't report it.

## Run it yourself

```sh
pipx install limbowatch-cli    # needs OSV-Scanner 2.7.1 on PATH
limbowatch scan .
osv-scanner scan source -r node python java go ruby
```

## About

Files only, no application code. The workflow is [.github/workflows/proof.yml](.github/workflows/proof.yml) and the comparison [proof/compare.py](proof/compare.py). More at [limbo.watch](https://limbo.watch).

The maintainers of these packages did their part: they published the advisory and shipped the fix. The review queue is the delay.

Advisory data: GitHub repository security advisories and the GitHub Advisory Database (https://github.com/advisories, CC BY 4.0).
