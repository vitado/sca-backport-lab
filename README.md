# sca-backport-lab

Pilot home of the reusable `sca_backport.yml` workflow (security backports of dependency and base image fixes
to release branches) until it moves to the shared CI repository. The workflows call the actions
`sca_backport` and `sca_backport_publish` of `epam/ai-dial-sec-sca`, pinned by commit sha.

## Use

1. Copy `templates/sca-backport-caller.yml` to `.github/workflows/sca-backport.yml` of the repo, set `app-slug`,
   and pin `@TO_PIN` to a commit sha of this repo.
2. Copy `templates/sca-backport.toml` to `.github/sca-backport.toml` and add `templates/CODEOWNERS.snippet`
   to CODEOWNERS. `enabled = false` (or no file) leaves the repo untouched.

## Secrets and variables

- Variable `APP_CLIENT_ID`: client ID of the GitHub App. Secret `APP_PRIVATE_KEY`: its private key (used by the publish job only).
- Secrets `GPR_USERNAME`, `GPR_PASSWORD` (package registry read); `BASE_REGISTRY_USER`, `BASE_REGISTRY_PASSWORD` (private base image registry, optional).

## Dry run

Start the caller with `dry-run` on (workflow_dispatch input), or set `dry_run = true` in the policy: the run
computes and verifies everything and writes no branch, pull request or label.

`python -m pytest tests -q` checks the workflows against the lint rules (permissions, secret scope, pins, runners).
