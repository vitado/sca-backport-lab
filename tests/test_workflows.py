"""Lint rules of the lab workflows, with negative fixtures that must fail."""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / ".github" / "workflows"
MAIN, LINE = "sca_backport.yml", "sca_backport_line.yml"

READ_SET = {k: "read" for k in ("contents", "actions", "checks", "statuses", "pull-requests", "packages")}
RK1_INPUTS = {
    "lines", "force", "dry-run", "dev-branch", "scan-workflow", "scan-artifact", "scan-max-age-hours",
    "ci-stale-hours", "min-release-age-days", "trivy-version", "trivy-sha256", "app-client-id", "app-slug",
}
RK1_SECRETS = {"app-private-key", "GPR_USERNAME", "GPR_PASSWORD", "BASE_REGISTRY_USER", "BASE_REGISTRY_PASSWORD"}
# jobs allowed to mention a secret, per workflow
SECRET_JOBS = {
    "app-private-key": {MAIN: {"line"}, LINE: {"publish"}},
    "GPR_": {MAIN: {"line"}, LINE: {"backport"}},
    "BASE_REGISTRY_": {MAIN: {"plan", "line"}, LINE: {"backport"}},
}
PIN = re.compile(r"^([\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}|\./\.github/workflows/[\w.-]+\.yml)$")


def triggers(doc):
    return doc.get("on", doc.get(True))  # PyYAML reads the key `on` as True


def jobs_of(doc):
    return doc.get("jobs") or {}


def check(name, text):
    """Return the list of rule violations of one workflow file."""
    errs = []
    doc = yaml.safe_load(text)
    jobs = jobs_of(doc)
    if re.search(r"\bwrite\b", text):
        errs.append("write permission or word 'write'")
    for jid, job in jobs.items():
        if job.get("permissions") != READ_SET:
            errs.append(f"{jid}: permissions must be the read set")
        if "runs-on" in job and job["runs-on"] != "ubuntu-24.04":
            errs.append(f"{jid}: runs-on must be ubuntu-24.04")
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses and not PIN.match(uses):
                errs.append(f"{jid}: unpinned uses {uses}")
            if uses and uses.startswith("actions/checkout"):
                errs.append(f"{jid}: checkout is not allowed")
        if "uses" in job and not PIN.match(job["uses"]):
            errs.append(f"{jid}: unpinned uses {job['uses']}")
        if job.get("secrets") == "inherit":
            errs.append(f"{jid}: secrets: inherit")
        body = yaml.safe_dump(job)
        for secret, allowed in SECRET_JOBS.items():
            if secret in body and jid not in allowed[name]:
                errs.append(f"{jid}: {secret} outside {sorted(allowed[name])}")
    if "inherit" in text:
        errs.append("secrets: inherit")
    call = triggers(doc)["workflow_call"]
    if name == MAIN:
        if set(call["inputs"]) != RK1_INPUTS:
            errs.append("inputs differ from RK1")
        if set(call["secrets"]) != RK1_SECRETS:
            errs.append("secrets differ from RK1")
    else:
        conc = doc.get("concurrency") or {}
        if conc.get("group") != "sca-backport-${{ github.repository }}-${{ inputs.line }}":
            errs.append("concurrency group")
        if conc.get("cancel-in-progress") is not False:
            errs.append("cancel-in-progress must be false")
        if set(call["inputs"]) != RK1_INPUTS | {"line", "toolchain"}:
            errs.append("line inputs differ from RK1 + line, toolchain")
        if set(call["secrets"]) != RK1_SECRETS:
            errs.append("line secrets differ from RK1")
    return errs


def load(name):
    return (WF / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", [MAIN, LINE])
def test_lab_workflows_pass(name):
    assert check(name, load(name)) == []


def test_artifact_names_and_summary():
    main, line = yaml.safe_load(load(MAIN)), yaml.safe_load(load(LINE))
    assert main["jobs"]["summary"]["if"] == "always()"
    assert main["jobs"]["line"]["if"] == "needs.plan.outputs.matrix != '[]'"
    assert main["jobs"]["line"]["uses"] == "./.github/workflows/sca_backport_line.yml"
    text = load(MAIN) + load(LINE)
    assert all(n in text for n in ("backport-evaluate", "backport-release-", "publish-release-"))
    assert "retention-days: 14" in text


# negative fixtures: (workflow, text edit, expected message part)
NEGATIVE = [
    (MAIN, lambda t: t.replace("    permissions:\n      contents: read\n", "    permissions:\n      contents: write\n", 1), "permissions"),
    (MAIN, lambda t: t.replace("ubuntu-24.04", "self-hosted", 1), "runs-on"),
    (MAIN, lambda t: t.replace("      matrix: ${{ steps", "      x: ${{ secrets.app-private-key }}\n      matrix: ${{ steps", 1), "app-private-key outside"),
    (MAIN, lambda t: t.replace("base-registry-user: ${{ secrets.BASE_REGISTRY_USER }}", "base-registry-user: ${{ secrets.GPR_USERNAME }}", 1), "GPR_ outside"),
    (LINE, lambda t: t.replace("gpr-username: ${{ secrets.GPR_USERNAME }}", "gpr-username: x", 1).replace(
        "app-slug: ${{ inputs.app-slug }}\n          app-client-id", "app-slug: ${{ secrets.BASE_REGISTRY_USER }}\n          app-client-id", 1), "BASE_REGISTRY_ outside"),
    (MAIN, lambda t: t.replace("steps:\n      - id: evaluate", "steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - id: evaluate", 1), "checkout"),
    (MAIN, lambda t: t.replace("    secrets:\n      app-private-key: ${{ secrets.app-private-key }}", "    secrets: inherit\n    x:\n      app-private-key: 1", 1), "inherit"),
    (LINE, lambda t: t.replace("cancel-in-progress: false", "cancel-in-progress: true"), "cancel-in-progress"),
    (LINE, lambda t: t.replace("group: sca-backport-", "group: other-"), "concurrency group"),
    (LINE, lambda t: re.sub(r"\nconcurrency:\n(  .*\n)+", "\n", t), "concurrency group"),
    (MAIN, lambda t: t.replace("      trivy-sha256: {type: string, default: \"\"}\n", "", 1), "inputs differ"),
    (MAIN, lambda t: t.replace("      GPR_PASSWORD: {required: false}\n", "", 1), "secrets differ"),
    (MAIN, lambda t: t.replace("@7061b566f1946ae7a64d8cacb46b09f938f0bc63", "@main", 1), "unpinned"),
    (MAIN, lambda t: t.replace("    permissions:\n      contents: read\n      actions: read\n      checks: read\n      statuses: read\n      pull-requests: read\n      packages: read\n", "", 1), "permissions"),
]


@pytest.mark.parametrize("i", range(len(NEGATIVE)))
def test_negative_fixture_fails(i):
    name, edit, expected = NEGATIVE[i]
    original = load(name)
    mutated = edit(original)
    assert mutated != original, "fixture did not change the workflow"
    errs = check(name, mutated)
    assert any(expected in e for e in errs), errs
