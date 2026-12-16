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
        for bad in ("container", "services"):
            if bad in job:
                errs.append(f"{jid}: {bad} is not allowed")
        body = yaml.safe_dump(job)
        for m in re.finditer(r"\bsecrets\b(?!\s*:)(\.[\w-]+)?", body):
            ref = (m.group(1) or "")[1:]
            if not ref:
                errs.append(f"{jid}: secrets used other than secrets.<name>")
            elif not any(ref.startswith(s) for s in SECRET_JOBS):
                errs.append(f"{jid}: unknown secret {ref}")
        for secret, allowed in SECRET_JOBS.items():
            if secret in body and jid not in allowed[name]:
                errs.append(f"{jid}: {secret} outside {sorted(allowed[name])}")
    for key in ("env", "defaults"):
        if key in doc:
            errs.append(f"workflow-level {key} is not allowed")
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


def engine_pins(text):
    return set(re.findall(r"epam/ai-dial-sec-sca/[\w./-]+@([0-9a-f]{40})", text))


def check_caller(text):
    errs = []
    doc = yaml.safe_load(text)
    if doc.get("permissions") != READ_SET:
        errs.append("caller top-level permissions must be the read set")
    if re.search(r"secrets:\s*inherit", text):
        errs.append("caller: secrets: inherit")
    return errs


def load(name):
    return (WF / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", [MAIN, LINE])
def test_lab_workflows_pass(name):
    assert check(name, load(name)) == []


def test_artifact_names_and_summary():
    main, line = yaml.safe_load(load(MAIN)), yaml.safe_load(load(LINE))
    assert main["jobs"]["summary"]["if"] == "always()"
    assert main["jobs"]["line"]["if"] == "fromJSON(needs.plan.outputs.matrix || '[]')[0] != null"
    assert "needs.line.result == 'cancelled'" in main["jobs"]["summary"]["steps"][-1]["if"]
    assert main["jobs"]["line"]["uses"] == "./.github/workflows/sca_backport_line.yml"
    text = load(MAIN) + load(LINE)
    assert all(n in text for n in ("backport-evaluate", "backport-release-", "publish-release-"))
    assert "retention-days: 14" in text


def test_engine_pins_are_one_sha():
    assert len(engine_pins(load(MAIN)) | engine_pins(load(LINE))) == 1


def test_caller_template_passes():
    assert check_caller((ROOT / "templates" / "sca-backport-caller.yml").read_text(encoding="utf-8")) == []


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
    (MAIN, lambda t: re.sub(r"(ai-dial-sec-sca/actions/sca_backport)@[0-9a-f]{40}", r"\1@main", t, count=1), "unpinned"),
    (MAIN, lambda t: t.replace("    steps:\n      - id: evaluate", "    steps:\n      - run: echo ${{ toJSON(secrets) }}\n      - id: evaluate", 1), "other than secrets.<name>"),
    (MAIN, lambda t: t.replace("    steps:\n      - id: evaluate", "    steps:\n      - run: echo ${{ secrets['GPR_PASSWORD'] }}\n      - id: evaluate", 1), "other than secrets.<name>"),
    (MAIN, lambda t: t.replace("jobs:\n", "env:\n  X: ${{ secrets.GPR_PASSWORD }}\n\njobs:\n", 1), "workflow-level env"),
    (MAIN, lambda t: t.replace("jobs:\n", "defaults:\n  run:\n    shell: bash\n\njobs:\n", 1), "workflow-level defaults"),
    (MAIN, lambda t: t.replace("  plan:\n    runs-on: ubuntu-24.04\n", "  plan:\n    runs-on: ubuntu-24.04\n    container: alpine\n", 1), "container"),
    (MAIN, lambda t: t.replace("  plan:\n    runs-on: ubuntu-24.04\n", "  plan:\n    runs-on: ubuntu-24.04\n    services:\n      x: {image: y}\n", 1), "services"),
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


def test_negative_engine_pin_mismatch():
    mutated = re.sub(r"(sca_backport)@[0-9a-f]{40}", r"\1@" + "a" * 40, load(MAIN), count=1)
    assert len(engine_pins(mutated) | engine_pins(load(LINE))) > 1


CALLER_NEGATIVE = [
    (lambda t: t.replace("  packages: read\n", "  packages: write\n", 1), "permissions"),
    (lambda t: t.replace("  packages: read\n", "", 1), "permissions"),
    (lambda t: re.sub(r"    secrets:\n(      .*\n)+", "    secrets: inherit\n", t), "inherit"),
]


@pytest.mark.parametrize("i", range(len(CALLER_NEGATIVE)))
def test_caller_negative_fixture_fails(i):
    edit, expected = CALLER_NEGATIVE[i]
    original = (ROOT / "templates" / "sca-backport-caller.yml").read_text(encoding="utf-8")
    mutated = edit(original)
    assert mutated != original
    assert any(expected in e for e in check_caller(mutated))
