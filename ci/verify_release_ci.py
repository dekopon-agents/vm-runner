#!/usr/bin/env python3
import json
import os
import re
import subprocess
import time

VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"


def git(*args):
    return subprocess.check_output(["git", *args], text=True, timeout=30).removesuffix("\n")


def on_main(sha):
    result = subprocess.run(
        ["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main"], timeout=30)
    if result.returncode != 1:
        result.check_returncode()
    return result.returncode == 0


def check_version_edit(parent, sha, path, version):
    if path == "openapi.yaml":
        field = rf"^(  version: ){VERSION}$"
    else:
        field = rf'^(name = "vm-runner"\nversion = "){VERSION}(?="$)'
    original = git("show", f"{parent}:{path}")
    expected, count = re.subn(field, lambda m: m[1] + version, original, flags=re.MULTILINE)
    if count != 1 or git("show", f"{sha}:{path}") != expected:
        raise SystemExit(f"Release may only set the vm-runner version to {version} in {path}")


def ci_source(sha, version):
    if on_main(sha):
        return sha
    _, *parents = git("rev-list", "--parents", "-n1", sha).split()
    if len(parents) != 1:
        raise SystemExit("A release commit outside main must have exactly one parent")
    parent, = parents
    if not on_main(parent):
        raise SystemExit(f"Release parent {parent} is not on main")
    paths = git("diff", "--no-renames", "--name-only", parent, sha, "--").splitlines()
    unexpected = set(paths) - {"Cargo.toml", "Cargo.lock", "openapi.yaml", "CHANGELOG.md"}
    if unexpected:
        raise SystemExit(f"Release changes unexpected files: {', '.join(sorted(unexpected))}")
    for path in paths:
        if path != "CHANGELOG.md":
            check_version_edit(parent, sha, path, version)
    return parent


def verify_release(repo, tag, sha):
    match = re.fullmatch(rf"(?:guest-)?v({VERSION})", tag)
    if not match:
        raise SystemExit(f"Invalid release tag: {tag}")
    ref = f"refs/tags/{tag}"
    git("fetch", "--no-tags", "origin", f"+{ref}:{ref}", "main:refs/remotes/origin/main")
    if git("cat-file", "-t", ref) != "tag":
        raise SystemExit(f"{tag} must be an annotated tag")
    if git("rev-parse", f"{ref}^{{commit}}") != sha or git("rev-parse", "HEAD") != sha:
        raise SystemExit(f"{tag} and HEAD must both point to {sha}")
    source = ci_source(sha, match[1])
    print(f"Checking CI for {tag} at source {source}", flush=True)
    wait_for_ci(repo, source)


def api_pages(endpoint):
    return json.loads(subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", endpoint], text=True, timeout=30))


def ci_checks(repo, sha):
    workflows = [run for page in api_pages(
        f"repos/{repo}/actions/workflows/ci.yml/runs?head_sha={sha}&per_page=100")
        for run in page["workflow_runs"] if run["name"] == "CI"]
    suites = {run["check_suite_id"] for run in workflows}
    return [run for page in api_pages(
        f"repos/{repo}/commits/{sha}/check-runs?filter=latest&per_page=100")
        for run in page["check_runs"]
        if run["app"]["slug"] == "github-actions" and run["check_suite"]["id"] in suites]


def green(checks):
    return bool(checks) and all(
        run["status"] == "completed" and run["conclusion"] in ("success", "skipped")
        for run in checks)


def wait_for_ci(repo, sha):
    deadline = time.monotonic() + 20 * 60
    while True:
        checks = ci_checks(repo, sha)
        for run in checks:
            print(f'{run["name"]}: {run["status"]} / {run["conclusion"]}', flush=True)
        if green(checks):
            return
        if time.monotonic() >= deadline:
            reason = "CI did not pass" if checks else "No GitHub Actions CI check runs found"
            raise SystemExit(f"{reason} for {sha} within 20 minutes")
        time.sleep(min(20, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    verify_release(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF_NAME"],
                   os.environ["GITHUB_SHA"])
