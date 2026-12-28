import os
import re
from pathlib import Path

from verify_release_ci import VERSION, api_pages, git


def previous_release(repo, tag):
    prefix = "guest-v" if tag.startswith("guest-v") else "v"
    published = {}
    for page in api_pages(f"repos/{repo}/releases?per_page=100"):
        for release in page:
            name = release["tag_name"]
            if name == tag:
                raise SystemExit(f"A release already exists for {tag}")
            if not release["draft"] and re.fullmatch(prefix + VERSION, name):
                published[name] = release["published_at"]
    if published:
        return max(published, key=published.get)
    if prefix == "guest-v":
        return "guest-v0.11.0"
    raise SystemExit(f"No published runner release found before {tag}")


def guest_changes(previous):
    paths = git("diff", "--name-only", "--no-renames", f"refs/tags/{previous}", "HEAD", "--",
                "images/guest", "src/bin/vm-guest-agent.rs", "src/guest.rs", "src/guest",
                "src/config.rs", "src/files.rs", "src/telemetry.rs",
                "Cargo.toml", "Cargo.lock", "rust-toolchain.toml")
    changes = "\n".join(f"- {path}" for path in paths.splitlines())
    return f"## Guest files changed since {previous}\n\n{changes or 'No guest files changed.'}\n"


if __name__ == "__main__":
    tag = os.environ["GITHUB_REF_NAME"]
    previous = previous_release(os.environ["GITHUB_REPOSITORY"], tag)
    if tag.startswith("guest-v"):
        Path("guest-changes.md").write_text(guest_changes(previous))
    else:
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"previous={previous}", file=output)
