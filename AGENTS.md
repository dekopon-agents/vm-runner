# Guidance for coding agents

vm-runner runs strangers' code. `vm-runnerd` is the controller, the jail around each VM and the proxy the
VM's traffic goes through; `vm-guest-agent` runs the commands inside; `images/guest/` is what a VM boots.
[README.md](README.md) is for the person who installs it.

[Dekopon's AGENTS.md](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md) applies here too:
its boundaries, its Rust rules, and when to write a document or a comment.

## What no check catches

- Who somebody is comes from a verified token or from whoever started the jail, never from the guest.
- Egress fails closed. Every resolved address has to be a public one unless `egress.allowPrivate` names
  it, the profile's list still applies, and a protocol the proxy doesn't know is refused. The one
  exception is `models.vm.internal`, which goes to the upstream in `jails.models`.
- A pushed login, a sign-in login and the session it buys live in the jail's memory. They never reach the
  guest, an answer, a log, a span, a pod's spec, a Secret or a disk. The proxy adds one only over
  HTTPS, only to the host (and, for a pushed login, the paths) it was given for, and in place of
  what the guest sent.
- The guest image holds no login, and nothing to get past a CAPTCHA: a site that asks for a person gets one.
  Never copy passwords, cookies or tokens from somebody's own browser into a guest.
- Every download in the guest image is pinned by version and by a SHA-256 for each architecture.
- A test of the proxy asserts what reached the other side: the whole address, exactly one request, and
  no identity or login from the guest.

## Before you push

Run the steps of the `Test` job in [`ci.yml`](.github/workflows/ci.yml), on Linux with `tini` on the path.
Leave out the privileged `docker run`: it changes the cgroups of the machine it runs on. After a change to
`images/guest/`, build the guest image for your own architecture.
After a change to `ci/`, run `python3 -m unittest discover -s ci -p 'test_*.py'` too. The tests that need
`/dev/kvm` and the guest image for both architectures run only in CI: say which you couldn't run.

## Release

Run **Release runner from main** or **Release guest from main** twice: without `publish_commit` for a
preview, then with the commit the preview shows. Their versions are independent. A pull request never
pushes `main`.
