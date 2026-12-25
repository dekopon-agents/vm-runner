# Guidance for coding agents

Firecracker browser jails for Dekopon agents: `vm-runnerd` (controller, jail API, egress proxy and
gateway), `vm-guest-agent`, and the guest image under `images/guest/`. [README.md](README.md) is
the design; read the section your change touches.

## Contract

- This file and the documents it links are the whole contract. A cloud agent in a bare checkout has
  no owner memories, machine instructions or sibling repositories, and needs none. Name every gate
  you could not run; KVM and the per-arch image builds run only in CI.
- Core's [boundaries](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md#boundaries-that-must-survive),
  [proportionate remedies](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md#proportionate-remedies)
  and [Rust guidelines](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md#rust-guidelines)
  apply here. This file adds only what is particular to this repository.
- Tags, releases and version bumps need the owner's authorization for that version. A PR never
  pushes `main`. Tags come only from the `Cut release` workflow (the dekopon-release App, dispatched
  with the tag names), which creates annotated tags on `main` HEAD and nothing else; the release
  workflow publishes from the `v<version>` tag and the guest workflow from the `guest-v<version>` tag.

## Boundaries particular to vm-runner

- Identity is launcher metadata or a verified bearer JWT, never something the guest sends.
- Egress fails closed: every resolved address is global unicast unless a profile's
  `egress.allowPrivate` names it, the origin allow-list still applies, and unsupported protocols are
  refused. The proxy strips W3C trace headers.
- The proxy adds two credentials, both only over HTTPS. One is a bearer login pushed with an exec, in
  place of the guest's placeholder, on the host and exact paths the push names. The other is the
  session cookie of a site the jail signed the VM in to, on that exact host, in place of any cookie
  the guest sent by that name.
- A pushed login, a sign-in login and the session it buys live in the jail's memory. They never reach
  the guest, a response, a log, a span, a pod spec, a Secret or a disk. Guest output and files pass
  through unchanged, so a site that prints its session id shows it to the guest.
- The image pins every download by version and per-arch sha256.

## Build and verify

A PR passes `Test (ubuntu-24.04)`, `Test (ubuntu-24.04-arm)`, `Image (…)`, `OTLP conformance`,
`kvm`, `Guest (…)` and `KVM PR guest` (after successful PR Guest builds, the amd64 PR-built artifact with a local fake) before merge.
`KVM PR guest` signs its VM in to a made-up HTTPS site with its first command. The browser must open
a page as that person, its cookie list must not have the session, and `/run/preconditions` must not
exist. It lists `/artifacts` at least once while each recording command runs, and every sampled entry
must match the final listing. One command must run for 200 seconds and answer once. One is ended at its time limit and one
by its caller hanging up after 5 seconds, and both must leave their files and free the VM. Only a
program started with `setsid` may outlive its command. 8 MiB of random bytes must go in and out
unchanged, an interrupted copy must leave the old file, and paths, `..` and links that lead outside the
guest user's reach must be refused. It then starts one VM three times on one kept disk. The second
start must find a file, an installed wheel and a cookie, and `df` at the disk's size, and once the disk is full `rm` must give the space back within 10 seconds. The jail is then killed, and the third start must
work on that full disk. Each start signs in as someone else, and no login or session may be on the
disk after any of them.
Both Guest builds check a two-minute recording, a subtitled 5× clip, frames during page loads
and after a popup closes, browser loss and a full scratch disk. KVM PR guest reports
encode time and sampled memory use for a five-minute recording on 1 vCPU and 512 MiB. Run `Test`'s steps before a push (Linux, with `tini` installed):

```console
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo run --locked --bin vm-runnerd -- check --config examples/vm-runner.yaml
cargo machete
cargo deny --all-features --locked check
```

A change under `images/guest/` also builds the guest stage for your architecture
([images/guest/README.md](images/guest/README.md)). A change to `ci/` runs
`python3 -m unittest discover -s ci -p 'test_*.py'`; [ci/README.md](ci/README.md) covers OTLP
conformance.

## Change rules

- No comments or doc comments by default; core's
  [Comments](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md#comments) rule decides
  the exceptions. Clap `///` is help text and stays.
- Test names are sentences that state the invariant. An egress or gateway test asserts what reached
  the upstream: the full URI, exactly one request, and no guest-supplied identity or credential.
- A config change keeps `examples/vm-runner.yaml` passing `vm-runnerd check`. An API change keeps
  `openapi.yaml` in parity (the test suite checks it).
- A change to a CI gate edits the sentence here or in `ci/README.md` that describes it.

## Concurrency

[`clippy.toml`](clippy.toml) bans the raw forms through `disallowed-methods`. Every task, thread
and queue has an owner, a bound and a shutdown path: spawn into a `JoinSet` the owner joins, use a
bounded `mpsc::channel(N)` and name the full-queue policy, await `spawn_blocking`. A production use
of a banned form needs a site `#[expect(clippy::disallowed_methods, reason = "owner: …; bound: …")]`.
Tests spawn freely. Core's [Concurrency](https://github.com/dekopon-agents/dekopon/blob/main/AGENTS.md#concurrency)
section has the full pairs.
