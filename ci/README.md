# CI and OTLP conformance

`ci.yml` runs fmt, clippy, tests (including OpenAPI parity), the config smoke,
cargo-machete and cargo-deny on native GitHub-hosted amd64 and arm64 runners.
The repository's `rust-toolchain.toml` selects Rust; actions use commit pins.

After both Guest builds pass their browser smoke, `KVM PR guest` boots the
PR-built amd64 image. It requires the desktop User-Agent and Chromium hints
observed by page JavaScript to match the HTTPS request at the test model upstream.
The job prints one [browser receipt](../images/guest/README.md#compatibility-evidence-and-validation-boundary)
in the log and step summary and checks its digest against the downloaded manifest.
Its made-up site is `https://site.example`, which the test adds to the container's `/etc/hosts` and
serves with a certificate of its own. A debug build of `vm-runnerd` also trusts the certificate in the
file that `VM_RUNNER_TEST_ROOT` names. A release build ignores the variable.

The same job starts kept disks on both the PR guest and the published guest 0.11.0.
A copy of the PR image with one changed system file must show the new file, preserve home,
artifacts and scratch files with their owners and modes, and start Chromium. A copy-only start
leaves the notice for the first command. A separate fixture pauses after the reset has reached
disk and before the new digest is written. The job kills that VM and checks the next start.

The amd64 conformance job uses disposable, digest-pinned OpenObserve 1.0.4 and
Quickwit 0.8.2 service containers. Quickwit is started with `docker run` because
GitHub's service syntax cannot pass its required `run` subcommand. Version 0.8.2
provides the contracted `otel-traces-v0_7` index; 0.9.1 uses `otel-traces-v0_9`.

`otlp_conformance.py` uses Python 3.11+ and its standard library. It starts one
loopback HTTP upstream, then runs the real `vm-runnerd egress` command once per
backend: OpenObserve HTTP/protobuf with a Basic header file, then Quickwit gRPC.
Each invocation has a fresh UUIDv7 session and forwards one request to an explicit HTTP origin.
It verifies the upstream body and trace-header stripping, gracefully stops the proxy, and
checks all C2 jail resource and request attributes in backend search results.
Session and trace-id searches must identify the same span; missing-session and
missing-trace controls must return no hits. Quickwit resource filtering works;
there is no fallback that weakens that assertion.

OpenObserve stores resource keys as `service_*` columns with dots replaced by
underscores, and status codes as strings; Quickwit retains dotted resource keys.
Both promote `service.name` to `service_name`. These storage representations are
normalized only when asserting results. Readiness and eventual indexing are
polled with deadlines; emission is never retried. Quickwit's node readiness
precedes its ingest queue, so the harness also waits for the trace index's
read-only `tail` and search endpoints before starting either egress process.

To run against **disposable local backends**, build with `cargo build --locked`,
set `ZO_ROOT_USER_EMAIL` and `ZO_ROOT_USER_PASSWORD` to those containers' test
credentials, then run:

```sh
python3 ci/otlp_conformance.py --artifacts /tmp/vm-runner-conformance
```

Optional `--openobserve`, `--quickwit`, and `--quickwit-grpc` override loopback
URLs (defaults: ports 5080, 7280 and 7281). `--binary` selects the built binary.
Artifacts contain process logs, public CA certificates, generated config and
asserted search evidence; header files are removed after each proxy invocation.
CI prints evidence and service/process logs, then removes its Quickwit container;
GitHub owns cleanup of the OpenObserve service.

## Release checks

`release-from-main.yml` (runner) and `release-guest-from-main.yml` (guest) call the shared
`release-from-main.yml` for [preview and publication](../README.md#release-builds).
The run name includes `preview` or `publish`, the version and the full source SHA.

On a tag push, `release.yml` and `guest.yml` use `verify_release_ci.py` to check that the
annotated tag, event SHA and checkout agree. A commit reachable from `origin/main` uses its
own CI results, even after the branch advances. A release commit outside that history must
have one parent on `main`. It can update only `CHANGELOG.md` and the runner version in
`Cargo.toml`, `Cargo.lock` and `openapi.yaml`. In that case the parent supplies the CI results.
Both workflows wait up to 20 minutes for the selected commit's `ci.yml` checks.
The runner tag must also match the package version.

Before tagging an image, `release_notes.py` checks GitHub releases for that image. It stops
if the tag already has a release and uses the most recently published release for the notes.
Drafts and tags left by failed builds do not advance the comparison. The first guest comparison
starts at `guest-v0.11.0`, the last guest published before guest releases had GitHub notes.
