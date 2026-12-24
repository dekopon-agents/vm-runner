# Browser and toolkit guest

Build on native Linux amd64 or arm64 with Docker/buildx, sudo, e2fsprogs,
zstd and curl. Compile `vm-guest-agent` for the matching musl target first:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --bin vm-guest-agent --target x86_64-unknown-linux-musl
bash images/guest/build.sh target/x86_64-unknown-linux-musl/release/vm-guest-agent /tmp/guest
bash images/guest/verify.sh /tmp/guest/rootfs.ext4
```

On arm64 use `aarch64-unknown-linux-musl`. The build exports Debian trixie with
SHA-pinned Node 24.21.0 LTS tarballs, Playwright 1.63.0 and its Chromium, then populates ext4 with
content size + 256 MiB. It downloads Firecracker CI's `vmlinux-6.1.155` and
checks the architecture-specific SHA-256 embedded in `build.sh`.

Boot with `init=/sbin/vm-init ro`, a read-only rootfs on vda, the session CA PEM
on vdb, and a formatted scratch ext4 on vdc. For profiles with boot preconditions the jail
attaches a read-only vdd. Init installs its logins under `/run/preconditions` on tmpfs
as 0440 root:1000 before the agent starts. Init pivots into an overlay backed
by scratch, mounts `/artifacts` there for uid 1000, installs system/NSS/Node
trust in memory, and configures eth0 as 10.0.2.2/30 via 10.0.2.1, then execs Debian's `tini` as
PID 1 with the agent as its only child. Orphans such as `browse`'s detached Chromium
reparent to tini, which reaps them; the agent waits only for its own execs.
Vdc may be a [kept disk](../../README.md#kept-disks) from an earlier start, even a full one. Init
recreates `/scratch/work`, makes the certificate stores anew for this start's CA, and removes what a browser or
recorder that is gone left: `Singleton*` locks, `browse`'s tab state, `agent-browser`'s socket and
`/scratch/recordings/active`. Cookies, other profile data and `/artifacts` stay.
Init sets `vm.overcommit_memory=1`: in a 512 MiB guest the default heuristic refuses
any single mapping larger than RAM, which is what V8's x64 CodeRange reservation is, so every
Chromium renderer would die at startup. Exhaustion becomes an in-guest OOM kill instead of `ENOMEM`,
and the victim can be the guest agent: tini then exits as PID 1, the guest panics and the jail
exits, losing the browser, any running exec and a scratch disk that is not kept. That session's next exec returns
`not_executed` with reason `boot_failure`.
The `jail` user's default Node module and browser-cache paths point at the baked
Playwright installation; no browser download is needed at exec time.

Use `browse --tab research open URL` and `browse --tab research snapshot` to work in
a named page. Calls with another name have their own page in the same browser
context and share logins. `browse tabs` shows each named page with its name.
`browse open --tab URL` and `browse tab N` still set the selection for unqualified calls.

`browse` (`browse --help`) keeps one headless Chromium for the life of the jail. The first
call starts it in its own session, outside the exec's process group, with DevTools on
127.0.0.1:9222 and a profile under `~/.browse-profile`; every call reattaches over CDP, so
tabs, cookies and page state carry across execs. Playwright scripts can attach with
`chromium.connectOverCDP('http://127.0.0.1:9222')`.
`browse shot NAME` appends `.png` unless NAME ends in `.png`, `.jpg` or `.jpeg`
(case-insensitive); the final file name must fit 128 characters.

## Desktop browser defaults

Before each `browse open`, including new, named and reused tabs, the CLI applies
a desktop User-Agent without `HeadlessChrome` and Linux client hints derived from
the installed Chromium version. The override lasts only while that call is
attached. A link clicked in the same batch on that tab uses the override.
A separate `browse click` sends Chromium's own headless User-Agent and default
hints, even on the same tab. A later `browse open` applies the defaults again.

`browse record` films the selected tab without navigating or changing its identity.
`agent-browser` runs its own browser and profile. Neither it nor raw Chromium
inherits the override. In an attached Node script, use the helper inside an async function.

```js
const { configurePage } = require('/opt/playwright/browser.cjs');
await configurePage(page);
await page.goto('https://site.example');
```

Call the helper for each page and keep its returned CDP session attached through
navigation and extraction. A site recipe can apply an explicit override after
the default. Linux software graphics, grants, egress and TLS verification stay
unchanged.

The Guest image workflow builds both architectures on PRs without publishing. Its
`KVM PR guest` job boots the amd64 artifact (not the released digest) against a
local fake; if hosted `/dev/kvm` is absent the job fails rather than proving a
published guest. The regular `kvm` workflow still boots a pinned release.
An owner-pushed annotated `guest-v*` tag on main additionally publishes
`ghcr.io/dekopon-agents/vm-runner-guest:v*`. Each platform manifest has two
annotated layers (zstd ext4 and kernel); the OCI index advertises both platforms
and is provenance-attested. Profiles must use its digest, not its tag.

## Compatibility evidence and validation boundary

Both image builds compare the page's load-time `navigator.userAgent` and
`navigator.userAgentData` with the loopback server's request headers, including
the Chromium brand and major version, platform and mobile flag. They also check
that a click in a separate call returns to the browser's own User-Agent.

In `KVM PR guest`, `browse open` loads an HTTPS page on the test model route
through the real jail egress proxy. The page snapshots the values while the
override is live. A separate exec reads the snapshot and the test compares it
with the local TLS upstream's request. The job log and step summary include
both observations and the amd64 guest manifest digest. This proves the tested
navigation in Firecracker. A headed desktop run cannot supply that evidence.
Neither check establishes access to a particular site.

Use these checks when validating a particular site.

- Compare baseline, page helper and proposed launch changes in fresh sessions.
  Repeat successful public-content reads across two sessions and two threads;
  preserve DNS/egress failures, security blocks, CAPTCHA and partial renders.
- Treat authenticated browsing as a separate credential and persistence design.
  The image holds no credential. A browser profile lasts as long as the VM's files, so a signed-in
  browser stays signed in on a [kept disk](../../README.md#kept-disks).
  Do not import desktop passwords, cookies, tokens or keychain material. A human
  verification requirement needs an owner interaction path, not a CAPTCHA solver.
- Publish only an owner-authorized version, then review the deployment digest
  change and verify a new authorized test session. Source, image publication,
  deployed pin and successful site access are different claims.

## Small offline toolkit

The image also includes distro `python3`, `jq`, `ripgrep` (`rg`), `zip`, `unzip`
and `poppler-utils` (`pdftotext`, `pdfinfo`), plus uv 0.12.21. uv's official
GNU/Linux amd64 and arm64 archives are SHA-256 pinned; only the `uv` binary is
installed, not `uvx`. There is no separately installed pip or `python3-venv`,
compiler, OCR or scientific stack.

The `uv` wrapper sets `UV_PYTHON_PREFERENCE=only-system` and
`UV_PYTHON_DOWNLOADS=never` on every exec, including cleared environments.
It does not force `UV_PYTHON`, so `uv pip` can target a nearby `.venv` or an
activated environment while venv creation uses the baked system interpreter. Its default cache is `/home/jail/.cache/uv`;
`UV_CACHE_DIR` can select another writable location. The jail home is writable
through the scratch-backed overlay, so a normal `uv venv ~/venv` works without
pip or interpreter downloads. Package installation/network access still requires
the existing egress policy; no additional hosts are allowed by this image.

The guest ships Codex CLI 0.171.0 at `/usr/local/bin/codex` from the official
Linux musl release archives, with SHA-256 pins for amd64 and arm64. The jail
starts with an empty `~/.codex` directory. Network access follows the existing
egress policy.

The guest ships Claude Code 2.1.330 from Anthropic's official Linux glibc npm
archives, with SHA-256 pins for amd64 and arm64. `/usr/local/bin/claude` sets
`DISABLE_AUTOUPDATER=1` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`
when launching the binary, including when the guest agent clears the exec
environment. When the command sets no login or base URL of its own
(`CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`, `ANTHROPIC_AUTH_TOKEN`,
`ANTHROPIC_API_KEY` or `ANTHROPIC_BASE_URL`), the wrapper sets `CLAUDE_CODE_OAUTH_TOKEN` to the
placeholder `dekopon-placeholder.api.anthropic.com`, which the egress gateway replaces outside the
VM. The image contains no Claude login state or credentials.
[Claude Code environment variables](https://code.claude.com/docs/en/env-vars)

An offline build-time smoke runs as uid 1000 with cleared environment and no
network. It checks `codex --version`, `claude --version`, both Claude environment
switches and that `claude` gets the placeholder login only when none was set,
runs Python, creates a writable uv venv without pip using the baked
interpreter, installs/imports a tiny local wheel via `uv --offline pip install`
into the discovered `.venv`, checks jq/rg and a zip/unzip roundtrip, and extracts
text/metadata from a tiny generated PDF. Fixtures, the venv and its cache are removed.
`verify.sh` checks these shipped executables in ext4, including Python's symlink
target. Dual-arch guest CI is the full image gate.

The ext4 proof reads with debugfs; the separate PR guest KVM job boots it.

## CDP video recipe

The image ships Debian ffmpeg/ffprobe and npm `@earendil-works/pi-coding-agent`
1.2.0, pinned by `pi/package-lock.json` with integrity
`sha512-h/4WaVWv1VlCaY8x8qEN5U+7jbF/e7+Ck6moPeEOFn5juMTWwNAXjwgYM7gRgbBYh8Zppwt6qWvJDzNTf4GNEQ==`.
The `pi` PATH wrapper selects `/home/jail/.pi-proxy/models.json` even when the exec environment
is cleared: only `vm-proxy/sol` via the existing `models.vm.internal` Responses
route, with a non-secret dummy key. It does not create a grant: absent model
routing fails closed, and egress still requires the subject's proxy grant.

Use `browse record start NAME [--max-seconds N]` to follow the page that `browse`
drives across execs, including named tabs. It returns after the first frame.
Note elapsed seconds from then for your cues. Recording follows the selected
tab as it loads. If it closes, the last frame repeats until the next page
command selects a live tab. Losing the browser ends capture early.
One recording can run at a time. It ends at 300 seconds by default (range 1–900).
Use `browse record stop NAME` to finish early or collect the result of an automatic
stop. A stop that reaches its command's time limit (240 seconds at most) leaves the
recorder running. Repeat the stop command to collect the result.
`film` ends with its command. Its help shows how to run a longer encode under `setsid`.

```sh
browse open 'data:text/html,<button onclick="this.textContent=42">Compute</button>'
browse record start checkout
browse wait 3000
browse click button Compute
browse wait 3000
browse record stop checkout
echo '[{"at":3,"text":"The button shows the result"}]' > cues.json
film checkout.mp4 --cues cues.json --speed 5 --out checkout-5x.mp4
```

For a single exec, `browse record proof` captures the current tab for 10 seconds.
`browse record proof 3` and `browse record proof --seconds 3` select 1–30 seconds.
`record-cdp proof` is the lower-level command (30 seconds by default).
Use a flat NAME without `.mp4`, up to 124 characters. Output is a silent 1280×720
faststart H.264 movie in `/artifacts/NAME.mp4` and its first frame in
`/artifacts/NAME.png`. Each file is linked only when complete. Existing files are
never replaced. Stop recording before `browse reset`, which closes all pages.

The recorder reads CDP screencast frames without modifying the page. It samples
twice a second for sessions and once a second for short recordings. It stores
session frames as JPEGs in `/scratch/recordings` and reuses the previous frame
when nothing changes. Low free space ends capture early to leave room for encoding.
Stop reports the reason, encode time and probe results. If a session encode or
publication fails, the error names the directory with the saved frames.
If scratch fills completely, free space and use the directory printed by
`browse record stop NAME` to recover the movie under a fresh name. From that directory, run the following command, then
pass `./recovered.mp4` to `film`.

```sh
ffmpeg -n -framerate 2 -i frame%04d.jpg \
    -vf 'scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2,setsar=1' \
    -c:v libx264 -threads 1 -tune zerolatency -pix_fmt yuv420p -movflags +faststart recovered.mp4
```

`film IN --cues FILE --speed N --out FILE` resolves bare movie names in
`/artifacts` and reads relative cue paths from the working directory. Supply a
JSON array of cue objects with `at` in seconds from the **start of the recording**
and nonempty `text`. Use a speed multiplier of at least 1. At 5×, a cue at 61
starts at 12.2 seconds. Captions use DejaVu Sans and last up to three seconds
in the finished clip. The single JSON output line gives `out`, `bytes`, `seconds`
and `timepoints` with each `at` rounded to a clip frame and its original `text`.
Encoding may take minutes. It retries at lower quality, then smaller widths.
If no version fits **under 7.5 MiB**, it publishes nothing. Increase the speed
or use a shorter recording.

## Limits in a 512 MiB jail

Use `browse record` for video within the existing browser. On `pw-1c512m` (one vCPU,
512 MiB), a second Playwright context with `recordVideo` produced 12 KB of blank frames;
a 40-screenshot loop took more than 3.5 minutes. Both reached the pod's 640 Mi
`memory.peak` limit. Do not use either approach for video. Encoding uses one thread with x264's
`zerolatency` tune to limit buffering.

For an offline memory regression check, run a built guest-stage image as `$guest_image`:

```sh
docker run --rm --init --network none --cpus 1 --memory 512m --memory-swap 512m \
  --user 1000:1000 --workdir /home/jail \
  --tmpfs /artifacts:uid=1000,gid=1000,mode=0755 \
  --tmpfs /scratch/recordings:uid=1000,gid=1000,mode=0700 \
  --mount "type=bind,src=$PWD/images/guest/recording-memory-smoke.sh,dst=/tmp/recording-memory-smoke.sh,readonly" \
  --entrypoint /usr/bin/env "$guest_image" \
  -i HOME=/home/jail PATH=/usr/local/bin:/usr/bin:/bin sh /tmp/recording-memory-smoke.sh
```

This cgroup v2 check records the selected of two tabs for the default five minutes,
requires no OOM kills (even if the encoder survives one), and checks the codec,
dimensions, duration, selected-page pixels and first-frame preview. It prints encode
time and the cgroup memory peak in bytes. KVM PR guest also reports encode time
and samples used guest memory (MemTotal minus MemAvailable) during the five-minute
recording and encode in a 1 vCPU, 512 MiB VM.
