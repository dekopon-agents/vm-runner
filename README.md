# vm-runner

Firecracker browser jails for Dekopon agents. Work in progress.

## Usage

```sh
cargo run --locked --bin vm-runnerd -- check --config examples/vm-runner.yaml
cargo run --locked --bin vm-runnerd -- openapi
cargo run --locked --bin vm-runnerd -- serve --config examples/vm-runner.yaml
```

Before serving, configure the issuer URL, optional CA/token files and exact service-account
subjects in the example config. `/healthz` is public; `/v1/whoami` requires a bearer JWT and
returns its subject and the [budget](#budget) in use. Optional `telemetry.otlp` selects `grpc` or `http`
with an endpoint and optional `caBundleFile` and `headersFile` (`key: value` per line).
For `protocol: http`, the endpoint must end in `/v1/traces`.
Without telemetry configuration, tracing goes only to stdout JSON logs.

## Telemetry

`telemetry.detail.default` and `telemetry.detail.categories` choose `drip` (INFO),
`standard` (DEBUG), or `full` (TRACE) for each category: `vm.lifecycle`, `vm.exec`,
`egress.exchange`, `egress.dns`, `egress.connect`, `egress.drop`, and `telemetry`.
`telemetry.omit.headers` and `telemetry.omit.queryKeys` suppress named values from
recorded exchanges. At `drip`, session start/end, exchange/request/DNS/connect rollups,
refusals, failures, firewall drops, and telemetry health remain; per-operation spans
without a trace parent require `standard`. Guest exec exit code, duration, timeout,
CPU microseconds and peak memory bytes are **guest-reported** on jail exec spans, not
controller API fields. CPU and memory are absent for older guests or when the guest cannot create
a per-command cgroup; if a created group cannot be joined, the exec fails rather than report an undercount.

## Controller TLS (C3 config / C4 API)

Optional `tls: {certFile: /path/tls.crt, keyFile: /path/tls.key}` makes `serve` HTTPS-only
(TLS 1.2/1.3), including `/healthz` on the same listener. Supply a PEM certificate chain
(leaf first) and matching PEM private key. `check` and `serve` report unreadable, invalid
or mismatched pairs alongside other configuration conflicts before startup.
The listener checks file contents every second, including through cert-manager's rotated
symlinks, and reloads changed pairs or every ten minutes. A failed reload retains the last
valid pair and emits `vm_runner.tls.reload` with the failure cause, never key material.
Existing connections continue; new handshakes use the replacement pair. Without `tls`,
the controller remains HTTP. C1 bearer-token authentication is unchanged. The C7 jail API
remains plaintext pod-to-pod; deployment NetworkPolicy must restrict it to the controller.

## Named sessions

With a `jails` configuration, `serve` uses in-cluster Kubernetes credentials and rebuilds
its session registry from pod labels and annotations in `jails.namespace`.
**Deployment requirement:** this namespace is controller-owned. RBAC must grant pod
create/delete there only to the controller service account (apart from trusted cluster
administrators). Rebuild checks the subject annotation against its SHA-256 subject-hash
label (first 16 hex characters), the subject allowlist, configured profile and jail image.
Duplicate subject/name pods keep the oldest `creationTimestamp`, and the rest are deleted. Any other
pod with the `vm-runner/session` label that fails a check, such as one an earlier version left, is
closed at start and counts against the budget until it is gone; its `vm_runner.session.ended` log
says which check failed. A pod without that label is left alone. Pods are listed once, at start. One
that lands later, from a create the previous runner sent just before it stopped, is not counted. It
cannot boot without its config Secret, which nobody made, and Kubernetes ends it at its deadline.
Stop the old runner before starting the new one (`strategy: Recreate`): neither counts the VMs the
other starts, and a new one with another jail image closes the old one's.
Authenticated `POST /v1/sessions {"profile":"travel","name":"default"}` reserves a lazy
session (201), or returns the same subject/name session (200); both name its `sessionId` in an
`x-dekopon-vm-session` response header too. Names are lowercase
alphanumeric with internal/trailing hyphens, at most 63 characters; omitted names are
`default`. Changing the profile for an existing name returns `409 session_profile_conflict`.
A new session must fit the [budget](#budget). Every ten seconds the
reaper deletes pods and reservations exceeding the profile's idle or maximum lifetime.
Both lifetimes must be at least 60 seconds, and at most the 2147483647 that Kubernetes allows a pod.
Idle time counts from the last request for that session:
a command sent or answered, a job read or cancelled, create-or-get, or an artifact listed or
fetched. A session with an `exec` request still open is not idle. A job that nobody reads does not
keep its session, so keep `idleSeconds` above the 1200 s a command may run: at less, a session can
end while its command still runs. After a restart, job IDs are forgotten, and idle time counts from
the last command sent or artifact asked for, the times written to the pod. Each pod also carries
`activeDeadlineSeconds`, the profile's `maxSeconds`, so Kubernetes ends it if no runner does. An
adopted pod keeps the deadline it was created with if that is the shorter.
Terminating pods still count against the budget until
Kubernetes confirms they are gone, but never satisfy create-or-get. Kubernetes cleanup
errors are logged and retried without blocking API admission; connect/read timeouts are
5/15 seconds.
`GET /v1/sessions` lists the authenticated subject's reservations as
`{sessionId, name, profile, state, memoryMiB, ageSeconds, idleSeconds, endsInSeconds}`, with a
`reason` for a `down` session. `endsInSeconds` is when the session ends if nobody uses it again; the
reaper acts on it within ten seconds. For a `down` session it is 0, or what is left of the 90-second hold described below.
`DELETE /v1/sessions/{id}` closes an owned session with a one-second pod grace
period and returns 204 once Kubernetes confirms the pod is gone. A reserved
session without a pod closes immediately. Missing or foreign IDs return 404
`unknown_session`. Kubernetes request failures return 502 `session_delete_failed`.
If cleanup exceeds 20 seconds, the API returns 504 `session_delete_timeout`.
The reaper retries cleanup after either error. A close does not queue behind the session's
commands: it ends the running one and those in line, which answer 404, and a start, whose command
answers `not_executed` with reason `boot_failure`. The close waits for a command in one case only: a
pod create still in flight, so that the pod it makes is deleted too. Without `jails`, session requests
return 503.

### Budget

```yaml
budget:
  memoryMiB: 2304 # all VMs on this machine
  perCaller: { running: 2 }
```

`memoryMiB` bounds every VM together, whoever started it. Each takes its shape's `memoryMiB` plus
128, so 2304 holds two of 1024 or three of 512. `perCaller.running` bounds one subject's sessions.
Reservations, starting VMs and closing ones all count; a pod found at start counts by its own memory
limit, or as the whole machine if it has none. A profile that could never fit is a configuration
conflict. `budget` replaces `quotas`, and a file that still has `quotas` is refused at start.

A session that does not fit is refused at once, never queued: 400 with `outcome: not_executed`,
`reason: quota` and a `message`. `sessionsInUse` and `maxSessions` come with it when the caller's own
limit is reached. The message gives the limit and its use, the caller's own VMs with their idle times,
which of them to close if that would make room, and when room is expected otherwise. A VM with an
`exec` request open is "running a command". One with a job not yet read to its end "may be running a
command", even if a cancel said it had finished: its result goes with the VM. Either is suggested for
closing only when the caller's idle VMs would not make room, and the message then says that closing
may end a running command. Nothing is suggested when VMs already closing will make room. Room that
waits for a VM with a command is given as "at the earliest". Other callers appear only in totals.

```json
{"outcome":"not_executed","reason":"quota","message":"This machine's VMs may use 2304 MiB and 2304 are in use; this one needs 1152. Yours: buyer, idle 12 min. Close buyer, or expect room in about 18 min if idle VMs stay idle."}
```

`GET /v1/whoami` returns
`{"subject":"…","budget":{"memoryMiB":2304,"memoryInUseMiB":1152,"sessionsInUse":1,"maxSessions":2}}`:
the machine's memory and the caller's own sessions.

### Jails

Configure `jails` for both controller and jail roles; `controllerSubject` is required and
names the controller's service account, not a C4 caller from `auth.subjects`:

```yaml
jails:
  namespace: vm-runner
  image: ghcr.io/dekopon-agents/vm-runner@sha256:<64 hex digest>
  imageCacheHostPath: /var/lib/vm-runner/images
  controllerAudience: vm-runner-jail
  controllerSubject: system:serviceaccount:dekopon:vm-runner-controller
  tokenFile: /var/run/secrets/vm-runner-jail/token
  fetchTimeoutSeconds: 900 # default; image fetch has a separate 15-minute bound
  cpuRequestMilli: 250 # optional; default CPU request is the shape's full vCPU count
```

`cpuRequestMilli` reserves CPU for both image-fetch init and jail containers without
changing their limits (the shape's `vcpus`). It must be nonzero and no greater than
each configured profile shape's `vcpus * 1000`. Memory request and limit remain
`memoryMiB + 128Mi` for each container (for example, 512 MiB guests use 640 MiB).

`POST /v1/sessions/{id}/exec {"argv":["echo","hello"],"deadlineMs":25000}` boots the
reserved pod on first use, then proxies C7. It returns a terminal result (200), or an opaque
controller job ID (202) for `GET /v1/jobs/{jobId}`. Sessions and jobs are subject-scoped;
stdout/stderr are capped at 64 KiB each. The job map is capped at 64 per session and 1024
globally; a full map refuses exec before dispatch. Commands dispatched at the same moment on
different sessions can pass the 1024 by one each. `deadlineMs` must be 1000–25000.

Each session has its own line for commands, so one that is starting or busy delays no other. A
command waits for the one ahead of it in the same session. Eight can wait; the next is refused at
once with 200 `not_executed` and reason `lane_full`: send it again when an earlier one has
answered. A caller that disconnects gives up its place, during a start too. The start goes on, and
the session's next command waits for it instead of beginning another. The `vm_runner.exec` span
carries the wait as `vm_runner.exec.lane_wait_ms`, 0 when there was none: time to be admitted, time
in line, and time spent on a start that an earlier caller left. It does not count a command that
waits in the guest behind a job still running after its 202.

`GET /v1/jobs/{jobId}` accepts `Prefer: wait=N` for 1–25 integer seconds and reports honoured waits with `Preference-Applied: wait=N`; omit the wait preference for an immediate read.
A jail's terminal unknown job returns 200 `not_executed` with reason `unknown`. Every
terminal job read, executed, `not_executed` or `unknown`, removes the controller handle, and a
later read of it is 404. `DELETE /v1/jobs/{jobId}` kills one command's process group and
keeps the session, its files and its detached browser; the next exec then runs. It returns 200
`{"state":"cancelled"}` and removes the controller handle, so a later read or cancel is 404; a
reader already waiting on the job gets `not_executed` with reason `cancelled`. A job that had
already ended, or whose reply arrives with the cancel, returns 200 `{"state":"finished"}` and keeps
its result, which may be `unknown`, for `GET`. Ending a running
command needs `guest-v0.10.0` or later, whose agent has the 1,200-second exec deadline, and a jail
image with this route; otherwise the cancel is a 502 and the command runs on.
A caller that disconnects or half-closes before `exec` answers also ends its command, or keeps it
from being dispatched after a start, which itself goes on. Disconnecting from a job read cancels nothing. If the connection
breaks while the 202 is on its way or later, the job can run to its deadline or the session's end.
Retirement drops all jobs for the session. Terminal boot failure retires
the reservation and returns 200 `not_executed` with reason `boot_failure`; a failed pod,
owner reference or config Secret create after the pod name is recorded, and a recorded pod
Kubernetes reports not found, are boot failures. Other transport, health and Kubernetes errors
return 502 `not_executed` without destroying it.
The pod create is sent once, without the Kubernetes client's automatic retry, so its status is
that one attempt's answer. A pod create that fails with anything but a 400, 401, 403, 404 or
422 (a timeout, a 5xx, a 429 or a 409) may still commit, so the session's registry entry, with
its pod name and its share of the budget, stays held for 90 s whatever the immediate cleanup sees. The API server cancels a create
after at most 34 s, but etcd can still apply it after that. The reaper deletes a pod that lands
late and frees the entry only after the hold. The session name is not held: a subject with room in the
budget can start a same-name session at once, and with `running: 1` it cannot start any during
the hold. `DELETE /v1/sessions/{id}` during the hold returns 204 but frees no budget, and the
session stays `down` with reason `boot_failure` until the reaper frees it. The hold lives in
controller memory. After a restart, a pod already there is adopted or closed, and one that lands
later is not counted and ends at its deadline, as described above.
Terminating pods count against the budget until confirmed gone. Jail and profile images require SHA-256 pins.

### Boot preconditions

A profile may put a short-lived login in the guest. Every guest process can use or print it.
Use a login for one site, valid for at most five minutes, and restrict the profile's egress
to that site. Guest output, job results and artifacts pass through without a search for logins.

For example, add these keys to a profile that allows `https://site.example` and pins a guest
image with precondition support.

```yaml
preconditions:
  site: {kind: jwt, minRemainingSeconds: 30}
  admin: {kind: jwt}
```

On the first authenticated exec, supply one `x-dekopon-vm-precondition` header of at most
16,384 bytes including the `v1.` prefix. Follow the prefix with the unpadded base64url encoding
of a JSON array. Each object has a unique declared `name`, `kind` equal to `jwt`, the compact JWT
string in `value`, a non-secret receipt `id` and integer `expiresAt` equal to the JWT's `exp`
in Unix seconds. Both the entry and the JWT payload must be JSON objects. Names and receipt
IDs use 1–255 ASCII letters, digits, hyphens or underscores. Repeating a name in the profile
is a configuration error. Repeating it in the header fails verification.
The controller checks the entire set before pod creation and rechecks expiry immediately before
delivery. Each JWT must be unexpired with at least `minRemainingSeconds` left (default 30,
range 0–299). The site verifies the signature. A later exec cannot refresh the files.
On a booted session or a profile with no preconditions the runner discards the header and
records only that it was unused.

A refusal ends the session. HTTP 200 carries every failure at the failing stage, for example

```json
{"outcome":"not_executed","reason":"precondition_failed","preconditions":[{"name":"site","kind":"jwt","stage":"verify","code":"missing","retryable":false}],"truncated":false}
```

Fix `missing`, `wrong_kind`, `oversize`, `malformed`, `duplicate` and `undeclared` in the supplied
set before starting a new session. For `expires_too_soon` or `deliver_io`, `retryable: true`
means a fresh set on a new session may work. An image fetch can consume the remaining lifetime,
so `expires_too_soon` can occur at either `verify` or `deliver`.

The jail reports HTTP 503 `awaiting preconditions` for up to `jails.preconditionWaitSeconds`
(default 30). This wait shares the 60-second startup window after image fetch. The controller
uses authenticated `POST /preconditions` with the same header and the jail's matching
`x-dekopon-vm-session` ID. A jail verification refusal returns HTTP 400 with a failure array
to the controller, which relays it in the HTTP 200 exec refusal. If the wait expires or the
guest fails to confirm files, the jail's Kubernetes termination message lists the zero-based
positions of the affected names in sorted order. The controller reports `deliver_io` for them.

Only the session's runtime `emptyDir`, memory
and guest hold values. A read-only drive supplies `/run/preconditions/<name>` on guest tmpfs
(mode 0440, root:1000). The guest confirms the complete file list before the first command.
For example, `test -s /run/preconditions/site` checks the file without printing the login.

Verification spans carry names, kinds, receipt IDs and outcomes. A refused boot logs the failure
list once. For these profiles even full egress telemetry omits paths, queries, request and response
headers and body contents. The model route requires explicit `models: true` on the profile as
well as `jails.models`. Profiles without preconditions keep the existing default.

### Logins the guest never sees

`POST /v1/sessions/{id}/exec` accepts an `x-dekopon-egress-push` header: `v1.` then unpadded
base64url JSON, at most 16,384 bytes. Each bearer token in it names a host and exact paths:

```json
{"profile":"drn:…","cookies":[],"tokens":[{"token":"…","on":[{"form":"bearer","host":"api.anthropic.com","paths":["/v1/messages"]}]}]}
```

The controller forwards the header to the jail, which hands the tokens to the session's egress
gateway before the command starts. They stay in the jail's memory until the VM ends; a newer token
for a host replaces that host's older ones, and an exec without the header changes nothing. The
profile's `egress.allow` decides first: a token for a host it does not list is not kept.

On a host with a kept token, a request to a named path, whatever its query string, whose
`Authorization` is `Bearer dekopon-placeholder.<host>` leaves over HTTPS with the real token. Every
other request to that host is a 403, `refused:credential` in telemetry: another path, plain HTTP, no
placeholder, another token, or the placeholder beside a cookie or an `*api-key` header, which could
carry the VM's files to another account. In the guest, `claude` sends that placeholder for
`api.anthropic.com` when the command set no login or base URL.

A header that cannot be honoured whole is a 400 `not_executed` whose reason lists every problem, and
no VM boots: a token that names no paths, a token in a form other than `bearer`, cookies, a grant,
an unknown field, or two tokens for one host and path. There is no `x-dekopon-egress-return` answer.

`GET /v1/sessions/{id}/artifacts` lists `{path, bytes, sha256}` for an already-booted,
owned session. `GET /v1/sessions/{id}/artifacts/{path}` streams a file with `sha256`,
`Content-Length` and `Accept-Ranges: bytes` headers. Encode the entire relative path as
one URL segment (`nested/file.txt` → `nested%2Ffile.txt`). Range is forwarded unchanged;
C7 supplies 200/206 or 416 with `Content-Range`. Traversal is refused. Listings are capped
at 1 MiB; one active download per session holds its lease until body completion/drop,
returning 503 at capacity without blocking listings, other sessions or general API admission. Downloads
reuse the 30-second C7 HTTP deadline, stream without collecting the file, and refresh
in-memory activity as chunks pass. Artifact requests do not boot unstarted sessions.

Deployment also requires a C7-capable `jails.image`, the `vm-runner-jail` service account,
`smarter-devices/kvm` and `smarter-devices/net_tun` device resources, a writable node image cache, and controller RBAC for pod
get/list/create/patch/delete and Secret create. Nodes must permit the pod's namespaced
IP-forwarding/rp-filter sysctls. Low-port binding uses `ip_unprivileged_port_start=0`, not an
extra capability. Pods drop ALL capabilities and add only NET_ADMIN/SETUID/SETGID, with
fsGroup 1000. An owned Secret contains selected profile/shape/telemetry configuration;
the controller token itself is never copied into the pod. Project `jails.tokenFile` with
`controllerAudience`; it is reread on every C7 request. Jail readiness uses TCP plus an
authenticated health check. The 60-second boot window starts at successful init completion,
not pod creation. Each session also has a line for listings, job reads and downloads up to their
headers, separate from its commands and with the same eight places, and room for one `Prefer: wait`
read. A read past either answers 503 and says to send it again. Job cancels and closes join no line.
The controller holds at most 256 commands and reads and 128 cancels and closes in flight; more wait
to be admitted, except `Prefer: wait` reads, which answer 503. Health, whoami and session create and
list are admitted apart from all of these. Credential volumes declare mode 0400.
The jail root filesystem is read-only; runtime files use emptyDir, with a separate 16 MiB
console volume. Pods have a 60-second termination grace period and request
`smarter-devices/kvm` and `smarter-devices/net_tun`.
POST bodies are bounded to 1 MiB minus 64 bytes and 30 seconds; C7 HTTP calls have a
30-second timeout. Empty argv returns 400 and oversize bodies return 413.

## Explicit egress proxy

```sh
export OTEL_RESOURCE_ATTRIBUTES='vm_runner.session_id=019955e0-0000-7000-8000-000000000001,vm_runner.subject=system:serviceaccount:dekopon:default'
cargo run --locked --bin vm-runnerd -- egress --config examples/vm-runner.yaml \
  --profile travel --listen 127.0.0.1:8080 --ca-out /tmp/vm-runner-ca
```

The launcher supplies the session UUIDv7 and service-account subject through the standard
`OTEL_RESOURCE_ATTRIBUTES` variable; profile and shape come from validated config. These are
local launcher metadata, not guest-provided identity. Replace the example session ID per session.
Trust the newly written `ca.pem` in the guest and configure its explicit HTTP proxy. Restarting
rotates the CA; its private key stays in memory. Upstream TLS uses WebPKI roots.

HTTP/1.1 and TLS-in-CONNECT are inspected; unsupported protocols fail closed. Each inner Host
must agree with CONNECT and TLS SNI, and every forwarded request loses W3C trace headers.
The only credential the proxy adds is a [pushed login](#logins-the-guest-never-sees), and there is
no HTTP/2. An HTTP/1.1 `GET` carrying `Upgrade: websocket` and a
`Connection: upgrade` token keeps its `Upgrade`, `Connection` and `Sec-WebSocket-*` headers on
the request and on the upstream's 101, under the same destination and allow-list checks; the
model route never upgrades, and any other 101 is a 502. After a 101 the proxy splices the two
sockets byte for byte. The accepted cost: bytes to an allow-listed origin after a 101 are
uninspected, in every profile, with no config key to turn this off. The socket is one
`egress.request` exchange whose outcome is `upgraded`, with the bytes each way in its body-size
fields. Its URL query values and its request and 101 header values are recorded as `[redacted]`
(`user_agent.original` and the content types stay as sent).
After DNS resolution, every returned address must be global unicast before the proxy connects
using those exact addresses. Profile `egress.allowPrivate` CIDRs are the only exceptions (empty
by default); the origin allow-list still applies. Each entry must be `http://host[:port]` or
`https://host[:port]`; a bare host is a startup conflict. Requests received inside TLS that specify
HTTP are refused. Mixed public/private DNS answers fail closed.
DNS lookup failures are `refused:dns`; empty answers and prohibited addresses are
`refused:address`. Both return 403 with the usual refusal body.

Profile `egress.idleSeconds` defaults to 90, `maxConnectionSeconds` to 1800, and `maxConnections`
to 128. `maxConnections` must be 1–255: one blocking worker and one DNS lookup per connection,
plus the refusal-export and gateway UDP workers, fit Tokio's default 512-thread blocking pool.
Successful client reads or writes reset the idle timeout, not the maximum lifetime.
Excess connections close immediately. One background worker coalesces their `refused:connections`
`egress.refused` logs to at most one per second, with `egress.refused.count` giving the sockets
refused since the previous log; export never blocks the accept loop. Egress exchanges finish when
the response body ends, or when an upgraded socket closes, idles out or reaches its maximum
lifetime; destination, DNS, connection and header/query noise totals are logged every 60 seconds
and at shutdown. The jail also reports named nftables drop-counter deltas. Shutdown stops
accepting and drains the bounded workers and final counts before shutting down telemetry.

## Guest agent

`vm-guest-agent` runs as root inside a Linux guest and serves one length-prefixed JSON request
per vsock connection on port 1024. Separate connections are served concurrently, with at most 128
in flight; accepting waits at that bound. Execs run one at a time, alongside listings, reads and
pings. Exec runs as uid/gid 1000
with HOME and default cwd `/home/jail`; deadlines kill the process group, and stdout/stderr are
capped at 64 KiB each while excess output is drained. Closing the connection, half-closing its
write side, or sending any byte after the request frame cancels a queued or running exec and
suppresses its reply. `/artifacts` must be owned by uid 1000.
Artifact listing hashes regular files recursively without following symlinks; reads canonicalize
paths beneath `/artifacts` and open relative to a directory handle, so symlink replacements cannot
escape between the check and open. Large reads may return fewer bytes than requested to keep base64 and
its JSON envelope within the 1 MiB frame cap; continue at the returned byte count until `eof`.
A ping returns `{"ok":true}` with a `preconditions` array of installed names when present. Other platforms print `linux only` and exit 2.

## Guest toolkit

Alongside the browser tools, the image includes Python 3, uv 0.12.21, jq,
ripgrep (`rg`), zip/unzip and Poppler's `pdftotext`/`pdfinfo`. The exec-safe uv
wrapper uses system interpreters and disables automatic interpreter downloads,
while allowing `uv pip` to discover nearby/activated venvs. Venvs and its default
cache are writable under the jail home.
No pip or `python3-venv` package is separately installed. Package/network access
still follows the existing egress policy, with no new allowlisting.
See [the guest image README](images/guest/README.md#small-offline-toolkit) for
build-time offline smoke checks and image verification.

## Guest browser tools

The guest keeps its existing Playwright-backed custom `browse` CLI as the default.
`browse open` applies a desktop User-Agent and matching Chromium client hints.
Attached Node scripts can call `configurePage(page)` from `/opt/playwright/browser.cjs`
before navigating. See [the guest browser defaults](images/guest/README.md#desktop-browser-defaults)
for attachment lifetime, later clicks and site overrides.
It does **not** install Microsoft's `playwright-cli`. Alongside it, `agent-browser`
0.38.1 uses the checksum-pinned upstream Linux native binary (the same release asset
selected by that npm version's postinstall), on both amd64 and arm64. Both tools use
`/usr/local/bin/chromium`, the baked Playwright Chromium; no `agent-browser install`
or runtime browser download is needed.

Use `browse record start NAME` and `browse record stop NAME` across browser commands,
or `browse record NAME [--seconds N]` for a short video of the current tab. Use
`film` to speed it up and burn in subtitles. See the
[CDP video recipe and jail limits](images/guest/README.md#cdp-video-recipe).

```sh
browse open 'data:text/html,<h1>Local page</h1>'
browse snapshot
browse reset
agent-browser open 'data:text/html,<h1>Local page</h1>'
agent-browser snapshot
agent-browser close
```

The AB wrapper supplies the executable, launch args, socket directory and `guest`
session on every invocation because guest exec clears its environment. uid 1000
writes AB sockets/state under `/home/jail/.agent-browser` and its separate persistent
profile under `/home/jail/.agent-browser-profile`; it never attaches to browse's
port 9222 or `.browse-profile`. `close` stops AB but retains that profile until the
jail expires. Do not select browse's profile or CDP endpoint for AB. Upstream AB's
Unix daemon calls `setsid`, like browse's detached Chromium, so exec process-group
cleanup does not kill it; the VM lifetime still bounds both. No guest-agent or
isolation policy changes are required, and TLS verification remains enabled.

The image build runs a uid-1000, cleared-environment smoke test with data URLs
and a loopback HTTP server. It compares page identity with request headers,
checks open/snapshot/close across separate exec groups, kills each
client group on exit, and verifies browse and AB coexist without sharing pages. It also checks
recording refusals, page and tab changes, still time and subtitle timing in a 5× clip.
`verify.sh` checks the exported ext4 contains both CLIs, AB's native binary and the
Chromium target. Both architectures run the image checks. `KVM PR guest` boots
the amd64 artifact and checks the same identity through the jail's HTTPS proxy.

### Paired evaluation (instructions only)

Do not compare inside an existing jail or run this as part of an image build.
Use two newly named sessions per task/repetition, on an explicitly approved image,
with the same profile/shape, model/version, model settings, task text, starting URL,
egress policy and browser binary. Example setup against an authorized controller
(`TOKEN`, `CONTROLLER`, `PROFILE`, `TASK_URL` supplied by the operator):

```sh
pair=$(date +%s)-$RANDOM
fresh() {
  curl --fail-with-body -sS "$CONTROLLER/v1/sessions" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg profile "$PROFILE" --arg name "$1" '{profile:$profile,name:$name}')" | jq -er .sessionId
}
exec_in() {
  local session=$1; shift
  curl --fail-with-body -sS "$CONTROLLER/v1/sessions/$session/exec" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "$(jq -nc --args '{argv:$ARGS.positional,deadlineMs:25000}' -- "$@")"
}
browse_jail=$(fresh "eval-browse-$pair")
ab_jail=$(fresh "eval-ab-$pair")
exec_in "$browse_jail" browse open "$TASK_URL"
exec_in "$ab_jail" agent-browser open "$TASK_URL"
exec_in "$ab_jail" agent-browser set viewport 1280 900
# Give the model the same task separately, routed ONLY to the corresponding jail.
# Browse arm: "Use only browse for browser interaction; no agent-browser or direct CDP/Playwright."
# AB arm: "Use only agent-browser for browser interaction; no browse or direct CDP/Playwright."
# Keep all other instructions and budgets identical; alternate arm order between repetitions.
exec_in "$browse_jail" browse reset
exec_in "$ab_jail" agent-browser close
```

Inspect exec responses; if HTTP 202, await the returned controller job via
`GET /v1/jobs/{jobId}` before continuing. Record each arm's total model input/output
tokens (including retries/tool output), task correctness against the same predefined
answer rubric, end-to-end wall time, failures, and peak CPU/RSS/scratch usage from
available resource measurements (mark unavailable values, do not infer them from
image size). Include model, image digest, Chromium version, shape and repetitions.
Close each isolated session with `DELETE /v1/sessions/{id}` after its arm or task.
No evaluation campaign, deployment or release is performed by this change.

## Release builds

CI builds every package binary for native x86_64 and aarch64 Linux musl, then builds and
smoke-tests the runtime image without pushing. To build locally on either Linux architecture:

```sh
sudo apt-get install musl-tools
bash ci/build-release.sh "$(uname -m)-unknown-linux-musl"
```

The `dist/` directory contains target-suffixed binaries and individual SHA-256 checksums.
The Dockerfile takes a prebuilt `vm-runnerd` in its build context, uses digest-pinned Debian
trixie-slim with CA certificates, and defaults to uid/gid 1000; no compiler is included.

Maintainer-created annotated `v<package-version>` tags must point at current `main` HEAD.
The release workflow waits up to 20 minutes for that commit's CI checks, builds on both native
architectures, pushes untagged per-arch manifests, and publishes an attested multi-arch index at
`ghcr.io/dekopon-agents/vm-runner:<package-version>` plus binaries/checksums in a GitHub release.
Only the publish job can sign attestations or create a release; image jobs can push package
content but do not publish version tags. No workflow creates Git tags.

## Gateway egress

With the same session metadata, replace `--listen` with `--gateway 10.0.2.1` to bind UDP/TCP 53
and TCP 80/443 on that IPv4 address; both flags may also be used together. Binding these ports
requires the appropriate OS permission. The caller must configure the tap, guest route and
firewall; this command does not configure networking.

The DNS stub never queries upstream: allowed A names receive the gateway address (TTL 30),
allowed AAAA names receive NOERROR with no answers, and disallowed names or other types receive
NXDOMAIN. Each question emits `egress.dns` with its ASCII name, type and final decision;
malformed queries and frames emit `refused:protocol`, and QR=1 packets are never answered.
UDP replies are limited to 512 bytes; per-datagram I/O failures do not stop the stub.
DNS only answers usable peer addresses in the gateway's /30 (tests supply an explicit loopback
peer set); port-zero datagrams are dropped. Unspecified, broadcast, multicast and loopback
`--gateway` values are rejected alongside all configuration conflicts. TCP DNS has a 10-second
idle timeout and shares the connection cap and maximum lifetime with HTTP/TLS. Both gateway HTTP ports use the same fail-closed classifier and upstream address
policy as the explicit proxy; origin-form HTTP uses Host, and TLS uses SNI checked against Host.

## Model route (`jails.models`)

Optional, and additive: without it nothing below applies.

```yaml
jails:
  models:
    upstream: https://dekopon.dekopon.svc.cluster.local:9090 # dekopon-gatewayd's proxy listener
    clientCertSecret: vm-runner-jail-models-tls # cert-manager Secret in jails.namespace
```

The controller mounts `clientCertSecret` into each jail pod with the model route enabled at `/models-tls` (0440 root:1000
under the pod's fsGroup, like `/kube/token`). The Secret must hold `tls.crt`, `tls.key` and
`ca.crt`, and `ca.crt` must also anchor dekopon-gatewayd's server certificate. The controller also writes
`jails.models.subject` into the jail config: the caller's service account as
`namespace:name` (for example `dekopon:gylmar-vm`). A `subject` in the controller's own config
is ignored.

In the jail, the DNS stub answers `models.vm.internal`. Requests addressed to it by SNI,
origin-form Host or CONNECT skip the allowlist and the address policy. They go to `upstream`
over mTLS, and the jail rereads the Secret files on every connection, so rotation needs no
restart. Host is rewritten to the upstream authority and the path is unchanged. The jail sets
`x-dekopon-vm-subject` to the subject and `x-dekopon-vm-session` to its launch session (the
`--session` UUIDv7). It strips both headers from all guest egress (requests, trailers and
responses), so a guest can never set them. Guests use
`https://models.vm.internal` (Anthropic) or `https://models.vm.internal/v1` (OpenAI); the
paths dekopon-gatewayd serves are `/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses` and
`/v1/chat/completions`. `Jails` denies unknown fields and the jail parses the config the
controller writes, so ship both pins first, the controller Deployment image and `jails.image`
in `vm-runner.yaml`, then `jails.models`. A jail on a pre-route image exits at config parse with
`unknown field models`.

## Jail runtime and image cache

`vm-runnerd fetch-image --digest <ref@sha256:…> --cache <dir>` anonymously selects the native
Linux guest image, locks the cache directory, streams and verifies both layer digests, and
unpacks the rootfs before atomically publishing a digest/architecture directory. Layers are
limited to 16 GiB each and the expanded rootfs to 16 GiB. Registry references are restricted
to `ghcr.io`; alternate layer URLs are refused. Verified files and staging metadata are
fsynced before atomic rename, followed by fsync of the cache directory. The cache is trusted host storage;
delete an affected digest directory while no jail uses it to reset a damaged entry.

On Linux, `vm-runnerd jail --config <file> --profile <name> --session <UUIDv7>` boots Firecracker
with the profile's shape, a read-only cached rootfs, a fresh CA drive padded to 4 KiB, and a
sparse scratch ext4. Mount the cache read-only at `/images` and a fresh emptyDir at
`/run/vm-runner`. Supply `vm_runner.subject` via `OTEL_RESOURCE_ATTRIBUTES`. The container
requires uid 0 with exactly `NET_ADMIN`, `SETUID`, and `SETGID`, plus `/dev/kvm` and
`/dev/net/tun`, with default seccomp and container `allowPrivilegeEscalation: false`
(`--security-opt no-new-privileges` in Docker). The runtime image has no setuid/setgid files.
Set pod `fsGroup: 1000`; the runtime volume must be owned by group 1000.
Firecracker runs through util-linux `setpriv` as uid/gid 1000 with supplementary groups
1000 and the runtime `/dev/kvm` group, plus `/dev/net/tun`'s group when that device is not
world-readable/writable (duplicate groups are removed). Devices must allow group read/write
or world read/write; `/dev/kvm` may be root-owned mode 0660 with a host-specific group.
The VMM has zero effective, permitted, inheritable and ambient capabilities and `NoNewPrivs: 1`.
The bounding set is not cleared: no-new-privileges prevents gaining capabilities through exec.
Runtime files are group-writable; the private CA key stays in memory.
Shape keys `diskMBps` (default 100) and `netMbps` (default 200) set nonzero SI bandwidth
limits on the scratch drive and each NIC direction, using one-second token buckets. Guest serial output
and VMM diagnostics go to `/run/vm-runner/console/serial.log`, separate from stdout JSON telemetry.
A pre-boot VMM exit includes the first console line in its failure span.
Configure these **pod network-namespace sysctls before startup** (the container's default
`/proc/sys` mount is read-only): `net.ipv4.ip_forward=0`,
`net.ipv4.conf.all.rp_filter=1`, and `net.ipv4.conf.default.rp_filter=1`.
Gateway ports also require `net.ipv4.ip_unprivileged_port_start=0` with this capability set.
The jail verifies forwarding/rp_filter and the new tap's inherited `rp_filter=1`, installs the guest-source
and gateway-port firewall, then brings tap0 up. Node policy must permit those pod sysctls.
The runtime image includes digest-verified Firecracker 1.17.0, iproute2, nftables and e2fsprogs;
curl is removed after the Firecracker download (the guest retains curl). Fetch, tap, nftables
and drive failures emit `vm_runner.boot` spans with a phase and bounded failure cause.
SIGTERM kills and reaps the VM before flushing telemetry; the pod owns netns/emptyDir cleanup.

The same process serves gateway DNS, HTTP and HTTPS using the CA supplied to the guest.
The jail serves `:8080` before boot: authenticated `GET /healthz` returns 503 until the
guest answers `ping` and the jail checks its exec deadline with a no-op, then 200.
It also serves `POST /exec {argv, stdin?, deadlineMs}` and
`GET /jobs/{id}`. Tokens must have audience `vm-runner-jail` and exactly the subject from
`jails.controllerSubject`; C4's `auth.subjects` grants no jail access. GET admission is
independent of long-poll exec admission. Guest stdout, stderr and refusal reasons are capped
at 64 KiB each on a UTF-8 boundary, setting `truncated: true` when cut. A response deadline (0–25000 ms) returns
202 with a job ID. The guest runs each command for up to 1200 s, or 600 s if the guest
image only supports the older limit. Jail shutdown ends running work. The jail sends
each admitted exec once. Transport loss leaves an unknown outcome, never a false success or
automatic retry. The table retains at most 64 jobs, evicting non-running records first; when all
slots are active, exec returns
`{outcome: not_executed, reason: quota}` without sending anything to the guest.

Authenticated `GET /artifacts` lists guest files; `GET /artifacts/{path}` streams bytes with
a `sha256` header for the whole file. Percent-encode the path parameter, including `/` in
nested names (for example, `nested%2Fscreenshot.png`). Single byte ranges return 206 with
`Content-Range`; unsatisfiable byte ranges return 416. Unsupported units and multi-range requests are served in full.
At most four response bodies stream concurrently, in 64 KiB chunks, with slots released on
completion or cancellation. Transfers use a one-chunk backpressure channel and share the
existing 64-worker lifecycle owner with exec. Fetch artifacts after execution finishes: metadata is an
observation of guest files, not an immutable snapshot. Short or inconsistent chunks fail the
transfer rather than succeeding with truncation.

The explicit `cargo test --locked --test kvm` target requires the runtime setup above and
`KVM_GUEST_IMAGE`; ordinary `cargo test` excludes it. On Linux, ordinary `cargo test` needs `tini`
(the guest's init) on `PATH`. The KVM workflow probes `/dev/kvm` and
omits the hardware job when unavailable; when present it boots under the stated capability,
device and mount constraints. Both native Linux architectures still run ordinary CI.

Licensed under either of Apache-2.0 or MIT at your option.
