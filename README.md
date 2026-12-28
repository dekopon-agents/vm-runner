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
controller API fields, except that a command's answer says whether it timed out. CPU and memory are absent for older guests or when the guest cannot create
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

## VMs by name

A VM is named `{profile}.{name}` in the path and belongs to the caller who signs the request. The
same name from another caller, or in another profile, is another VM.

| Route | Does |
|---|---|
| `POST /v1/sessions/{profile}.{name}/exec` | starts the VM if needed, runs [one command](#commands), answers when it ends |
| `GET`, `PUT /v1/sessions/{profile}.{name}/files?path=PATH` | copies [one file](#files) out or in, or lists a directory |
| `GET /v1/sessions` | the caller's VMs, the [budget](#budget) and every profile there is |
| `POST /v1/sessions/{profile}.{name}/stop` | ends the VM and keeps its [disk](#kept-disks), where disks are kept |
| `DELETE /v1/sessions/{profile}.{name}` | closes the VM and deletes its files |

With a `jails` configuration, `serve` uses in-cluster Kubernetes credentials and rebuilds
its session registry from pod labels and annotations in `jails.namespace`.
**Deployment requirement:** this namespace is controller-owned. RBAC must grant pod
create/delete there only to the controller service account (apart from trusted cluster
administrators). Rebuild checks the subject annotation against its SHA-256 subject-hash
label (first 16 hex characters), the subject allowlist, configured profile and jail image.
Pods with the same subject, profile and name keep the oldest `creationTimestamp`, and the rest are deleted. Any other
pod with the `vm-runner/session` label that fails a check, such as one an earlier version left, is
closed at start and counts against the budget until it is gone; its `vm_runner.session.ended` log
says which check failed. A pod without that label is left alone. Pods are listed once, at start. One
that lands later, from a create the previous runner sent just before it stopped, is not counted. It
cannot boot without its config Secret, which nobody made, and Kubernetes ends it at its deadline.
Stop the old runner before starting the new one (`strategy: Recreate`): neither counts the VMs the
other starts, and a new one with another jail image closes the old one's.
A name is lowercase letters, digits and hyphens, at most 63, and does not start with a hyphen. A
profile's name may not be empty or hold a dot or a slash: `check` and `serve` refuse one. There is
no request that only reserves a VM. A VM that does not exist yet must fit the [budget](#budget).

Every ten seconds the reaper deletes pods and reservations exceeding the profile's idle or maximum
lifetime. Both lifetimes must be at least 60 seconds, and at most the 2147483647 that Kubernetes
allows a pod. A VM is in use while a command or a copy runs or it is starting, and its idle time
counts from the end of the last one. A start whose caller has left still counts until it is over.
A restart of the controller starts every VM's idle time again, so none goes early, and leaves its
age as it was. Each pod also carries `activeDeadlineSeconds`, the profile's `maxSeconds`, so
Kubernetes ends it if no runner does. An adopted pod keeps the deadline it was created with if that is the
shorter. Terminating pods still count against the budget until Kubernetes confirms they are gone,
but no request reaches them. Kubernetes cleanup errors are logged and retried without blocking API
admission; connect/read timeouts are 5/15 seconds.

`GET /v1/sessions` answers `{sessions, budget, profiles}`. `budget` is what `/v1/whoami` gives. Each session is
`{sessionId, name, profile, state, memoryMiB, ageSeconds, idleSeconds, endsInSeconds}`, with a
`reason` for a `down` one. `sessionId` is for finding the VM in telemetry; no route takes it.
`endsInSeconds` is when the VM ends if nobody uses it again; the reaper acts on it within ten
seconds. For a `down` VM it is 0, or what is left of the 90-second hold described below. Where [disks are
kept](#kept-disks), a session also has `diskMiB` and `diskUsedMiB`, and a `stopped` list names the
VMs that a command would start again.

`profiles` is every profile in the config, in its order:

```json
{"name":"qa","opens":["https://*.site.example"],"takes":["persona"],"memoryMiB":1152}
```

`opens` is the profile's `egress.allow` as written. `takes` is the sorted names of the logins under
its [`preconditions`](#signing-a-vm-in-to-a-site), `[]` when it has none. `memoryMiB` is what one VM of it
takes from the budget. Every caller in `auth.subjects` gets the same list. It says what exists, not
who may start it: the runner lets each of those callers start any profile, and the broker's policy
decides who may. A request for a VM of any other profile is answered 400 with `outcome: not_executed`,
`reason: bad_profile` and the names there are:
`no profile here is named "other"; there are qa and travel`.

`DELETE` closes a VM with a one-second pod grace period and returns 204 once Kubernetes confirms the
pod is gone. A name the caller has no VM by returns 404 `unknown_session`. Kubernetes request
failures return 502 `session_delete_failed`. If cleanup exceeds 20 seconds, the API returns 504
`session_delete_timeout`.
The reaper retries cleanup after either error. Where [disks are kept](#kept-disks), the name of a
stopped VM closes the same way, and its files go. A close does not queue behind the VM's
commands. It ends the running one, which answers `unknown`, those in line, which answer
`not_executed` with reason `vm_ended`, and a start, whose command answers `not_executed` with reason
`boot_failure`. The close waits in one case only: a pod create still in flight, so that the pod it
makes is deleted too. Without `jails`, requests for a VM return 503.

### Kept disks

```yaml
budget:
  memoryMiB: 2304
  disksGiB: 40 # all kept disks on this machine
  perCaller: { running: 2 }
jails:
  drivesHostPath: /var/lib/vm-runner/drives
```

Without `jails.drivesHostPath` a VM's files end with it. With it, a VM's disk is a file in a directory
of its own there, one for each caller, profile and name. On the same guest image the VM starts again
with its files, installed packages and saved cookies. Memory is not kept: programs and open pages end, and the
start that wakes a VM asks for its [login](#signing-a-vm-in-to-a-site) again.

```sh
curl -sS -X POST "$CONTROLLER/v1/sessions/travel.default/stop" -H "Authorization: Bearer $TOKEN"
```

`stop` answers 204 once the pod is gone, and again for a VM that is already stopped. It ends the
running command, as a close does. An idle VM and one at its maximum age are stopped the same way. The
guest first ends its programs and writes its disk, for at most 10 seconds of the pod's 20 seconds of
grace. A guest that does not answer is stopped anyway, and the next start repairs its filesystem.
A cookie with no expiry date ends with its browser.

| Status | `error` | When |
|---|---|---|
| 404 | `unknown_session` | the caller has no VM by this name, or it is being closed |
| 409 | `disk_not_kept` | disks are not kept, or this VM started before they were, so a stop would delete its files |
| 502, 504 | `session_stop_failed`, `session_stop_timeout` | Kubernetes failed, or the pod is not gone after 30 seconds; the files are kept |

`GET /v1/sessions` lists the caller's stopped VMs, with the space their disks really use:

```json
{"sessions":[],"stopped":[{"name":"default","profile":"travel","diskMiB":4096,"diskUsedMiB":310,"idleSeconds":540}],"budget":{"memoryMiB":2304,"memoryInUseMiB":0,"sessionsInUse":0,"maxSessions":2},"profiles":[{"name":"travel","opens":["https://www.google.com"],"takes":[],"memoryMiB":1152}]}
```

When the profile's guest image digest changes, the next start keeps `/home/jail`, `/artifacts` and
the rest of `/scratch` outside the system layer. The new image supplies the system. Reinstall any
system packages you added. A virtual environment in home survives but may need rebuilding.
The first command reports the reset in one line on stderr, even if a file copy woke the VM first.

Upgrade the controller and jail before changing the guest image. They can keep running guest
0.11.0 until then. Its disks keep their files on the first start with the new guest.

**Keep the upgraded controller in place after changing the guest image.** A disk created with
image digest A still records A after the VM starts with digest B. If the VM is stopped and its
profile still specifies B, controller 0.10.0 can delete the disk and its files on startup because
the digests differ.

The upgraded controller deletes a disk only on `DELETE` or to make room for another disk.
`disksGiB` bounds every disk together,
each at its full size, the shape's `diskMiB` when it was made. When a new one does not fit, the
stopped VM that was used longest ago goes first, whoever's it is. A running VM's disk never goes, and
starting a VM on the disk it has deletes none. If that leaves too little room, the command is refused
with reason `quota` and nothing is deleted:

```json
{"outcome":"not_executed","reason":"quota","message":"This machine's VM disks may use 7168 MiB and running VMs hold 4096, which is not deleted for room; this one needs 4096. Yours: travel.buyer, idle 12 min. Close travel.buyer, which deletes its files, or expect room in about 18 min if idle VMs stay idle."}
```

A disk that makes way for a new one is deleted only once the new one exists. If the runner dies before
that, its next start puts the disk back.

A stopped disk that a jail still holds, or that cannot be renamed, is passed over. One whose record
cannot be read stays and counts at its file's size, or as all of `disksGiB` if that cannot be read
either. When such disks take the room, the refusal says how much they and running VMs hold and to tell
the operator.

A stopped VM takes no memory and does not count as running. The memory refusal says to stop a VM
instead of closing it: `Stop travel.buyer, which keeps its files, or expect room in …`. The guest sees
the limit in `df -h /`. A full disk does not end the VM or keep it from starting, and `rm` makes room.
A disk keeps the size it was made with when `diskMiB` changes.

One pod at a time uses a disk: the jail holds a lock on it until its VMM is gone. While a VM is
stopping, its next command waits, within its own time limit, and then answers `still_starting`. The
directory is the only record of a stopped VM, so a runner that dies loses none.

To turn it on, in this order:

1. Pin `jails.image` to a jail that passes the guest digest to init. Pin profile images to
   `guest-v0.11.0` or later. Guests older than 0.11.0 hang on their second start.
2. Make the directory on the node, owned by 1000:1000 with mode 0700. Mount it in the controller's
   pod at the same path.
3. Set `jails.drivesHostPath` and `budget.disksGiB`. The first needs the second, and
   `disksGiB` alone keeps nothing. It must hold the largest configured `diskMiB`. VMs that run at
   that moment end with their files, as before.

### Budget

```yaml
budget:
  memoryMiB: 2304 # all VMs on this machine
  perCaller: { running: 2 }
```

`memoryMiB` bounds every VM together, whoever started it. Each takes its shape's `memoryMiB` plus
128, so 2304 holds two of 1024 or three of 512. `perCaller.running` bounds one subject's VMs.
Reservations, starting VMs and closing ones all count; a pod found at start counts by its own memory
limit, or as the whole machine if it has none. A profile that could never fit is a configuration
conflict. `budget` replaces `quotas`, and a file that still has `quotas` is refused at start.

A command or a copy in whose VM would not fit is refused at once, never queued: 400 with
`outcome: not_executed`, `reason: quota` and a `message`. `sessionsInUse` and `maxSessions` come with
it when the caller's own limit is reached. The message gives the limit and its use, the caller's own
VMs with their idle times, which of them to close if that would make room, and when room is expected
otherwise. A VM that is in use is "running a command or a copy". It is suggested for closing only
when the caller's idle VMs would not make room, and the message then says that closing ends what it
is running. Nothing is suggested when VMs already closing will make room. Room that waits for a VM in
use is given as "at the earliest". Other callers appear only in totals.

```json
{"outcome":"not_executed","reason":"quota","message":"This machine's VMs may use 2304 MiB and 2304 are in use; this one needs 1152. Yours: travel.buyer, idle 12 min. Close travel.buyer, or expect room in about 18 min if idle VMs stay idle."}
```

`GET /v1/whoami` returns
`{"subject":"…","budget":{"memoryMiB":2304,"memoryInUseMiB":1152,"sessionsInUse":1,"maxSessions":2}}`:
the machine's memory and the caller's own VMs.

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
  maxFileMiB: 64 # default; the largest file one copy may carry, in or out
```

`cpuRequestMilli` reserves CPU for both image-fetch init and jail containers without
changing their limits (the shape's `vcpus`). It must be nonzero and no greater than
each configured profile shape's `vcpus * 1000`. Memory request and limit remain
`memoryMiB + 128Mi` for each container (for example, 512 MiB guests use 640 MiB).

### Commands

```sh
curl -sS "$CONTROLLER/v1/sessions/travel.default/exec" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"argv":["echo","hello"],"deadlineMs":240000}'
```

```json
{"outcome":"executed","exitCode":0,"stdout":"hello\n","stderr":"","truncated":false,"timedOut":false}
```

The request starts the VM if it is not running, runs the command and answers once, when it ends.
`deadlineMs`, 1000–240000, is the time limit for all of that, waiting and starting included. A
command that reaches it is ended and answers with `timedOut: true` and the output it had. stdout and
stderr are capped at 64 KiB each. A larger input than 1 MiB is a [file](#files).

A command ends when its own process does. Whatever else is left in its process group is ended with
it. Start a program that must outlive its command with `setsid`: `setsid -f server > server.log 2>&1`.
A caller that disconnects or half-closes ends its command, or keeps it from being sent after a
start, which itself goes on. The VM and its files stay, and the next command runs.

What did not run says why, and what to do, in `message`, or in `preconditions` for
`precondition_failed`:

| Status | `reason` | When |
|---|---|---|
| 200 | `still_starting` | the start or a sign-in used up the time limit, or the VM was still stopping; send the command again, as `message` says |
| 200 | `still_busy` | an earlier command was still running at the time limit |
| 200 | `too_many_waiting` | eight commands already wait for this VM |
| 200 | `vm_ended`, `boot_failure`, `precondition_failed` | the VM was closed or did not start, or a login failed; after a failed `sign_in` the VM stays |
| 400 | `invalid_request`, `bad_name`, `bad_profile`, `quota` | the request is wrong, or there is no room |
| 413 | `request_too_large` | the body is over 1 MiB less 64 bytes |
| 502, 503 | `runner_failed`, `unavailable` | the runner, the jail or Kubernetes failed; the VM is kept |

`{"outcome":"unknown","message":…}` with 502 means the answer was lost after the command was sent, by
a close or a broken connection. It may have run, so look before sending it again. The runner never
sends a command twice.

Each VM has its own line for commands, so one that is starting or busy delays no other. A command
waits for the one ahead of it in the same VM. A caller that disconnects gives up its place, during a
start too. The start goes on, and the VM's next request waits for it instead of beginning another.
The `vm_runner.exec` span carries the wait as `vm_runner.exec.lane_wait_ms`: time to be admitted,
time in line, and time spent on a start that an earlier caller left.

### Files

```sh
curl -sS -T cart.csv "$CONTROLLER/v1/sessions/travel.default/files?path=cart.csv" -H "Authorization: Bearer $TOKEN"
curl -sS -o checkout.mp4 "$CONTROLLER/v1/sessions/travel.default/files?path=/artifacts/checkout.mp4" \
  -H "Authorization: Bearer $TOKEN"
```

PATH is an ordinary query value. A path that starts with a slash is absolute, and any other is
relative to `/home/jail`: `?path=cart.csv`, `?path=/artifacts/checkout.mp4`. `?path=/home/jail` lists
the home directory. A slash needs no encoding. A space, an accent, `%`, `&`, `#` and `+` do, so
`café menu.txt` is `?path=caf%C3%A9%20menu.txt`; a bare `+` is read as a space. The guest user's own
permissions decide what can be read and written, links included.

`PUT` needs a `Content-Length`, unless it has no body and so writes an empty file, and answers 204.
It writes beside the target and renames, so a copy that breaks off leaves the old file, and it keeps
the mode of a file it replaces. The directory must exist. `GET` of a file streams it with `Content-Length` and a `sha256` header. `GET` of a directory
answers `{"entries":[{"name":"cart.csv","type":"file","bytes":120}]}`, where `type` is `file`,
`directory`, `link` or `other`.

Copying in starts the VM, as a command does. Copying out starts only a VM whose [disk was
kept](#kept-disks). A copy cannot carry a
[login](#signing-a-vm-in-to-a-site), so it does not start a VM whose profile needs one. Copies run beside a
command, at most four at once for one VM, and each may take 240 seconds, starting included. A refusal
has the same shape as a command's:

| Status | `reason` | When |
|---|---|---|
| 400 | `not_a_file`, `directory_too_large` | a device or pipe, or `PUT` to a directory; a listing over 1 MiB |
| 403 | `forbidden` | the guest user may not read or write there |
| 404 | `not_found`, `not_running` | no such path; or no running or stopped VM to copy out of |
| 409 | `needs_command` | the VM needs a login to start; send a command with it first |
| 411 | `length_required` | a `PUT` with a body and no `Content-Length` |
| 413 | `file_too_large` | over `jails.maxFileMiB`, with `bytes` and `maxBytes`; refused before any byte moves |
| 501 | `guest_too_old` | the profile's guest image has no copy support; commands still run |
| 502 | `copy_failed`, `boot_failure`, `runner_failed` | the copy broke off, the VM did not start, or the runner, the jail or Kubernetes failed |
| 503 | `too_many_waiting`, `vm_ended`, `unavailable` | four copies already run; the VM was closed; no jails are configured |
| 504 | `still_starting` | the start took 240 seconds, or the VM was still stopping |
| 507 | `disk_full` | the VM's disk is full |

`bad_name`, `bad_profile` and `quota` answer 400 as for a command. `{"outcome":"unknown","message":…}`
with 502 means a `PUT` was sent and nothing confirmed it: the file is the old one or the new one, so
look before sending it again.

### When a VM does not start

A terminal boot failure retires
the VM and returns 200 `not_executed` with reason `boot_failure`; a failed pod,
owner reference or config Secret create after the pod name is recorded, and a recorded pod
Kubernetes reports not found, are boot failures. Other transport, health and Kubernetes errors
return 502 `not_executed` without destroying it.
The pod create is sent once, without the Kubernetes client's automatic retry, so its status is
that one attempt's answer. A pod create that fails with anything but a 400, 401, 403, 404 or
422 (a timeout, a 5xx, a 429 or a 409) may still commit, so the VM's registry entry, with
its pod name and its share of the budget, stays held for 90 s whatever the immediate cleanup sees. The API server cancels a create
after at most 34 s, but etcd can still apply it after that. The reaper deletes a pod that lands
late and frees the entry only after the hold. The name is not held, unless its [disk is
kept](#kept-disks) and that pod could still use it: a subject with room in the
budget can start a VM by the same name at once, and with `running: 1` it cannot start any during
the hold. A `DELETE` during the hold returns 204 but frees no budget, and the
VM stays `down` with reason `boot_failure` until the reaper frees it. The hold lives in
controller memory. After a restart, a pod already there is adopted or closed, and one that lands
later is not counted and ends at its deadline, as described above.
Terminating pods count against the budget until confirmed gone. Jail and profile images require SHA-256 pins.

### Signing a VM in to a site

The runner can sign a VM in to a site and hold the session itself, so neither the login nor the
session enters the guest. Name the login in a profile that opens the site:

```yaml
preconditions:
  site: {kind: jwt, minRemainingSeconds: 30, signIn: /sessions/pass, cookie: _site_session}
```

`signIn` is the path that takes the login and `cookie` the name of the site's session cookie. Both
are required. `minRemainingSeconds` is 0–299, default 30.

A command brings logins in one `x-dekopon-vm-precondition` header of at most 16,384 bytes: `v1.`,
then the unpadded base64url encoding of a JSON array.

```json
[{"name":"site","kind":"jwt","id":"receipt-1","value":"<compact JWT>","expiresAt":1767225600}]
```

`name` is one the profile declares, `id` a receipt that is not secret, and `expiresAt` the JWT's
`exp`. Names and receipt IDs use 1–255 ASCII letters, digits, hyphens or underscores. A JWT is valid
for at most five minutes, and its `aud` is one string: the site's https origin, which the profile's
`egress.allow` must open. The site checks the signature.

A profile with a `signIn` login can set `egress.oneSiteOf: previews.example.com` and list
`https://*.previews.example.com` in `allow`. Nothing in the family opens or resolves until the
first verified login in it. A login for `pr-1.previews.example.com` or `admin.pr-1.previews.example.com`
selects `pr-1` before the POST, even if sign-in fails. Within the family only that site and its
subdomains can then open or take logins, still subject to `allow`. Other domains are unchanged.
Start a new VM to change sites.

The command that starts a VM must bring every login its profile names, and they are checked before
the pod exists. A command to a running VM may bring any of them, to sign in again or as someone else.
One without the header changes nothing.

Before the command runs, the jail sends each login once, as a `POST` to `signIn` with
`Authorization: Bearer <login>` and no body. It goes out under the guest's own allow-list, address
check and TLS, and a redirect is not followed. From a 2xx or 3xx answer the jail keeps the named
cookie, in memory, until the VM ends, and drops the answer's other cookies. From then on:

- Every HTTPS request from the VM to that exact host leaves with the held cookie, in place of any the
  guest sent by that name. The guest's other cookies are untouched.
- Every answer from that host loses that cookie before the guest, a trace or a log sees it. A new
  value replaces the held one. An empty or deleted one ends the session, as when a page signs out. An
  answer to a request that left with an older session changes nothing.

A login that fails keeps the command from running. The answer is HTTP 200 and names every failure:

```json
{"outcome":"not_executed","reason":"precondition_failed","preconditions":[{"name":"site","kind":"jwt","stage":"sign_in","code":"refused","retryable":false,"status":401,"message":"the login was already used"}]}
```

| `stage` | `code` | What to do |
|---|---|---|
| `verify` | `missing`, `wrong_kind`, `oversize`, `malformed`, `duplicate`, `undeclared` | correct the header; `duplicate` is one name twice, or one login under two names |
| `verify` | `not_allowed` | use a login whose `aud` is one https origin the profile opens |
| `verify` | `expires_too_soon` | get a new login; fetching an image can use up the time one had |
| `sign_in` | `not_allowed` | use the site named in `message` or start a new VM. The login was not sent |
| `sign_in` | `refused` | read `message`, the first 4 KiB of the site's own words, and `status` |
| `sign_in` | `no_session` | the site answered `status` but set no such cookie; read its words in `message`, then check `signIn` and `cookie` |
| `sign_in` | `unreachable` | the site could not be reached or did not answer in time |

`retryable: true` means the same command may work with a new login: `expires_too_soon`,
`unreachable`, and `refused` with a 5xx. A failed `sign_in` leaves the VM running and its earlier
session as it was. A site has 30 seconds to answer a login, or what is left of the command's
`deadlineMs` if that is less, and the command has what remains. With nothing left it does not run, and
the answer is `still_starting`: the login has been used, so send the command again without it. Where
the site's words repeat the login, `message` has `[login]` instead.

What this does not do:

- A caller that hangs up during a start can leave a running VM that is not signed in. The next command
  with a login signs it in.
- Each host has one held cookie. It is lost when the VM ends or stops, so a VM started again on a
  [kept disk](#kept-disks) needs a login.
- Once the site has ended the session, a new cookie of that name reaches the guest like any other.
- A site that repeats request headers or its session id in a page shows it to the guest. Pages are
  not searched.

Spans carry login names, kinds, receipt IDs, the site and the outcome, never its words. For these
profiles even full egress telemetry omits paths, queries, request and response headers and body
contents. The model route requires explicit `models: true` on the profile as well as `jails.models`.
Profiles without `preconditions` keep the existing default, and there the runner discards the header
and records only that it was unused.

### Logins the guest never sees

`POST /v1/sessions/{profile}.{name}/exec` accepts an `x-dekopon-egress-push` header: `v1.` then unpadded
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

A header that cannot be honoured whole is a 400 `not_executed` whose message lists every problem, and
no VM boots: a token that names no paths, a token in a form other than `bearer`, cookies, a grant,
an unknown field, or two tokens for one host and path. There is no `x-dekopon-egress-return` answer.

### Deployment

Deployment also requires a C7-capable `jails.image`, the `vm-runner-jail` service account,
`smarter-devices/kvm` and `smarter-devices/net_tun` device resources, a writable node image cache, and controller RBAC for pod
get/list/create/delete and Secret create. Nodes must permit the pod's namespaced
IP-forwarding/rp-filter sysctls. Low-port binding uses `ip_unprivileged_port_start=0`, not an
extra capability. Pods drop ALL capabilities and add only NET_ADMIN/SETUID/SETGID, with
fsGroup 1000. An owned Secret contains selected profile/shape/telemetry configuration;
the controller token itself is never copied into the pod. Project `jails.tokenFile` with
`controllerAudience`; it is reread on every C7 request. Jail readiness uses TCP plus an
authenticated health check. The 60-second boot window starts at successful init completion,
not pod creation. The controller holds at most 256 commands and copies and 128 closes in flight; more wait to be
admitted. A copy out leaves that count when its first byte is sent, and stays one of its VM's four.
A controller told to stop lets requests finish for 30 seconds, then drops their connections, which
ends their commands, so replace it when no long command runs.
Health, whoami and the list of VMs are admitted apart from these. Credential volumes declare mode 0400.
The jail root filesystem is read-only; runtime files use emptyDir, with a separate 16 MiB
console volume. Pods have a 60-second termination grace period and request
`smarter-devices/kvm` and `smarter-devices/net_tun`.
POST bodies are bounded to 1 MiB minus 64 bytes and 30 seconds.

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

The only credentials the jail's proxy adds are a [pushed login](#logins-the-guest-never-sees)
and a held [session cookie](#signing-a-vm-in-to-a-site). Standalone `vm-runnerd egress` takes no VM
commands on either `--listen` or `--gateway`, so it receives no logins and can never select
a site under `egress.oneSiteOf`. In the [preview example](#when-a-preview-returns-nxdomain),
CONNECT to `pr-1.previews.example.com:443` gets HTTP 403 and gateway DNS returns NXDOMAIN
even though `allow` matches.

HTTP/1.1 and TLS-in-CONNECT are inspected; unsupported protocols fail closed. Each inner Host
must agree with CONNECT and TLS SNI, and every forwarded request loses W3C trace headers.
There is no HTTP/2. An HTTP/1.1 `GET` carrying `Upgrade: websocket` and a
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
in flight; accepting waits at that bound. Execs run one at a time, alongside copies and
pings. Exec runs as uid/gid 1000 with HOME and default cwd `/home/jail`. It ends when its own process
exits or at its deadline, and the rest of its process group is killed then. stdout/stderr are
capped at 64 KiB each while excess output is drained. Closing the connection, half-closing its
write side, or sending any byte after the request frame cancels a queued or running exec and
suppresses its reply.
Each copy is one connection, handed to a child process with uid/gid 1000, so the kernel decides what
it may open. `{"op":"files.read","path","maxBytes"}` is answered with a `file` frame and then the
file's bytes, or with a `directory` frame. `{"op":"files.write","path","bytes"}` is answered with
`ready`, takes that many bytes and answers `written`. A file is hashed only when it is sent.
`{"op":"settle"}` ends the guest user's programs, writes the disk and answers `{"ok":true}`.
A ping returns `{"ok":true}`. Other platforms print `linux only` and exit 2.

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
Use two newly named VMs per task/repetition, on an explicitly approved image,
with the same profile/shape, model/version, model settings, task text, starting URL,
egress policy and browser binary. Example setup against an authorized controller
(`TOKEN`, `CONTROLLER`, `PROFILE`, `TASK_URL` supplied by the operator):

```sh
pair=$(date +%s)-$RANDOM
exec_in() {
  local vm=$1; shift
  curl --fail-with-body -sS "$CONTROLLER/v1/sessions/$PROFILE.$vm/exec" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "$(jq -nc --args '{argv:$ARGS.positional,deadlineMs:240000}' -- "$@")"
}
browse_jail="eval-browse-$pair"
ab_jail="eval-ab-$pair"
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

Inspect each response's `outcome`, `exitCode` and `timedOut` before continuing. Record each arm's total model input/output
tokens (including retries/tool output), task correctness against the same predefined
answer rubric, end-to-end wall time, failures, and peak CPU/RSS/scratch usage from
available resource measurements (mark unavailable values, do not infer them from
image size). Include model, image digest, Chromium version, shape and repetitions.
Close each isolated VM with `DELETE /v1/sessions/$PROFILE.$vm` after its arm or task.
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

The release job picks independent versions for the runner and guest. Neither needs a version PR.
Choose a source on `main` that contains these workflows. GitHub runs the tag build from that source.
Run **Release runner from main** or **Release guest from main** on `main` twice.

1. Supply the full source commit as `sha` and a bare `X.Y.Z` as `version`. Leave `publish_commit`
   empty. Check `source` and `version` in the `release-preview` artifact. Its `previous` field
   gives the version of the latest matching tag. The preview publishes nothing.
2. Repeat those inputs with the preview's `commit` as `publish_commit`. The release App pushes
   an annotated tag only if the commit matches. The runner's `vX.Y.Z` tags a new commit with
   updated Cargo and OpenAPI versions, leaving `main` unchanged. The guest's `guest-vX.Y.Z`
   tags the source itself.

After [source CI passes](ci/README.md#release-checks), each GitHub release lists its attested
multi-architecture index under **Container images**. The runner publishes
`ghcr.io/dekopon-agents/vm-runner:X.Y.Z` with binaries and checksums. The guest publishes
`ghcr.io/dekopon-agents/vm-runner-guest:vX.Y.Z` and lists the guest files changed since the
last published guest, including changes from builds that failed after tagging.
Pin images by the digest in those notes.

## Gateway egress

With the same session metadata, replace `--listen` with `--gateway 10.0.2.1` to bind UDP/TCP 53
and TCP 80/443 on that IPv4 address; both flags may also be used together. Binding these ports
requires the appropriate OS permission. The caller must configure the tap, guest route and
firewall; this command does not configure networking.

The DNS stub never queries upstream: allowed A names receive the gateway address (TTL 30),
allowed AAAA names receive NOERROR with no answers, and disallowed names or other types receive
NXDOMAIN. For `oneSiteOf`, see [When a preview returns NXDOMAIN](#when-a-preview-returns-nxdomain).
The DEBUG span `egress.dns` records the question's ASCII name, type and final decision.
Malformed queries and frames emit `refused:protocol`, and QR=1 packets are never answered.
UDP replies are limited to 512 bytes; per-datagram I/O failures do not stop the stub.
DNS only answers usable peer addresses in the gateway's /30 (tests supply an explicit loopback
peer set); port-zero datagrams are dropped. Unspecified, broadcast, multicast and loopback
`--gateway` values are rejected alongside all configuration conflicts. TCP DNS has a 10-second
idle timeout and shares the connection cap and maximum lifetime with HTTP/TLS. Both gateway HTTP ports use the same fail-closed classifier and upstream address
policy as the explicit proxy; origin-form HTTP uses Host, and TLS uses SNI checked against Host.

### When a preview returns NXDOMAIN

Take a profile with `egress.oneSiteOf: previews.example.com` and an `egress.allow` entry of
`https://*.previews.example.com`. Both lookups below return NXDOMAIN with
`egress.decision` set to `refused:site` on the `egress.dns` span. To tell them apart, find the
`egress.refused` log by `dns.question.name` and read `egress.refused.reason`. This log remains
available at `drip` even when the DEBUG span is absent.

- Looking up `pr-1.previews.example.com` before sign-in gives
  `Sign in to a site under previews.example.com first.` [Sign the VM in](#signing-a-vm-in-to-a-site)
  to `https://pr-1.previews.example.com` with its next command. Standalone `vm-runnerd egress`
  always stays in this state because it takes no commands.
- Looking up `pr-2.previews.example.com` after selecting `pr-1` gives
  `This VM is on pr-1.previews.example.com. Start a new VM for another site.`
  The first verified login in the family selects the site before the POST, even if the
  POST fails. Use the current VM for `pr-1` or start a new VM and sign it in to `pr-2`.

For `pr-1` and its subdomains, DNS still checks the host against `allow`. Requests and
logins must match the scheme, host and port.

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
sparse scratch ext4. With `--drive <dir>` the scratch ext4 is `<dir>/scratch.ext4`, made at the first
start and repaired by `e2fsck` as uid 1000 at a later one. `<dir>` needs group 1000 and mode 2770. Mount the cache read-only at `/images` and a fresh emptyDir at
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
SIGTERM kills and reaps the VM before flushing telemetry, after the guest has written a kept disk; the pod owns netns/emptyDir cleanup.

The same process serves gateway DNS, HTTP and HTTPS using the CA supplied to the guest.
The jail serves `:8080` before boot: authenticated `GET /healthz` returns 503 until the
guest answers `ping`, then 200. Tokens must have audience `vm-runner-jail` and exactly the subject
from `jails.controllerSubject`; C4's `auth.subjects` grants no jail access. Every request names its VM's
session in `x-dekopon-vm-session`, and a jail started for another one answers 421 and does nothing, so
a command or login sent to a dead pod's reused address is not acted on. The caller gets `runner_failed`
and may send it again.
`POST /exec {argv, stdin?, deadlineMs}` answers when the command ends, or at `deadlineMs` (at most
240000) with `timedOut: true`. Guest stdout, stderr and refusal reasons are capped
at 64 KiB each on a UTF-8 boundary, setting `truncated: true` when cut. The jail sends
each admitted exec once. Transport loss and jail shutdown answer 502, never a false success or
automatic retry.
`GET /files?path=…&maxBytes=…` and `PUT /files?path=…` copy one file as [above](#files), over their
own guest connection, for at most 240 seconds. A refusal is `{"reason":…}` with its status.
Commands and other requests are admitted apart, 16 of each at once.

The explicit `cargo test --locked --test kvm` target requires the runtime setup above and
`KVM_GUEST_IMAGE`; ordinary `cargo test` excludes it. On Linux, ordinary `cargo test` needs `tini`
(the guest's init) on `PATH`. The KVM workflow probes `/dev/kvm` and
omits the hardware job when unavailable; when present it boots under the stated capability,
device and mount constraints. Both native Linux architectures still run ordinary CI.

Licensed under either of Apache-2.0 or MIT at your option.
