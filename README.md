# vm-runner

vm-runner gives an AI agent a small Linux computer of its own. It's a service you run on a Kubernetes
node. When a caller sends a command over HTTP, it starts a [Firecracker](https://firecracker-microvm.github.io)
virtual machine for them, runs the command there and answers with the output. The VM has a browser,
Python, Node, `claude` and `codex`. It opens only the sites you list, and it ends when nobody uses it.

[Dekopon](https://github.com/dekopon-agents/dekopon)'s agents use it as `ssh` and `scp`, through the
[vm plugin](https://github.com/dekopon-agents/dekopon-provider-vm). Other callers can use
[`openapi.yaml`](openapi.yaml) with a Kubernetes service account you allow.

It's still changing, and a new release can refuse the last one's config.

## Prepare a node

Run `kubectl get --raw /.well-known/openid-configuration` and note the `issuer`. The runner and VM
pods must be able to fetch the issuer's signing keys at `<issuer>/openid/v1/jwks`.

You need one Linux node, x86-64 or ARM64, with `/dev/kvm` and `/dev/net/tun`. Each device's group needs
read and write access. A virtual node needs nested virtualization. Offer the devices on only one node
because the runner counts one machine's memory and keeps files on one machine's disk.

1. **Offer the devices to pods.** Install
   [smarter-device-manager](https://github.com/smarter-project/smarter-device-manager) with this
   config. Each VM needs one `smarter-devices/kvm` and one `smarter-devices/net_tun`.

   ```yaml
   - devicematch: ^kvm$
     nummaxdevices: 4
   - devicematch: ^net/tun$
     nummaxdevices: 4
   ```

2. **Allow three network settings** that the kubelet refuses to pods by default. On k3s, add this to
   `/etc/rancher/k3s/config.yaml` and restart k3s. Elsewhere it's `allowedUnsafeSysctls` in the
   kubelet's own config, as a list.

   ```yaml
   kubelet-arg:
     - allowed-unsafe-sysctls=net.ipv4.ip_forward,net.ipv4.conf.all.rp_filter,net.ipv4.conf.default.rp_filter
   ```

3. **Check that your cluster's network plugin enforces NetworkPolicy.** Without that, every pod in the
   cluster can reach the runner and the VMs' pods, and only their tokens protect them.

## Install

Download [`examples/kubernetes.yaml`](examples/kubernetes.yaml) as `kubernetes.yaml`. Set `issuer` to
the value you found above and edit the other lines marked `CHANGE`. Copy the
64 hex digits after `@sha256:` from each set of [release notes](https://github.com/dekopon-agents/vm-runner/releases)
over the zeros. Use the latest `v…` digest for every runner image and `guest-v…` for the guest.
Leave the options off and keep `system:serviceaccount:vm-runner:agent` in `auth.subjects` for the first command.

```sh
kubectl apply -f kubernetes.yaml
kubectl -n vm-runner rollout status deployment/vm-runner
```

If it doesn't start, `kubectl -n vm-runner logs deployment/vm-runner` says what's wrong with the config.

Run this in one terminal and wait for `Forwarding from`.

```sh
kubectl -n vm-runner port-forward service/vm-runner 8443
```

In another terminal, ask the VM to say hello.

```sh
TOKEN=$(kubectl -n vm-runner create token agent --audience vm-runner)
curl -sS http://localhost:8443/v1/sessions/travel.default/exec -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"argv":["echo","hello"],"deadlineMs":240000}'
```

```json
{"outcome":"executed","exitCode":0,"stdout":"hello\n","stderr":"","truncated":false,"timedOut":false}
```

`travel` is the profile and `default` a name you choose. Another name is another VM. The first command
fetches the VM's image, which can take minutes. If it answers `still_starting`, send it again.

Stop the port-forward with Ctrl-C and replace the sample subject with your callers' service accounts.
Removing the sample subject ends its VM.

Wait for long commands to finish before changing the config. Shutdown cuts them off after 30 seconds.

**Running VMs keep their old site and model access across a runner restart.** Before tightening
egress rules or disabling models, have each caller copy out files they need from temporary disks
and end every affected VM. Use `stop` for kept disks and `DELETE` for the rest.

Apply and restart after each config change because the runner reads it at startup. Wait for the
rollout to finish before starting VMs again.

```sh
kubectl apply -f kubernetes.yaml &&
  kubectl -n vm-runner rollout restart deployment/vm-runner &&
  kubectl -n vm-runner rollout status deployment/vm-runner
```

## Options

Remove an option's prefix in `kubernetes.yaml` and edit its `CHANGE` lines before applying.
For example, `sed -i.bak 's/#keep //' kubernetes.yaml` enables kept disks.

- **`#tls`: HTTPS for callers.** Without it, their tokens cross the cluster's network in the clear. Put a
  certificate for `vm-runner.vm-runner.svc.cluster.local` in a TLS Secret called `vm-runner-tls`.
  Even with HTTPS enabled, the runner sends logins to VM pods over plain HTTP. Use a trusted cluster network.
- **`#keep`: files that outlive a VM.** Read [what you can lose](#what-you-can-lose) first. Kept files need
  `guest-v0.11.0` or newer: an older guest hangs the second time it starts.
- **`#signin`: a VM that's signed in to your site.** The caller sends a signed login with a command, and the
  runner signs the VM in without the login or the session ever entering it. Your site needs a path
  that takes a `POST` with `Authorization: Bearer <JWT>`, checks the signature, and answers 2xx or 3xx
  with its session cookie. The JWT's `aud` is the site's `https://` address, and it lives at most five
  minutes. The vm plugin sends it for you. Any other caller adds the header `x-dekopon-vm-precondition` to
  the command that starts the VM: `v1.` and then, in base64url without padding,
  `[{"name":"persona","kind":"jwt","id":"any-name","value":"<JWT>","expiresAt":<the JWT's exp>}]`.
- **`#models`: models without a key in the VM.** Requests to `https://models.vm.internal` go to the proxy
  in Dekopon's gateway. The Secret `vm-runner-models-tls` holds the `tls.crt` and `tls.key` the gateway
  accepts, and a `ca.crt` that also vouches for the gateway's own certificate. Once this is on, every
  profile without a sign-in has it, whatever its list of sites says. Set `models: false` in a profile
  to block model requests from new VMs.
- **`#otlp`: traces of what the VMs do.** Read [what it leaves open](#what-it-leaves-open) first. Put a
  file `headers`, with a line `Authorization: …`, in a Secret called `vm-runner-otlp`.

**For a site on your own network,** put its address range in the profile's `egress.allowPrivate`. Its
HTTPS certificate has to come from a public authority.

**A site that isn't on the list** looks to the VM like a name that doesn't exist. The log of the VM's pod
says why, in `egress.refused`.

## What you can lose

- **A VM's files go when it ends,** unless you keep them. It ends after `idleSeconds` without a command or
  a copy, at `maxSeconds`, and when you change `jails.image` or remove its profile. It can also end when it
  runs out of memory: Linux then kills a program in it, which can be the one that runs the commands.
- **Turning `#keep` on doesn't save what's already there.** A VM that was running then still loses its files.
- **Kept files can go without a warning.** When a new VM's disk doesn't fit in `disksGiB`, the runner deletes
  stopped VMs until it does, longest unused first, whoever's they are.
- **Kept files are one copy, on that node.** Copy out what you need. Closing a VM with `DELETE` also
  deletes its disk. Use `stop` to keep it.

## Upgrade

1. **Upgrading the runner ends running VMs.** Copy out files you haven't kept. Set the runner's new digest
   everywhere it stands in `kubernetes.yaml`, apply and wait for the rollout as at install. Kept files stay.
2. Only then change the guest's digest, apply and restart the runner. A kept VM gets the new guest at its
   next start. It keeps `/home/jail`, `/artifacts` and the rest of `/scratch` outside the system layer.
   Reinstall any system packages you added.

**After you change the guest's digest, never go back to runner 0.10.0 or older.** On startup, 0.10.0
can delete stopped VMs' disks whose original guest digest differs from the profile's, even after an upgrade.

## What it leaves open

- **An allowed site can receive anything the VM can read.** A page can persuade the agent to post files
  to any site on the list. The proxy doesn't inspect traffic once a WebSocket opens, and no setting
  disables WebSockets.
- **Every caller may use every profile.** The runner checks who calls and leaves it to them who may start
  what. Dekopon's broker has a policy for that. If you call the runner from something else, that's its job.
- **Somebody who breaks out of Firecracker is in that VM's pod,** as a user without capabilities, and the
  list of sites no longer holds them. They can read any telemetry headers, model client certificate
  and private key mounted in the pod. Use a telemetry login that can only write, and never give the
  account `vm-runner-jail` a permission.
- **Files are on the node unencrypted.** With `#keep` that includes the logins saved in a VM's browser, until
  the VM is deleted.
- **Whoever can create a pod in the namespace can pass it off as a VM.** Keep the namespace for the runner.
- **A site you sign VMs in to can give the session away.** A page that shows the request's headers or the
  session's id shows them to the VM. And once the site has ended a session, the next cookie by that
  name goes to the VM like any other.
- **Traces hold what the VMs did:** each address they opened, with the values in its query unless the name
  looks like a secret's. `full` detail adds headers and the first 4 KiB of text and JSON, sent and received.
  `telemetry.omit` leaves names out. For a profile that signs in to sites, paths, queries, headers and
  bodies stay out of traces. The site, the caller and each login's name and `id` are still visible.

## Licence

[Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), as you choose.

Report a security hole [privately in Dekopon's repository](https://github.com/dekopon-agents/dekopon/security/advisories/new).
