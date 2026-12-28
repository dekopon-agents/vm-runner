#!/usr/bin/env bash
set -euo pipefail
# The manifest and layers are the PR guest job's artifact, never a published tag.
cd "$RUNNER_TEMP/pr-guest"
for name in rootfs.ext4.zst vmlinux; do
  hash=$(jq -r --arg name "$name" '.layers[] | select(.annotations["org.dekopon.vm-runner.guest.rootfs"] == "rootfs.ext4" and $name == "rootfs.ext4.zst" or .annotations["org.dekopon.vm-runner.guest.kernel"] == "vmlinux" and $name == "vmlinux") | .digest | sub("^sha256:"; "")' manifest.json)
  test -n "$hash"
  printf '%s  %s\n' "$hash" "$name" | sha256sum -c
  sha256sum "$name"
done
hash=$(sha256sum manifest.json | cut -d' ' -f1)
export KVM_GUEST_IMAGE="ghcr.io/dekopon-agents/vm-runner-guest@sha256:$hash"
mkdir -p "$RUNNER_TEMP/images/sha256-$hash-x86_64"
zstd -d -c rootfs.ext4.zst > "$RUNNER_TEMP/images/sha256-$hash-x86_64/rootfs.ext4"
cp vmlinux "$RUNNER_TEMP/images/sha256-$hash-x86_64/vmlinux"
printf 'PR_HEAD=%s GUEST_MANIFEST_SHA256=%s ROOTFS_SHA256=%s\n' "$GITHUB_SHA" "$hash" "$(sha256sum "$RUNNER_TEMP/images/sha256-$hash-x86_64/rootfs.ext4" | cut -d' ' -f1)"
cd "$GITHUB_WORKSPACE"
cargo build -p vm-runner --locked --bin vm-runnerd
cargo test -p vm-runner --locked --test kvm --no-run --message-format=json > "$RUNNER_TEMP/kvm-build.jsonl"
python3 -c 'import json,sys; print(next(x["executable"] for x in map(json.loads,open(sys.argv[1])) if x.get("target",{}).get("name")=="kvm" and x.get("executable")))' "$RUNNER_TEMP/kvm-build.jsonl" > "$RUNNER_TEMP/kvm-executable"
mkdir "$RUNNER_TEMP/kvm-context"
cp Dockerfile target/debug/vm-runnerd "$RUNNER_TEMP/kvm-context/"
# The host-side KVM witness runs inside this container, not on the Ubuntu runner.
printf '\nUSER 0\nRUN apt-get update && apt-get install -y --no-install-recommends ffmpeg && rm -rf /var/lib/apt/lists/*\nUSER 1000:1000\n' >> "$RUNNER_TEMP/kvm-context/Dockerfile"
docker build --build-arg TARGETARCH=amd64 -t vm-runner:kvm "$RUNNER_TEMP/kvm-context"
gid=60000
while getent group "$gid" >/dev/null; do gid=$((gid + 1)); done
sudo chgrp "$gid" /dev/kvm
sudo chmod 0660 /dev/kvm
sudo chmod 0666 /dev/net/tun
jail=(docker run --rm --user 0:0 --group-add 1000 --cap-drop ALL
  --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID
  --security-opt no-new-privileges
  --device /dev/kvm --device /dev/net/tun
  --sysctl net.ipv4.ip_forward=0
  --sysctl net.ipv4.ip_unprivileged_port_start=0
  --sysctl net.ipv4.conf.all.rp_filter=1
  --sysctl net.ipv4.conf.default.rp_filter=1
  --sysctl net.ipv6.conf.all.disable_ipv6=0
  --sysctl net.ipv6.conf.default.disable_ipv6=0
  --tmpfs /run/vm-runner:rw,gid=1000,mode=2770
  -v "$RUNNER_TEMP/images:/images:ro" -v "$PWD:$PWD:ro" -w "$PWD"
  -e KVM_GUEST_IMAGE --entrypoint "$(cat "$RUNNER_TEMP/kvm-executable")")
"${jail[@]}" -e KVM_PR_GUEST=1 vm-runner:kvm --nocapture | tee "$RUNNER_TEMP/kvm-pr.log"
# One VM's disk over three starts, in a directory like the one the controller makes.
sudo install -d -m 2770 -o 1000 -g 1000 "$RUNNER_TEMP/drive"
for start in 1 2 3; do
  "${jail[@]}" -e KVM_DRIVE="$start" -v "$RUNNER_TEMP/drive:/drive" vm-runner:kvm --nocapture --ignored \
    --exact disk::a_kept_disk_brings_back_a_file_a_package_and_a_cookie_and_starts_when_full \
    | tee "$RUNNER_TEMP/kvm-disk-$start.log"
  grep -q 'test result: ok. 1 passed' "$RUNNER_TEMP/kvm-disk-$start.log"
done
receipt=$(sed -n 's/^Browser identity: //p' "$RUNNER_TEMP/kvm-pr.log" | jq -es --arg digest "sha256:$hash" '
  if length == 1 and .[0].guestDigest == $digest then .[0]
  else error("expected one browser receipt for the PR guest manifest") end')
printf '### Browser identity (amd64 Firecracker)\n\n~~~json\n%s\n~~~\n' "$receipt" >> "$GITHUB_STEP_SUMMARY"

upgrade_start() {
  local disk=$1 image=$2 step=$3
  local log="$RUNNER_TEMP/$disk-$step.log"
  if [[ $step == write ]]; then
    sudo install -d -m 2770 -o 1000 -g 1000 "$RUNNER_TEMP/$disk"
  fi
  KVM_GUEST_IMAGE="$image" "${jail[@]}" -e KVM_DRIVE="$step" -v "$RUNNER_TEMP/$disk:/drive" \
    vm-runner:kvm --nocapture --ignored --exact disk::a_new_image_keeps_user_files_and_replaces_the_system \
    | tee "$log"
  grep -q 'test result: ok. 1 passed' "$log"
}

images="$RUNNER_TEMP/images"
repository=${KVM_GUEST_IMAGE%@*}
legacy="$repository@sha256:2131d60e186838b3050435404b5f11a9653ebc3bb63d44cc6d54d835219c3be5"
target/debug/vm-runnerd fetch-image --digest "$legacy" --cache "$images"
upgrade_start current "$KVM_GUEST_IMAGE" write
upgrade_start current "$KVM_GUEST_IMAGE" same
upgrade_start legacy "$legacy" write
upgrade_start legacy "$legacy" same
upgrade_start interrupted "$legacy" write

fixture="$RUNNER_TEMP/fixture"
mv "$images/sha256-$hash-x86_64" "$fixture"
rootfs="$fixture/rootfs.ext4"
printf 'new system\n' > "$RUNNER_TEMP/system-change"
debugfs -w -R "write $RUNNER_TEMP/system-change /tmp/system-change" "$rootfs"
test "$(debugfs -R 'cat /tmp/system-change' "$rootfs")" = 'new system'
changed=$(sha256sum "$rootfs" | cut -d' ' -f1)
mv "$fixture" "$images/sha256-$changed-x86_64"
upgrade_start current "$repository@sha256:$changed" copy
for disk in current legacy; do
  upgrade_start "$disk" "$repository@sha256:$changed" changed
  upgrade_start "$disk" "$repository@sha256:$changed" again
done

mv "$images/sha256-$changed-x86_64" "$fixture"
sed '/^        sync -f \.$/a\
        if [ ! -e .paused ]; then touch .paused; sync -f .; echo "layer reset paused" > /dev/console; sleep 60; fi' \
  images/guest/vm-layer > "$RUNNER_TEMP/paused"
chmod 755 "$RUNNER_TEMP/paused"
debugfs -w -R 'rm /usr/sbin/vm-layer' "$rootfs"
debugfs -w -R "write $RUNNER_TEMP/paused /usr/sbin/vm-layer" "$rootfs"
paused=$(sha256sum "$rootfs" | cut -d' ' -f1)
mv "$fixture" "$images/sha256-$paused-x86_64"
upgrade_start interrupted "$repository@sha256:$paused" interrupt
upgrade_start interrupted "$repository@sha256:$paused" changed
