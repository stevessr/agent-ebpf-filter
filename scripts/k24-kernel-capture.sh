#!/usr/bin/env bash
# Boot an actual Linux guest with BPF LSM enabled; never attach on the runner.
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(realpath -m "${1:?output directory required}")"
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
kernel=""
for config in $(find /boot -maxdepth 1 -name 'config-*-generic' | sort -Vr); do
  candidate="/boot/vmlinuz-${config#/boot/config-}"
  if [[ -f "$candidate" ]] && grep -qx 'CONFIG_BPF_LSM=y' "$config" && grep -qx 'CONFIG_DEBUG_INFO_BTF=y' "$config"; then
    kernel="$candidate"; cp "$config" "$out/kernel-config.txt"; break
  fi
done
[[ -n "$kernel" ]] || { echo "No generic kernel with BPF LSM and BTF" >&2; exit 1; }
printf '%s\n' "$kernel" > "$out/kernel-image.txt"
# Ubuntu may install signed kernel images with root-only read permission.
sudo install -m 0644 "$kernel" "$tmp/vmlinuz"
kernel="$tmp/vmlinuz"
root="$tmp/root"
mkdir -p "$root"/{bin,dev,proc,sys,tmp}
cp /bin/busybox "$root/bin/busybox"
for app in sh mount ip poweroff; do ln -s busybox "$root/bin/$app"; done
clang-18 -O2 -g -target bpfel -D__TARGET_ARCH_x86 -DIFC_RESEARCH_CAPTURE \
  -Ibackend/ebpf -I/usr/include/x86_64-linux-gnu \
  -Wno-missing-declarations -c backend/ebpf/ifc_enforcer.c -o "$root/ifc-research.o"
gcc -O2 -Wall -Wextra -Werror -static research/k24_guest_workload.c -o "$root/workload"
(cd backend && GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -o "$root/capture" ./cmd/k24-capture)
cat > "$root/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc || poweroff -f
mount -t sysfs sysfs /sys || poweroff -f
mount -t devtmpfs devtmpfs /dev || poweroff -f
mount -t securityfs securityfs /sys/kernel/security || poweroff -f
ip link set lo up || poweroff -f
ip addr add 192.0.2.1/32 dev lo || poweroff -f
echo K24_GUEST_BOOT
/capture
rc=$?
echo "K24_GUEST_EXIT $rc"
poweroff -f
INIT
chmod +x "$root/init"
# PID 1 needs a console even before devtmpfs is mounted.
sudo mknod "$root/dev/console" c 5 1
sudo mknod "$root/dev/null" c 1 3
(cd "$root" && find . -print0 | cpio --null -o -H newc --owner=0:0 --quiet | gzip -1 > "$tmp/initramfs.gz")
# No guest NIC, host mount, credentials, or device passthrough.
timeout 300s qemu-system-x86_64 -machine accel=tcg -cpu max -smp 2 -m 1536 \
  -kernel "$kernel" -initrd "$tmp/initramfs.gz" \
  -append 'console=ttyS0 rdinit=/init lsm=bpf panic=-1 quiet loglevel=4' \
  -display none -serial stdio -monitor none -nic none -no-reboot \
  2>&1 | tee "$out/guest.log"
python3 research/extract_k24_capture.py "$out"
