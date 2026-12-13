#!/usr/bin/env bash
set -euo pipefail
# Build a UEFI removable-media FAT image with the ArenaOS loader and kernel.
BOOT=${1:?usage: tools/mkimage.sh BOOTX64.EFI kernel.elf output.img}
KERNEL=${2:?usage: tools/mkimage.sh BOOTX64.EFI kernel.elf output.img}
OUT=${3:?usage: tools/mkimage.sh BOOTX64.EFI kernel.elf output.img}
SIZE_MB=${ESP_SIZE_MB:-16}
for f in "$BOOT" "$KERNEL"; do [ -f "$f" ] || { echo "missing input $f" >&2; exit 2; }; done
command -v mkfs.vfat >/dev/null && command -v mcopy >/dev/null || { echo 'mkfs.vfat and mtools required' >&2; exit 2; }
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
dd if=/dev/zero of="$OUT" bs=1M count="$SIZE_MB" status=none
mkfs.vfat -n ARENAOS "$OUT" >/dev/null
mmd -i "$OUT" ::/EFI
mmd -i "$OUT" ::/EFI/BOOT
mcopy -i "$OUT" "$BOOT" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$OUT" "$KERNEL" ::/kernel.elf
mdir -i "$OUT" ::/EFI/BOOT
mdir -i "$OUT" ::
