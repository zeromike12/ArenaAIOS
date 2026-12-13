#!/usr/bin/env bash
set -euo pipefail

# Build a superfloppy FAT disk image containing one UEFI application at the
# standard removable-media path \EFI\BOOT\BOOTX64.EFI (what OVMF boots).
#
# usage: infra/mkimage.sh <path-to.efi> <output-image>
# env:   ESP_SIZE_MB (default 64)

EFI="${1:?usage: mkimage.sh <path-to.efi> <output-image>}"
OUT="${2:?usage: mkimage.sh <path-to.efi> <output-image>}"
SIZE_MB="${ESP_SIZE_MB:-64}"

[ -f "$EFI" ] || { echo "mkimage: EFI binary not found: $EFI" >&2; exit 2; }
command -v mkfs.vfat >/dev/null 2>&1 || { echo "mkimage: mkfs.vfat missing (dosfstools)" >&2; exit 2; }
command -v mcopy >/dev/null 2>&1 || { echo "mkimage: mcopy missing (mtools)" >&2; exit 2; }

rm -f "$OUT"
dd if=/dev/zero of="$OUT" bs=1M count="$SIZE_MB" status=none
# Let mkfs.vfat pick FAT12/16/32 from the image size; OVMF supports all.
mkfs.vfat -n P00EESP "$OUT" >/dev/null
mmd -i "$OUT" ::/EFI >/dev/null
mmd -i "$OUT" ::/EFI/BOOT >/dev/null
mcopy -i "$OUT" "$EFI" ::/EFI/BOOT/BOOTX64.EFI >/dev/null

echo "mkimage: wrote $OUT (${SIZE_MB} MiB, FAT superfloppy)"
mdir -i "$OUT" ::/EFI/BOOT
