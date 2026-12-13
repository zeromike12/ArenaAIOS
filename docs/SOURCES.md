# Technical starting references

Checked for this baseline (2026-12-13); implementation agents must pin relevant spec/tool versions rather than tracking moving documentation blindly.

- Rust bare-metal x86-64 target: https://doc.rust-lang.org/rustc/platform-support/x86_64-unknown-none.html
- Rust UEFI target: https://doc.rust-lang.org/beta/rustc/platform-support/unknown-uefi.html
- QEMU system emulation and QMP/backend overview: https://www.qemu.org/docs/master/system/introduction.html
- QEMU testing (reference for testing infrastructure, not a guest acceptance suite): https://www.qemu.org/docs/master/devel/testing/main.html
- QEMU VirtIO GPU: https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html
- OASIS VirtIO v1.0 standard (select appropriate modern version before implementation): https://docs.oasis-open.org/virtio/virtio/v1.0/virtio-v1.0.html
- Linux syscall ABI: https://man7.org/linux/man-pages/man2/syscall.2.html
- FreeBSD Linux binary compatibility precedent (not code/architecture dependency): https://docs.freebsd.org/en/books/handbook/linuxemu/
- Mesa software renderer: https://docs.mesa3d.org/drivers/llvmpipe.html
- Mesa VirGL: https://docs.mesa3d.org/drivers/virgl.html
- Mesa Venus: https://docs.mesa3d.org/drivers/venus.html
- Blender system requirements: https://www.blender.org/download/requirements/
- Doom original source (game data separate; check shareware redistribution terms before bundling): https://github.com/id-Software/DOOM

Future ADRs should reference exact UEFI, Intel/AMD architecture manuals, ELF psABI, PCIe, ACPI, USB, NVMe, protocol versions and library licenses used. No external kernel source is authorized by this list.
