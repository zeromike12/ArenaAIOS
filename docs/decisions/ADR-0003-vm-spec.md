# ADR-0003 — Fixed VM specification and TCG-only qualification

- **Status:** accepted (P00); supersedes the P00-E note for product boots
- **Context:** Guest behaviour must be reproducible and comparable between
  runs; accelerator choice can change instruction behaviour and timing.
- **Decision:** P00 product boots use one specification:

  ```text
  qemu-system-x86_64 -machine pc,accel=tcg -cpu max -smp 1 -m 256M
    -display none
    -drive if=pflash,format=raw,readonly=on,file=<OVMF_CODE>
    -drive if=pflash,format=raw,file=<per-boot OVMF_VARS copy>
    -serial file:<case>.log -debugcon file:<case>.debugcon
    -global isa-debugcon.iobase=0x402
    -drive format=raw,file=<case image>,if=ide
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
    -net none -no-reboot
  ```

  TCG is selected explicitly; KVM is not used even where `/dev/kvm` exists.
- **Rationale:** TCG is portable, deterministic enough for evidence, and
  explicitly accepted for P00 by M/C. `-cpu max` gives a superset of x86-64
  features so the kernel does not silently depend on missing CPUID bits.
- **Consequences:** no performance, hardware or SMP claims. Guest evidence
  qualifies software behaviour under TCG only. KVM or hardware-backed gates
  (P04 user mode, P05 FPU, P26 physical) need their own backend evidence.
- **Reconsideration trigger:** when a phase requires hardware-specific facts;
  then add a second, explicitly labelled backend and never mix results.

