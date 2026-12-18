# FILia Android spike report 20261218-041113

build: target: aosp_cf_x86_64_only_phone-userdebug build: 17174557 (Android 17, SPL 2026-12-05, manifest default revision android17-qpr2-release) 
config: NET=slirp VSOCK=user VMM=qemu_cli CPUS=4 MEM=4096 BOOT_N=10 MATRIX_N=3 BOOT_TIMEOUT=1200 DOCKER_CPUS=4 steps: resources

## A.2.2 / A.2.3 Resources, QEMU command line, devices, host daemons
Host load at 04:11:17: 5.00 5.48 6.86, free MiB: 25625 (other work runs on this machine; timings are nested and disturbed)
Interrupted by hand at 04:17 (exit 130): the guest was in a boot loop.

### Result of the first boot attempt (no host change: NET=slirp, VSOCK=user, qemu_cli, 4 vCPU, 4 GiB)

* Container, assemble_cvd, run_cvd, the bundled QEMU 10.2.90 (KVM, `-cpu host`), U-Boot and the
  GKI kernel 6.18.32 all start (U-Boot to kernel at ~3 min after launch, nested).
* At ~19 s guest time, **first-stage `init` dies with `traps: init[1] trap invalid opcode`**
  -> kernel panic -> U-Boot -> same again (3 panics in 6 min). See raw/kernel.log.
* The faulting instruction (init from init_boot.img, ip 0x4d079e) is **`movbe`**. This build's
  `init` contains 205 movbe, 603 BMI2 (shlx/shrx/sarx/rorx/bzhi/andn), 37 AVX2 vpbroadcast and
  580 ymm instructions: the Android 17 x86_64 userland is built for **x86-64-v3** (Haswell+).
  Sandy Bridge (E5-2630) has neither MOVBE nor BMI2/AVX2.
* Older Cuttlefish builds need MOVBE too (Cuttlefish x86_64 = `silvermont` arch variant):
  android13-gsi 17257712 init: 106 movbe, no BMI2/AVX2; android14-gsi 17174556 init: 199 movbe.
* QEMU cannot add MOVBE under KVM on this host (`-cpu host,+movbe,enforce` and
  `max,+movbe,enforce` refused by QEMU 10.2.90 and 11.1.4; AVX2 likewise).
* => A.3 row "CPU (no AVX2)": **No-go for every prebuilt Cuttlefish image on this host.**
