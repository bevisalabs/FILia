# Research, plans and reviews

Background documents for decisions in [ARCHITECTURE.md](../ARCHITECTURE.md) and the sandbox
setup in [ANALYSIS-HOST.md](../ANALYSIS-HOST.md). They record what was known and measured
when they were written (dates inside); the binding state is in ARCHITECTURE and ANALYSIS-HOST.

| Document | What | Date |
|---|---|---|
| [Secure KVM file detonation sandbox](Secure%20KVM%20file%20detonation%20sandbox.md) | How established sandboxes isolate, observe and capture networks; the case for jailed single-use KVM guests | 17 Dec 2026 |
| [Fable review – VM sandbox and eBPF sensor](Fable%20review%20%E2%80%93%20VM%20sandbox%20and%20eBPF%20sensor.md) | Independent review of the VM prototype and the sensor; items A1–A25, B1–B15 (status in ANALYSIS-HOST section 9) | 18 Dec 2026 |
| [Sandbox load distribution](Sandbox%20load%20distribution.md) | Where a run's time goes; scheduler design and measurements (`vm/scheduler.py`) | 18 Dec 2026 |
| [Android guests for the sandbox](Android%20guests%20for%20the%20sandbox.md) | Feasibility of Android guests (Cuttlefish, emulator, containers; Samsung parsers) | 17 Dec 2026 |
| [Android integration plan](Android%20integration%20plan.md) | Phases A–D (D, Samsung, deferred by the owner); decisions; tests | 18 Dec 2026 |
| [JPEG steganography techniques, detection and test data](JPEG%20steganography%20techniques%20detection%20and%20test%20data.md) | Current JPEG stego methods and tools, platform re-compression, detectors, datasets with licence status; recommendations for M6 and the rules | 18 Dec 2026 |
| [Video steganography techniques, detection and test data](Video%20steganography%20techniques%20detection%20and%20test%20data.md) | Where data hides in MP4/MOV/MKV/WebM, what TikTok, Instagram, WhatsApp and others do to uploads, rules for the container, M7, datasets | 18 Dec 2026 |

The research notes behind the sandbox report (isolation, observation, network capture,
forensics and evasion, what established sandboxes do) are in
[notes/Secure KVM file detonation sandbox/](notes/Secure%20KVM%20file%20detonation%20sandbox/).
