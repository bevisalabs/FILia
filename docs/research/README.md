# Research, plans and reviews

Background documents for decisions in [ARCHITECTURE.md](../ARCHITECTURE.md) and the sandbox
setup in [ANALYSIS-HOST.md](../ANALYSIS-HOST.md). They record what was known and measured
when they were written (dates inside); the binding state is in ARCHITECTURE and ANALYSIS-HOST.

| Document | What | Date |
|---|---|---|
| [Secure KVM file detonation sandbox](Secure%20KVM%20file%20detonation%20sandbox.md) | How established sandboxes isolate, observe and capture networks; the case for jailed single-use KVM guests | 17 Dec 2026 |
| [Fable review – VM sandbox and eBPF sensor](Fable%20review%20%E2%80%93%20VM%20sandbox%20and%20eBPF%20sensor.md) | Independent review of the VM prototype and the sensor; items A1–A25, B1–B15 (status in ANALYSIS-HOST section 9) | 18 Dec 2026 |
| [Fable review 2026-12-19 – sandbox security and performance](Fable%20review%202026-12-19%20%E2%80%93%20sandbox%20security%20and%20performance.md) | Independent review of both sandboxes (Linux VM, Android own launcher): threat model, findings S1–S17 and P1–P6 ranked, what was applied in the same pull request with its tests, root commands, what remains | 19 Dec 2026 |
| [Sandbox load distribution](Sandbox%20load%20distribution.md) | Where a run's time goes; scheduler design and measurements (`vm/scheduler.py`) | 18 Dec 2026 |
| [Android guests for the sandbox](Android%20guests%20for%20the%20sandbox.md) | Feasibility of Android guests (Cuttlefish, emulator, containers; Samsung parsers) | 17 Dec 2026 |
| [Android integration plan](Android%20integration%20plan.md) | Phases A–D (D, Samsung, deferred by the owner); decisions; tests | 18 Dec 2026 |
| [Android Phase A spike 2026-12-18](Android%20Phase%20A%20spike%202026-12-18.md) | Phase A measured on a Broadwell host: boot, RAM, host daemons, parser triggers, crashes, observation, encryption, network; go/no-go | 18 Dec 2026 |
| [JPEG steganography techniques, detection and test data](JPEG%20steganography%20techniques%20detection%20and%20test%20data.md) | Current JPEG stego methods and tools, platform re-compression, detectors, datasets with licence status; recommendations for M6 and the rules | 18 Dec 2026 |
| [Video steganography techniques, detection and test data](Video%20steganography%20techniques%20detection%20and%20test%20data.md) | Where data hides in MP4/MOV/MKV/WebM, what TikTok, Instagram, WhatsApp and others do to uploads, rules for the container, M7, datasets | 18 Dec 2026 |
| [Safe pixel decoding and watermark detection plan](Safe%20pixel%20decoding%20and%20watermark%20detection%20plan.md) | Decode guest, FRAW, analysis guest, verdict records; open watermark decoders and their licences; differential method; threats; phases 0–6. Owner decisions at its top; binding design in [PIXEL-STAGE.md](../PIXEL-STAGE.md) | 18 Dec 2026 |
| [Platform markers: format](platform-markers/FORMAT.md) | The common format and the privacy priority of the four marker notes | 18 Dec 2026 |
| [Platform markers: Meta](platform-markers/meta.md) | Facebook, Instagram, WhatsApp, Messenger, Threads, Meta AI: FBMD, IPTC 2:103, ICC, encoders, `beam`, file names | 18 Dec 2026 |
| [Platform markers: TikTok, YouTube, Snapchat, X, Pinterest, LinkedIn, Reddit](platform-markers/video-social.md) | TikTok `vid:` and upload-copy JSON, YouTube handler and yt-dlp, Snapchat exports, the others' processing | 18 Dec 2026 |
| [Platform markers: messengers](platform-markers/messengers.md) | Signal, Telegram, Threema from pinned client source; iMessage, Discord, WeChat, Viber, LINE, Google Messages, Teams, Slack | 18 Dec 2026 |
| [Platform markers: provenance, AI generators, cameras and apps](platform-markers/provenance-ai-devices.md) | C2PA locations and assertions, CAWG, SEAL, IPTC Digital Source Type, generators, watermarks, Apple, Pixel, Samsung, cameras, editors | 18 Dec 2026 |

The four platform-marker notes are consolidated, with the privacy-relevant markers first, in
[PLATFORM-MARKERS.md](../PLATFORM-MARKERS.md); the notes are kept unchanged as its evidence and,
like the catalogue, are licensed CC BY-SA 4.0 (owner, 18 Dec 2026).

The research notes behind the sandbox report (isolation, observation, network capture,
forensics and evasion, what established sandboxes do) are in
[notes/Secure KVM file detonation sandbox/](notes/Secure%20KVM%20file%20detonation%20sandbox/).
