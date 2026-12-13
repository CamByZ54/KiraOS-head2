# KiraOS Current Baseline Snapshot (Dec 2026)

- **Repository:** `https://github.com/shubhamdwi110/KiraOS`
- **Version:** `v0.1.0-alpha`
- **Build & Compiler:** GCC 12.2 + `_FORTIFY_SOURCE=3` (`-Wvla -Wall -Wextra -Werror`, `0` warnings)
- **Freestanding Bare-Metal Kernel:** `build/kira-kernel.elf` — `10,880 B` (`text=3,507 B`, `data=0 B`, `bss=188,496 B`), higher-half `0xffffffff80000000` entry, 3 strict W^X `PT_LOAD` segments (`R E`, `R`, `RW`; `0` RWE), `7/7` host contract-proof suites PASS under `_FORTIFY_SOURCE=3` and ASan/UBSan.
- **Live C11 Userland Binaries:** 6 ELFs (`kira-init`, `kira-ctl`, `kira-compositor`, `kira-run`, `kira-ai`, `kira-pkg`) — `2,412,304 B` (`2.301 MiB`, fleet `.bss` `33,832 B`, zero artificial 4 MiB cap)
- **Verification Gates:**
  - `scripts/kira-security-gate.sh`: **238 / 238 PASS** (`0` fail, includes `Check 109a/109b` kernel W^X + contract-proof gates)
  - `make test`: **6 / 6 PASS** | `make test-kernel`: **7 / 7 PASS**
  - Stack hygiene (`-Wstack-usage=65536`): **0 functions `>= 64 KiB` stack** in both `src/` and `kernel/`
  - 16-parser mutational fuzzer: **128,000 inputs, 0 crashes / 0 ASan / 0 UBSan**

## Active Strategic Priority: Boot-to-Desktop Vertical Slice
- **Boot & Drivers:** UEFI/Multiboot handoff → PS/2 & USB HID keyboard/mouse → AHCI/NVMe disk → VirtIO/E1000 network.
- **Kernel & Hypervisor:** 2 MiB huge-page PMM/VMM (`W^X`), 256-entry IDT + Ring -1 fault isolation/quarantine, 4-level EPT, Type-1 VMX/SVM micro-hypervisor, O(1) capability-gated scheduler.
- **Persistent FS & Native Graphics:** Crash-safe journaled VFS (`kernel/fs/`), UEFI GOP linear framebuffer (`kernel/gfx/`), calm Light/Dark login screen & installer UI, and built-in KiraAI.
