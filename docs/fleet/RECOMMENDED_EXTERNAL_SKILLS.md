# Recommended Agent Skills Stack for KiraOS Multi-Head Development

## 1. Bundled Core Skills (Included in This Archive — Install First)
1. **`kiraos-fleet-head`** (`skills/kiraos-fleet-head/SKILL.md`): Zero-hardcoded multi-head fork/PR coordinator, storage hygiene, Drive archive bootstrap, and live UEFI boot QA workflow.
2. **`kiraos-gstack-engineering`** (`skills/kiraos-gstack-engineering/SKILL.md`): Office-Hours pushback, 10-parallel-subagent execution, adversarial bug review, visual QA, and evidence-backed shipping.
3. **`kiraos-development`** (`skills/kiraos-development/SKILL.md`): Master 4-team OS architecture playbook across Core/Security, Compositor/Shell, Universal Runtime (macOS/iOS/Win32/Android/Linux), and KiraAI.

## 2. Top Community Open-Source Skills to Pair With KiraOS
| Skill / Repo | Best For Which Lane | Why It Helps |
| --- | --- | --- |
| **`obra/superpowers`** | All Heads (`Core`, `Runtime`, `AI`, `QA`) | Battle-tested spec-first decomposition, strict TDD red-green-refactor, subagent code review, and anti-hallucination verification discipline. |
| **`Orchestra-Research/AI-Research-SKILLs`** | `LANE_AI_ENGINE` & `LANE_QA_BOOT_RESEARCH` | Structured ML/systems research-to-code, quantization/KV-cache benchmarking, and rigorous ablation/critic scoring. |
| **`pbakaus/impeccable`** | `LANE_COMPOSITOR_SHELL` | High-precision UI/UX design vocabulary, visual hierarchy rules, and anti-slop visual critique for macOS/iOS-grade desktop polish. |
| **`thedotmack/claude-mem`** (pattern reference) | Multi-session Heads | Structured session memory compression so long-running OS heads retain exact build/ABI facts without context drift. |

> **Rule:** Never blindly overwrite KiraOS's `Checks 97a/97b`, `0 B` `.bss`, `<= 4.000 MiB`, or clean-room rules with generic external skill defaults. Always layer external skills *under* `kiraos-fleet-head` and `kiraos-gstack-engineering`.
