# sbxstate Tier A core

This directory contains the independent C++17 archive library (`libsbxstate`), the `SbxState` CLI, and CTest coverage. Windows test builds also include the ASLR layout spike tool and T1/T2/T3 test targets.

- Build and usage: [`../docs/README_SBXSTATE.md`](../docs/README_SBXSTATE.md)
- Upstream source analysis: [`../docs/ANALYSIS.md`](../docs/ANALYSIS.md)
- Decisions and limitations: [`../docs/DECISIONS.md`](../docs/DECISIONS.md)

The current product implementation only packs, verifies, and extracts archives to a new destination. The Windows ASLR utility is a measurement harness, not a checkpoint engine. Nothing here operates a live Sandboxie box, restores an existing box, or checkpoints process memory.
