# sbxstate Tier A core

This directory contains the independent C++17 archive library (`libsbxstate`), the `SbxState` CLI, and CTest coverage.

- Build and usage: [`../docs/README_SBXSTATE.md`](../docs/README_SBXSTATE.md)
- Upstream source analysis: [`../docs/ANALYSIS.md`](../docs/ANALYSIS.md)
- Decisions and limitations: [`../docs/DECISIONS.md`](../docs/DECISIONS.md)

The current implementation only packs, verifies, and extracts archives to a new destination. It does not operate a live Sandboxie box, restore an existing box, or checkpoint process memory.
