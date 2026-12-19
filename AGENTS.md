# Coding agent entry point
Read dev/PRD.md, ARCHITECTURE.md, FEATURES.md, AGENT_SPEC.md, RULES.md, DESIGN.md, PHASES.md, ERRORS.md, COMPATIBILITY.md, TESTING.md and MEMORY.md (all under dev/) in full before modifying code. If missing or conflicting, stop and ask maintainer. PRD defines goals; FEATURES acceptance; ARCHITECTURE boundaries; AGENT_SPEC contracts; RULES constraints; DESIGN UI; PHASES sequencing; MEMORY factual current state. Do not silently resolve conflicts. Work only on approved phase. Update dev/MEMORY.md after every task. Never force-add dev/ or assessment data. Preserve licensing and attribution. Report actual tests, failures, changed files and blockers. Empty scaffolds are not implementations.


## Attribution
Project discovery inspired by [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools), a GPL-3.0 curated list. Independent project; no upstream implementation code included. See NOTICE.

## P00 reliability addendum
ERRORS.md, COMPATIBILITY.md and TESTING.md define mandatory reliability contracts. Foundation uses standard-library argparse and unittest; planned Typer/Rich and other dependencies remain unapproved for later phases. `cashewf doctor [--json]` and global `--debug` are implemented; interrupt exit 130. No assessment commands implemented. P00 remains open pending schema, fixture and rule approvals and hosted CI evidence.

The authoritative development structure is [Input, Processing and Output](docs/product.md). See [implementation status](codex-working-so-far.md) for verification and open gates. Historical phase notes above describe earlier work.
