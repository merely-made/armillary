# Armillary documentation

Preserve host-owned authority, existing formats and independent crate feature boundaries. Read [documentation policy](DOC_POLICY.md) before editing.

Canonical migration and current receipts: `mere/design_docs/mere_docs/implementation_strategy/2026-10-19_family_promotion_plan.md`.

## Family documents

Service contracts and introduction (2026-12-29):
`graphshell/design_docs/graphshell_docs/implementation_strategy/2026-12-29_stack_components_plan.md`,
especially D2 to D8 and P3 to P6. Djinn admits, binds and revokes. Domain
owners supply typed services, consent vocabulary and checks at use. The
existing custody declaration is a migration target, not a pattern for
adding new services.

- [2026-07-07_armillary_founding_proposal](armillary_docs/research/2026-07-07_armillary_founding_proposal.md)

Execution and shutdown consolidation (2026-10-19): the [founding continuation](armillary_docs/research/2026-07-07_armillary_founding_proposal.md#executionshutdown-consolidation-2026-10-19) records shared lifecycle modules and explicit actor/task outcomes; host policy and pool-worker retirement remain separate.

Receiving qualification (2026-10-19): the founding continuation links the 19-test supplier gate and qualified Mere native/independent/Wasm consumers, while retaining the pool and later ownership gates.

Demand admission (2026-10-29): the [founding continuation](armillary_docs/research/2026-07-07_armillary_founding_proposal.md#demand-admission-consolidation-2026-10-29)
records the shared command gate, last-sender/inbox ownership and its qualification.
Product resource initialization uses standard `LazyLock`; policy stays with hosts.

- [Djinn ownership extraction](armillary_docs/implementation_strategy/2026-10-30_djinn_ownership.md): independent application door and resident lifetimes, immediate receiver migration and qualification.
- [Djinn slimming](armillary_docs/implementation_strategy/2026-10-31_djinn_slimming_plan.md): the completed custody and door split, plus the planned first-party `app-connect/v1` cutover.

- [Source splits](armillary_docs/implementation_strategy/2026-11-03_source_splits_plan.md): qualified declaration/authority, peer-observation, application-identity and platform-listener modules; all four source-size exceptions retired.

## Working principles

- **First-party upgrades (2026-12-29):** under `graphshell:stack-components D11`,
  update apps and resident together. Refuse incompatible pairs with a
  specific update or restart instruction. Preserve verified data and grants.

- **Door feature qualification (2026-11-03):** the default workspace gate
  does not select Djinn's `door-serve` consumer. A change to the door
  contract, listener enforcement or peer observations also runs the native all-feature consumer
  tests and the portable contract check; record which OS branches executed.
  The [source splits plan](armillary_docs/implementation_strategy/2026-11-03_source_splits_plan.md)
  carries this pass's scope and evidence.
