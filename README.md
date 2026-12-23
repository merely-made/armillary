# Armillary

Experimental host-neutral execution mechanics, deferred demand admission,
bounded observation, and local application-door residency for the Merely stack
(promoted from [Mere](https://github.com/merely-made/mere) on 2026-10-19).

## Workspace

| Crate | Path | Role |
| --- | --- | --- |
| `armillary` | [`crates/armillary`](crates/armillary) | Supervised actors, fallible completion, optional async task scopes, and `armillary::demand` first-demand actor startup |
| `apparatus-core` | [`crates/apparatus-core`](crates/apparatus-core) | `std`-only bounded observation records (optional Serde; no actor dependency or global collector) |
| `djinn` | [`crates/djinn`](crates/djinn) | Finite local application door and resident service/task lifetimes ([`crates/djinn/README.md`](crates/djinn/README.md)) |
| `ostiary` | [`crates/ostiary`](crates/ostiary) | Portable application-door contract consumed by apps and clients in place of `djinn` |
| `peer-facts` | [`crates/peer-facts`](crates/peer-facts) | OS-level local connection peer inspection (Unix credentials, Windows token/image, macOS code signature) |

Concrete resident product assembly lives in
[Graphshell](https://github.com/merely-made/graphshell)'s `mere-resident`, and
the vault custodian lives in
[Dramatis](https://github.com/merely-made/dramatis)'s `djinn-custodian`. Design
notes live in [`design_docs/DOC_README.md`](design_docs/DOC_README.md).

## Build and check

```sh
cargo test --workspace
cargo test --workspace --all-features   # includes djinn's door-serve listener path
```

Builds on stable Rust (`rust-toolchain.toml`, MSRV 1.97.1). `Cargo.lock` is
untracked (`house resolved show <commit>`); enable commit hooks with
`prek install` and run `prek run --all-files`.

## License

MPL-2.0.

---

*This readme is periodically refreshed with an automated workflow. I edit as needed but take it with a grain of salt!*
