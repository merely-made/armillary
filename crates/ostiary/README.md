# Ostiary

The application door's contract: what an application says at Djinn's door
and how it says it. Applications depend on this crate; Djinn serves the other
side.

Default features are empty and build for Wasm.

| Feature | API | Native | Wasm |
| --- | --- | --- | --- |
| (none) | The hello and admission types, application declarations and grant vocabulary, route keys, generic wire envelopes and bounded synchronous framing | Yes | Yes |
| `native` | Endpoint discovery, the dialer, `AppConnection` and a launched application's handle (`launch::claim`) | Yes | Gated out |

Both doors share one frame, a 32-bit native-endian length before the body.
The browser door's body is JSON, which browsers fix; the application door's
is one canonical CBOR::Core item through cbor-core, strictly decoded, so a
projection keyframe or diff inside crosses as its sealed envelope (Mere's
engine split D225). The browser door's bound is 1 MiB and the application
door's 256 MiB (D227).

Every frame body is wiped when it is dropped. On a CBOR frame only the body
is: cbor-core encodes and decodes through a value tree of its own, and that
tree is not wiped (D229). JSON frames write straight into the wiped body.

`AppConnection::open_over` runs the handshake over a stream the caller
already holds, and `into_stream` hands the admitted stream to another
protocol, such as the projection session's generated calls.

Without `XDG_RUNTIME_DIR`, the Unix socket sits in personae's vault directory
(`$XDG_DATA_HOME` or `~/.local/share`, then `personae/vault`), the macOS
default; the path is copied here and pinned by a test, so this crate depends
on nothing from Dramatis. An `AppId` label and a declaration are statements
within the same-user boundary, not executable authentication.
