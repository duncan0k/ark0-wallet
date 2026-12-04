# Private-chain block samples

`landed/` contains blocks from a private chain whose key change took effect.
Block 2799 announces the change and is signed with P.
Block 2800 is the first block signed with N.

`lapsed/` contains blocks from a second private chain with its own keys and
challenge. Its announced change lapsed at block 3900, and P stayed in use.

The `samples` module in `src-tauri/src/proof.rs` defines the fixture layout.
Run the tests from `src-tauri` with `cargo test --locked --features privnet`.
