# Architecture

Free Polygon is assembled from standalone x86-64 `.s` modules using GNU `as --64` (Intel syntax, `.intel_syntax noprefix`, System V AMD64 ABI) and linked with `ld -static -z noexecstack -z separate-code --build-id=none`. Every module carries `.section .note.GNU-stack,"",@progbits`.

## Execution Model

A single Linux process drives all networking through an `epoll` event loop (`src/epoll_loop.s`) with non-blocking sockets:

- **UDP discovery (`src/discv4.s`, `src/bootnodes.s`):** Signs and verifies devp2p `discv4` packets (`Ping`, `Pong`, `FindNode`, `Neighbors`) using Keccak-256 and secp256k1, maintaining a bounded candidate table with bogon filtering and backoff timers.
- **Multi-peer RLPx pool (`src/peer_pool.s`, `src/peer.s`, `src/peers.s`):** Runs ECIES handshakes, AES-128-CTR + Keccak MAC framing (`src/frames.s`), Snappy wire decompression (`src/snappy.s`), and `ETH/68`, `ETH/69`, and `SNAP/1` multiplexing across up to 64 simultaneous peers. Periodic maintenance checks receipt availability against header `receiptsRoot`, evicts silent or stale peers, enforces `--max-peers-per-ip`, and hedges SNAP state fetches across healthy peers on stall.
- **HTTP/1.1 and WebSocket server (`src/http.s`, `src/status.s`, `src/ws_*.s`, `src/mempool_ws.s`):** Accepts persistent HTTP/1.1 keep-alive connections, `/healthz`, `/status`, CORS `OPTIONS`, JSON-RPC batches up to 100 calls, standard `eth_subscribe`, and Free Polygon streaming mempool subscriptions on `/ws` (plus an optional dedicated `--mempool-listen` socket).

## Module Map

| Layer | Modules |
|---|---|
| Entry, CLI and Loop | `main.s`, `cli.s`, `epoll_loop.s`, `http.s`, `status.s`, `transport_clock.s`, `util.s`, `codec.s`, `json.s` |
| Discovery and P2P Pool | `bootnodes.s`, `discv4.s`, `peer_pool.s`, `peers.s`, `peer.s`, `frames.s`, `eth.s`, `chain.s`, `head.s` |
| Cryptography and Wire | `aes.s` (AES-NI), `ecies.s`, `secp.s`, `tx_secp.s`, `keccak.s`, `sha256.s`, `crc32.s`, `rlp.s`, `rlp_encode.s`, `snappy.s`, `mpt.s`, `trie_root.s` |
| Chain Data and Receipts | `state.s`, `block.s`, `block_body.s`, `block_range.s`, `bor_author.s`, `bor_virtual.s`, `receipt_wire.s`, `receipt_parse.s`, `receipts.s`, `receipt_json.s`, `tx.s`, `tx_cache.s` |
| RPC, Fees and Filters | `rpc.s`, `block_rpc.s`, `proof_rpc.s`, `lookup.s`, `pending_rpc.s`, `fees*.s`, `filters*.s`, `subscriptions*.s` |
| EVM and Precompiles | `evm.s`, `evm_u256.s`, `evm_host*.s`, `evm_bor.s`, `evm_precompile*.s`, `evm_modexp.s`, `evm_p256.s`, `evm_bn_*.s`, `evm_bls_*.s`, `evm_kzg*.s`, `execution*.s` |
| Streaming Mempool | `mempool_ring.s`, `mempool_filter.s`, `mempool_rules.s`, `mempool_fanin.s`, `mempool_confirm.s`, `mempool_ws.s`, `pending_wire.s`, `pending_cache.s`, `ws_crypto.s`, `ws_frame.s`, `ws_handshake.s`, `ws_runtime.s` |
| Compact Tx-Hash Index | `txindex_format.s`, `txindex_reader.s`, `txindex_tail.s`, `txindex_builder.s` |

## Linux Syscall Surface

The binary talks directly to the kernel via `syscall` instructions with zero libc wrappers:

- Sockets and multiplexing: `socket`, `bind`, `listen`, `accept4`, `connect`, `setsockopt`, `getsockname`, `sendto`, `recvfrom`, `read`, `write`, `close`, `shutdown`, `fcntl`, `epoll_create1`, `epoll_ctl`, `epoll_wait`, `poll`
- Memory and files: `mmap`, `munmap`, `openat`, `pread64`, `pwrite64`, `fstat`, `fsync`, `ftruncate`, `renameat`, `mkdirat`, `unlinkat`
- Entropy, time and signals: `getrandom`, `clock_gettime`, `rt_sigaction`, `exit_group`

## Memory Bounds

Every runtime buffer and table has a fixed upper bound:

- **Mempool ring (`--mempool-cap`):** Defaults to 8,192 active entries (capped at 32,768) with a bounded raw payload arena and a 131,072-entry flat hash dedup ring (~4 MiB). Skipped completely in `--mode rpc`.
- **WebSocket clients:** Up to 128 simultaneous sockets with per-client outbound buffer caps; slow consumers are closed with code `1013`.
- **Tx-locator warm cache:** 8,192 fixed slots in memory; optional `--tx-index` shards are mapped read-only via `mmap(PROT_READ, MAP_SHARED)`.
- **EVM execution arena:** Bounded stack, memory, and state proof caches reclaimed between calls.
