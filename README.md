# Free Polygon

A standalone Polygon PoS mainnet JSON-RPC server, streaming mempool WebSocket API, and compact inverted transaction-hash indexer written in hand-written x86-64 assembly.

The binary links statically against Linux syscalls alone. There is no libc, no C/Go/Rust runtime, and no hosted upstream RPC dependency. All headers, blocks, receipts, state proofs, and pending transactions come directly from public Polygon devp2p peers over encrypted RLPx (`ETH/68`, `ETH/69`, `SNAP/1`, and `discv4` UDP discovery).

## Requirements

- Linux x86-64 (kernel 5.4 or newer) with AES-NI (`aes` flag in `/proc/cpuinfo`)
- GNU `binutils` (`as`, `ld`, `objcopy`) and `make`
- Outbound TCP/UDP access to public Polygon mainnet P2P peers

## Quickstart

Build the static binary:

```bash
make
```

Start the server in default `all` mode (JSON-RPC over HTTP/WS plus streaming mempool WebSocket on `127.0.0.1:8545`, auto-discovering Polygon mainnet peers via built-in bootnodes):

```bash
./build/free-polygon serve
```

Check peer sync status and query Polygon mainnet:

```bash
curl -s http://127.0.0.1:8545/healthz
curl -s http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
```

## Operating Modes

Select a mode with `--mode`:

| Mode | HTTP/WS JSON-RPC | Mempool WS Stream | Typical Use |
|---|---|---|---|
| `all` (default) | Enabled | Enabled | Single-process RPC and mempool feed |
| `rpc` | Enabled | Disabled | Minimal-memory static JSON-RPC endpoint |
| `mempool` | Disabled (health/status kept) | Enabled | Dedicated low-latency pending transaction stream |

In `rpc` mode, the mempool ring buffer and dedup tables are not allocated. In `mempool` mode, static state/EVM JSON-RPC calls return a mode-disabled error while `/healthz`, `/status`, and `/ws` mempool channels run continuously.

## Command Reference

```text
free-polygon serve [options]
free-polygon index [options]
free-polygon probe [peer]
free-polygon head  [peer]
free-polygon hash  <hex>
free-polygon version
free-polygon help
```

Common `serve` flags:

| Flag | Default | Description |
|---|---|---|
| `--mode all\|rpc\|mempool` | `all` | Active server subsystems |
| `--listen HOST:PORT` | `127.0.0.1:8545` | HTTP and WebSocket bind address (port `0` selects an ephemeral port and prints `LISTEN <ip>:<port>`) |
| `--mempool-listen HOST:PORT` | disabled | Optional dedicated bind address for mempool WebSocket clients (otherwise multiplexed on `--listen`) |
| `--max-peers N` | `24` | Target simultaneous ETH/SNAP peers (`1..64`) |
| `--max-peers-per-ip N` | `2` | Maximum simultaneous peers per remote IPv4 address |
| `--peer IP:PORT:NODEID` | none | Pin or add a specific RLPx peer (repeatable; also accepts `enode://` URIs) |
| `--bootnode IP:PORT:NODEID` | built-in | Override or add discv4 UDP bootnodes (repeatable) |
| `--no-discovery` | off | Disable UDP discv4 discovery and connect only to explicit `--peer` entries |
| `--mempool-cap N` | `8192` | Maximum active pending transactions in the bounded ring (`256..32768`) |
| `--rules FILE` | none | Path to JSON mempool rule definitions (see `examples/rules/`) |
| `--tx-index DIR` | none | Path to compact inverted tx-hash index directory |
| `--index-tail` | off | Append confirmed blocks into `--tx-index DIR` while serving |
| `--no-cors` | off | Disable `Access-Control-Allow-Origin` response headers |
| `--log-level quiet\|info\|debug` | `info` | Stderr logging verbosity |

Send `SIGINT` or `SIGTERM` for clean shutdown. The server closes active sockets, flushes any open tx-index tail checkpoint, unmaps buffers, and exits with status `0`.

## Measured Footprint

Measured on Linux x86-64 against live Polygon PoS mainnet peers with GNU Binutils `2.42` (`117` `.s` assembly modules):

| Metric | Value |
|---|---|
| Static ELF binary (`build/free-polygon.stripped`) | `255,432` bytes (`249 KiB`) |
| Static ELF binary (`build/free-polygon`, unstripped) | `524,504` bytes (`512 KiB`) |
| Idle RSS (`--mode rpc` / `mempool` / `all`) | `572` / `580` / `576 KiB` |
| Live mainnet synced RSS (`--mode rpc`) | `2.05 to 2.3 MiB` |
| Live mainnet synced RSS (`--mode mempool`) | `1.22 MiB` initial, `7.8 to 8.5 MiB` sustained |
| Live mainnet synced RSS (`--mode all`) | `4.72 MiB` initial, `8 to 13 MiB` sustained under active WS + RPC load |
| Local HTTP/1.1 keep-alive `eth_chainId` (50 calls, loopback) | `0.056 ms` p50, `0.080 ms` p95 |
| Live mainnet mempool pre-confirmation lead time (15 confirmed txs) | `733.9 ms` to `2,215.0 ms` p50 across live mainnet runs |

In `rpc` mode, RSS stays near `2.1 to 2.3 MiB` under live Polygon mainnet peers because mempool ring buffers are not allocated. In `mempool` and `all` modes, RSS starts at `1.2 to 5.0 MiB` and climbs to `7.8 to 8.5 MiB` (`mempool`) or `8 to 13 MiB` (`all` under simultaneous WS streaming and RPC/receipt load) as the default 8,192-entry pending ring fills. Lower `--mempool-cap` (minimum `256`) to reduce sustained RSS further.

## Build Verification

Verify that the compiled binary is a self-contained static x86-64 ELF with zero external symbol dependencies and a non-executable stack:

```bash
make check-binary
```

Manually:

```bash
file build/free-polygon.stripped
nm -u build/free-polygon
readelf -lW build/free-polygon.stripped | grep -E 'GNU_STACK|INTERP|DYNAMIC'
```

Expected output:

- `file`: `ELF 64-bit LSB executable, x86-64, statically linked, stripped`
- `nm -u`: empty (zero undefined symbols)
- `readelf -lW`: `GNU_STACK` flags `RW` (no `E`), zero `INTERP` or `DYNAMIC` segments

## Protocol Bounds and Security Notes

- **SNAP state window:** Public Polygon Bor peers normally retain flat SNAP/1 state for roughly the most recent 128 blocks. Historical state calls (`eth_getBalance`, `eth_call`, `eth_getStorageAt`, `eth_getProof`) outside peer SNAP retention fail unless a connected peer still serves that state root.
- **Cold transaction hash lookup:** Ethereum/Polygon devp2p peers index transactions by block, never globally by tx hash. Without `--tx-index`, `eth_getTransactionByHash`, `eth_getRawTransactionByHash`, and `eth_getTransactionReceipt` resolve pending transactions, warm recently-seen transactions, or transactions accompanied by an explicit block hash/number hint. Attach `--tx-index DIR` built with `free-polygon index` to resolve arbitrary historical tx hashes with full 32-byte hash verification.
- **Consensus model:** Headers, transactions roots, receipts roots, and SNAP/1 account/storage Merkle proofs are verified cryptographically against peer-advertised headers. The binary does not run Heimdall checkpoint validation or full chain execution from genesis.
- **Node identity and cryptography:** Each run generates a fresh ephemeral secp256k1 node key from Linux `getrandom` for RLPx and discv4 transport. The assembly secp256k1 implementation is optimized for compact size and is not hardened against local cache-timing side channels; never place valuable signing keys in this process.

## Documentation

- [docs/API.md](docs/API.md): Static JSON-RPC methods, HTTP endpoints (`/healthz`, `/status`, CORS, batching), and standard `eth_subscribe` WebSocket usage.
- [docs/MEMPOOL.md](docs/MEMPOOL.md): Streaming mempool WebSocket protocol, filter syntax, `status_update` confirmation events, pre-confirmation lead-time verification, and `--rules` JSON format.
- [docs/INDEXER.md](docs/INDEXER.md): Compact `mmap` inverted tx-hash index format, P2P building with `free-polygon index`, compaction, auditing, and live tail maintenance.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Assembly module layout, Linux syscall surface, epoll peer pool, EVM/precompile coverage, and memory bounds.

## License

Free Polygon is licensed under the **PolyForm Noncommercial License 1.0.0** with an additional grant for individual personal trading up to **$250,000 USD monthly notional volume**. See [LICENSE](LICENSE) for full terms.

- **Free:** Personal, educational, research, and noncommercial use, plus solo individual trading on your own account at or below **$250,000 USD** notional volume per calendar month.
- **Commercial license required:** Any company, trading firm, fund, protocol, or organization using this software in its infrastructure stack, backend, or product/service (regardless of volume), and any individual exceeding **$250,000 USD** monthly notional volume.
- **Commercial licensing contact:** `boshjerns@gmail.com`
