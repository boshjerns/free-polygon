# Compact Inverted Tx-Hash Index

Polygon devp2p peers serve blocks and receipts by block number or block hash, never by global transaction hash. Free Polygon solves cold historical `eth_getTransactionByHash`, `eth_getRawTransactionByHash`, and `eth_getTransactionReceipt` lookups with an optional, self-contained binary index stored directly on disk and queried via read-only `mmap`.

No database server is required. Every lookup returns candidate block numbers that the RPC server fetches from peers and verifies against the full 32-byte Keccak-256 transaction hash before responding.

## On-Disk Layout

An index directory (`--tx-index DIR` or `--data-dir DIR`) contains:

| Path | Contents |
|---|---|
| `manifest.bin` | Fixed header with magic `FPTXIDX1`, format version, chain ID (`137`), shard count (`256`), bucket bit-width, `base_end_block`, `tail_head_block`, total `record_count`, and IEEE 802.3 CRC32 checksum |
| `shards/shard_00.idx .. shard_ff.idx` | 256 immutable shard files keyed by the first byte of the transaction hash. Each shard contains a bucket offset table followed by sorted 12-byte records `(fingerprint64_be, block_number_u32_le)` |
| `tail.log` | Crash-safe append-only confirmed block log for recent blocks not yet compacted into shards, each record frame CRC32-verified |
| `tail_blocks.log` | Block number and 32-byte block hash index paired with `tail.log` to detect parent hash divergence and rewind atomically on reorgs |

### Storage Sizing

Each indexed transaction consumes 12 bytes in the compacted shards plus small bucket table overhead.

| Indexed Transactions | Approximate Shard Footprint |
|---|---|
| 10 million | ~125 MB |
| 100 million | ~1.25 GB |
| 1 billion | ~12.5 GB |
| 5 billion | ~62 GB |

Because `serve` maps shard files with `mmap(PROT_READ, MAP_SHARED)`, private dirty RSS stays near zero while the Linux page cache serves hot buckets.

## Building an Index from P2P Peers

Index a bounded historical range `[start-block, end-block)` (`--end-block` is exclusive) directly from Polygon ETH/68 and ETH/69 peers (verifying `transactionsRoot` on every block):

```bash
./build/free-polygon index \
  --data-dir /var/lib/free-polygon/txindex \
  --start-block 71000000 \
  --end-block 71001000
```

Pass `--bucket-bits B` (`8..22`, default `16`) on initial creation to tune bucket table fanout, or `--peer IP:PORT:NODEID` (repeatable) to pin specific ETH/68 or ETH/69 peers.

Compact the append-only tail into sorted 256-way shards:

```bash
./build/free-polygon index \
  --data-dir /var/lib/free-polygon/txindex \
  --compact
```

Verify manifest and shard CRC32 integrity across the entire directory:

```bash
./build/free-polygon index \
  --data-dir /var/lib/free-polygon/txindex \
  --audit
```

Keep an index advancing continuously behind the chain tip with a confirmation lag (default `128` blocks):

```bash
./build/free-polygon index \
  --data-dir /var/lib/free-polygon/txindex \
  --follow \
  --confirmations 128
```

`index` rotates automatically across discovered or configured peers when a remote mainnet peer stalls, drops, or returns empty block replies. Interrupted runs resume cleanly from the last committed block because shard writes use temp-file + `fsync` + atomic `rename`, and tail frames validate CRC32 on startup.

## Serving with `--tx-index`

Attach the index to `serve` (read-only):

```bash
./build/free-polygon serve \
  --tx-index /var/lib/free-polygon/txindex
```

To also advance the confirmed tail inside `serve` without running a separate `index --follow` process:

```bash
./build/free-polygon serve \
  --tx-index /var/lib/free-polygon/txindex \
  --index-tail
```

## Lookup Resolution Order and Collision Safety

When a client calls `eth_getTransactionByHash`, `eth_getRawTransactionByHash`, or `eth_getTransactionReceipt` without a block hint:

1. Warm in-memory `tx_locator_cache` (8,192 recent block-derived entries)
2. Active `mempool_ring` (returns pending tx/raw, or `null` for receipt)
3. `tail.log` (recent confirmed blocks)
4. `shards/shard_<txhash[0]>.idx` via O(1) bucket offset + binary search on the 64-bit fingerprint

The index may return one or more candidate block numbers for a 64-bit fingerprint. `lookup.s` fetches each candidate block body from the peer pool, verifies the header `transactionsRoot`, and compares the full 32-byte Keccak-256 hash of every transaction in that block. Any 64-bit fingerprint collision is discarded automatically and never returned to the client.
