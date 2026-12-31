# JSON-RPC and HTTP API

Free Polygon serves HTTP/1.1 JSON-RPC on `POST /` (keep-alive enabled, up to 100 calls per batch), WebSocket upgrades on `GET /ws` and `GET /`, CORS preflight on `OPTIONS /`, and operational probes on `GET /healthz` and `GET /status`.

## Operational HTTP Endpoints

### `GET /healthz`

Returns `200 OK` with a compact JSON health summary:

```json
{
  "ok": true,
  "mode": "all",
  "chain_id": "0x89",
  "peers": 18,
  "snap_peers": 11,
  "head_block": 71234567,
  "tx_index_loaded": false
}
```

### `GET /status`

Returns `200 OK` with runtime metrics: uptime, active/ETH69/SNAP/receipt-verified peer counts, head block number and age, request counters, mempool ring counters and subscriber count, tx-index coverage, and mapped memory bytes. No private keys, peer secrets, or client IP addresses are exposed.

### CORS

By default, responses include `Access-Control-Allow-Origin: *` and `OPTIONS` preflight requests return `204 No Content` with `Access-Control-Allow-Methods: GET, POST, OPTIONS` and `Access-Control-Allow-Headers: Content-Type`.

## Supported JSON-RPC Methods

### Chain, Sync and Network

| Method | Description |
|---|---|
| `eth_chainId` | Returns `"0x89"` (Polygon PoS mainnet, 137) |
| `net_version` | Returns `"137"` |
| `net_listening` | Returns `true` when P2P peer pool is active |
| `net_peerCount` | Hex count of currently active ETH peers |
| `web3_clientVersion` | Returns `"free-polygon/x86_64-asm"` |
| `web3_sha3` | Keccak-256 hash of hex input bytes |
| `eth_syncing` | Returns `false` once connected to tip peers |
| `eth_blockNumber` | Current canonical head block number |
| `eth_protocolVersion` | Active ETH protocol version |
| `bor_getAuthor` | Recovers Bor block signer from header extraData seal |

### Blocks, Transactions and Receipts

| Method | Description |
|---|---|
| `eth_getBlockByNumber` | Header plus tx hashes (`false`) or full tx objects (`true`) |
| `eth_getBlockByHash` | Lookup by 32-byte block hash |
| `eth_getHeaderByNumber` | Header object without body fetch |
| `eth_getHeaderByHash` | Header object by hash without body fetch |
| `eth_getBlockTransactionCountByNumber` | Transaction count including Bor virtual state-sync tx when present |
| `eth_getBlockTransactionCountByHash` | Transaction count by block hash |
| `eth_getTransactionByBlockNumberAndIndex` | Transaction object at block index |
| `eth_getTransactionByBlockHashAndIndex` | Transaction object by block hash and index |
| `eth_getRawTransactionByBlockNumberAndIndex` | Signed RLP transaction bytes |
| `eth_getRawTransactionByBlockHashAndIndex` | Signed RLP transaction bytes by block hash |
| `eth_getBlockReceipts` | Verified receipts for every tx in a block (including Bor state-sync receipt) |
| `eth_getTransactionByHash` | Pending tx, warm cache, `--tx-index` lookup, or explicit 2nd-arg block hint |
| `eth_getRawTransactionByHash` | Raw signed bytes via pending/cache/`--tx-index`/block hint |
| `eth_getTransactionReceipt` | Receipt via warm cache/`--tx-index`/block hint (`null` while pending) |
| `eth_sendRawTransaction` | Validates signature/envelope and fans out to up to 8 active ETH peers |

### State, Proofs and Fees

| Method | Description |
|---|---|
| `eth_getBalance` | Verified SNAP/1 account proof against target block `stateRoot` |
| `eth_getTransactionCount` | Account nonce from verified SNAP/1 proof |
| `eth_getCode` | Contract bytecode verified against `codeHash` |
| `eth_getStorageAt` | Verified SNAP/1 storage trie proof |
| `eth_getProof` | EIP-1186 account and storage Merkle proof |
| `eth_gasPrice` | Derived from recent canonical blocks |
| `eth_maxPriorityFeePerGas` | Tip estimate from recent canonical blocks |
| `eth_feeHistory` | EIP-1559 base fee, gas used ratio, and reward percentiles |

### Local EVM Execution and Tracing

All execution runs locally in the x86-64 assembly EVM (Petersburg through Chicago, including BN254, BLS12-381, ModExp, P-256, and KZG precompiles) backed by peer-verified SNAP/1 state proofs.

| Method | Description |
|---|---|
| `eth_call` | Local call execution with optional state and block overrides |
| `eth_estimateGas` | Binary-search gas estimation |
| `eth_createAccessList` | EIP-2930 access list generation |
| `debug_traceCall` | Opcode trace or native `callTracer`, `flatCallTracer`, `4byteTracer`, `noopTracer` |
| `debug_traceTransaction` | Block prefix replay (up to tx index 511) with native tracers |

### Logs, Filters and Standard WebSocket Subscriptions

| Method | Description |
|---|---|
| `eth_getLogs` | Verified receipt log query over bounded block ranges |
| `eth_newFilter` / `eth_newBlockFilter` / `eth_newPendingTransactionFilter` | Stateful polling filters |
| `eth_getFilterChanges` / `eth_getFilterLogs` / `eth_uninstallFilter` | Poll and remove filters |
| `eth_subscribe` / `eth_unsubscribe` | Standard WS subscriptions (`newHeads`, `logs`, `newPendingTransactions`) |

## Examples

### Single RPC Call (`eth_call` USDC `totalSupply`)

```bash
curl -s http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "eth_call",
    "params": [
      {"to": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "data": "0x18160ddd"},
      "latest"
    ]
  }'
```

### Batch Request (up to 100 calls)

```bash
curl -s http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '[
    {"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},
    {"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}
  ]'
```

### Transaction Lookup with Explicit Block Hint

When running without `--tx-index`, pass the block number or block hash as a second parameter to fetch and verify any historical transaction:

```bash
curl -s http://127.0.0.1:8545 \
  -H 'Content-Type: application/json' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "eth_getTransactionReceipt",
    "params": [
      "0x0000000000000000000000000000000000000000000000000000000000000000",
      "0x43ee8a0"
    ]
  }'
```

## Error Codes

| Code | Meaning |
|---|---|
| `-32700` | Invalid JSON payload |
| `-32600` | Invalid JSON-RPC request or batch exceeds 100 calls |
| `-32601` | Method not found or disabled by `--mode` |
| `-32602` | Invalid method parameters |
| `-32000` | Peer unavailable, state root outside peer SNAP retention, or tx hash requires `--tx-index` / block hint |
