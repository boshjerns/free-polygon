# Streaming Mempool WebSocket API

Free Polygon ingests pending transactions directly from every connected Polygon ETH/68 and ETH/69 peer in parallel (`Transactions` `0x02` broadcasts and `NewPooledTransactionHashes` `0x08` -> `GetPooledTransactions` `0x09` fetches from up to two announcing peers).

Every transaction is deduplicated in an O(1) hash table before fan-out, stamped with `detected_at_ms` on first sighting, evaluated against pre-ecrecover filters (`to`, 4-byte selector, value) before recovering `from` when possible, and tracked against incoming canonical blocks to emit `status_update` confirmation events.

## Endpoint and Dual Protocol

Connect to `ws://127.0.0.1:8545/ws` (or the dedicated port configured via `--mempool-listen HOST:PORT`).

A single WebSocket connection can use either:

1. **Free Polygon streaming protocol** (messages containing `"action": "subscribe" | "unsubscribe" | "ping"`)
2. **Standard Ethereum JSON-RPC WS** (messages containing `"jsonrpc": "2.0"` and `"method": "eth_subscribe"` or any RPC method)

Up to 128 simultaneous WebSocket clients are supported. Each client has a bounded outbound write queue. If a slow consumer cannot drain events fast enough, the server closes that connection with WebSocket status code `1013` (`Try Again Later`) so healthy subscribers never stall.

## Streaming Protocol Messages

### Subscribe

```json
{
  "action": "subscribe",
  "channel": "pending_txs",
  "filters": {
    "to": ["0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"],
    "selectors": ["0xa9059cbb"],
    "min_value_wei": "0",
    "include_input": true,
    "include_raw": false
  },
  "since": 0
}
```

Available channels:

| Channel | Emits |
|---|---|
| `pending_txs` | First-seen valid pending transactions matching `filters` |
| `status_updates` | Lifecycle transitions when tracked pending transactions confirm in a canonical block or reorg |
| `blocks` | Verified canonical block headers |
| `logs` | Verified receipt logs matching address/topic filters |

Filter fields (all optional; omitting `filters` streams every matching event on the channel):

| Field | Type | Description |
|---|---|---|
| `to` | string[] (up to 64) | Match 20-byte recipient or contract address |
| `from` | string[] (up to 64) | Match 20-byte recovered sender address (uses cached secp256k1 recovery) |
| `addresses` | string[] (up to 64) | Match when either `from` or `to` is in the list |
| `selectors` | string[] (up to 64) | Match 4-byte calldata prefix (`0x........`) |
| `min_value_wei` | decimal or hex string | Minimum transaction `value` in wei (256-bit comparison) |
| `max_value_wei` | decimal or hex string | Maximum transaction `value` in wei (256-bit comparison) |
| `status` | `"pending" \| "confirmed" \| "all"` | Filter lifecycle status (default `"all"`) |
| `include_input` | boolean | Include calldata hex (default `true`; set `false` for compact frames) |
| `include_raw` | boolean | Include full signed RLP hex (default `false`) |

Pass optional `"since": <seq_or_timestamp_ms>` on `pending_txs` to replay matching transactions still held in the bounded ring buffer after a brief reconnect.

### Unsubscribe and Ping

```json
{"action": "unsubscribe", "subscription_id": "mp_1"}
```

Omitting `subscription_id` removes all streaming subscriptions on that socket.

Application-level heartbeat (RFC 6455 Ping/Pong frames are also handled automatically):

```json
{"action": "ping"}
```

Server replies with `{"type":"pong","ts_ms":1735600000000}`.

## Event Schemas

### `pending_tx` Event

```json
{
  "type": "event",
  "channel": "pending_txs",
  "data": {
    "tx_hash": "0x...",
    "type": "0x2",
    "from": "0x...",
    "to": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    "nonce": "0x1a",
    "value": "0x0",
    "gas": "0x186a0",
    "max_fee_per_gas": "0xba43b7400",
    "max_priority_fee_per_gas": "0x77359400",
    "selector": "0xa9059cbb",
    "input": "0xa9059cbb...",
    "detected_at_ms": 1735600000123,
    "detected_head_block": 71234567,
    "seq": 42,
    "rule": "erc20_transfer",
    "method_label": "transfer"
  }
}
```

### `status_update` Event (Pending -> Confirmed)

When a canonical block containing a tracked transaction is verified against peer headers and bodies:

```json
{
  "type": "event",
  "channel": "status_updates",
  "data": {
    "tx_hash": "0x...",
    "status": "confirmed",
    "block_number": 71234568,
    "block_hash": "0x...",
    "tx_index": 14,
    "receipt_status": "0x1",
    "gas_used": "0xcb40",
    "log_count": 1,
    "detected_head_block": 71234567,
    "detected_at_ms": 1735600000123,
    "confirmed_at_ms": 1735600002410,
    "confirmation_latency_ms": 2287
  }
}
```

`receipt_status`, `gas_used`, and `log_count` are populated when receipts for the block are already loaded, or `null` when confirmation is emitted directly from the verified block body for lowest latency.

Confirmed transaction hashes stay in the dedup ring (131,072-entry flat hash table) so late peer re-gossip is dropped instead of re-emitted as pending. On a shallow reorg, updated confirmation events carry the new canonical `block_hash`.

## Custom Rule Files (`--rules`)

Pass `--rules path/to/rules.json` at startup to tag matched transactions with named `"rule"` and `"method_label"` fields. Two rule formats are supported:

### Selector-Map Form (used in `examples/rules/*.json`)

Maps each 4-byte selector directly to its `"method_label"` and matches `addresses`:

```json
{
  "rules": [
    {
      "name": "erc20_transfers",
      "addresses": [
        "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"
      ],
      "selectors": {
        "0xa9059cbb": "transfer",
        "0x23b872dd": "transferFrom",
        "0x095ea7b3": "approve"
      }
    }
  ]
}
```

### Selector-Array Form

Matches `"to"` addresses and a selector list with a single rule-level `"method_label"`:

```json
{
  "rules": [
    {
      "name": "usdc_transfer",
      "to": ["0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"],
      "selectors": ["0xa9059cbb"],
      "method_label": "transfer"
    }
  ]
}
```

## Minimal Python Client Example

```python
import asyncio, json, websockets

async def main():
    async with websockets.connect("ws://127.0.0.1:8545/ws") as ws:
        await ws.send(json.dumps({"action": "subscribe", "channel": "pending_txs"}))
        print(await ws.recv())
        await ws.send(json.dumps({"action": "subscribe", "channel": "status_updates"}))
        print(await ws.recv())
        for _ in range(10):
            print(await ws.recv())

asyncio.run(main())
```

## Verifying Pre-Confirmation Lead Time

To prove that `pending_txs` delivers live Polygon transactions strictly before they are mined on-chain:

1. Read the current head with `eth_blockNumber` and subscribe to `blocks`, `pending_txs`, and `status_updates` on `ws://127.0.0.1:8545/ws`.
2. When each `pending_txs` message arrives, record the client monotonic receive timestamp (`client_pending_rx_ms`) and the latest known canonical block (`head_block_at_detection`).
3. When a matching `status_updates` event arrives with `status == "confirmed"`, check three conditions:
   - `mined_block_number > head_block_at_detection` (the transaction reached the client before the block containing it existed)
   - `client_status_rx_ms > client_pending_rx_ms` and `confirmation_latency_ms > 0`
   - `eth_getBlockByNumber(mined_block_number, false)` contains `tx_hash` and `eth_getTransactionReceipt(tx_hash, mined_block_number)` returns the confirmed receipt

Self-contained verification script (collects 10 pre-confirmation transactions within 60 seconds and prints min/p50/p95/max lead times):

```python
import asyncio, json, statistics, time, urllib.request, websockets

RPC_URL = "http://127.0.0.1:8545"
WS_URL = "ws://127.0.0.1:8545/ws"

def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(RPC_URL, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["result"]

def to_int(v):
    return int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v or 0)

async def verify():
    head = to_int(rpc("eth_blockNumber"))
    pending = {}
    verified = []
    async with websockets.connect(WS_URL, max_size=4 * 1024 * 1024) as ws:
        for ch in ("blocks", "status_updates", "pending_txs"):
            await ws.send(json.dumps({"action": "subscribe", "channel": ch}))
            while True:
                ack = json.loads(await ws.recv())
                if ack.get("type") == "subscribed" and ack.get("channel") == ch:
                    break
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and len(verified) < 10:
            raw = await asyncio.wait_for(ws.recv(), timeout=max(1.0, deadline - time.monotonic()))
            now_ms = time.monotonic() * 1000.0
            msg = json.loads(raw)
            ch = msg.get("channel", "")
            d = msg.get("data", msg) if isinstance(msg.get("data"), dict) else msg
            if ch == "blocks":
                b = to_int(d.get("number") or d.get("block_number"))
                if b > head:
                    head = b
            elif ch == "pending_txs" and d.get("tx_hash"):
                h = d["tx_hash"].lower()
                pending.setdefault(h, (head, now_ms))
            elif ch == "status_updates" and d.get("status") == "confirmed":
                h = (d.get("tx_hash") or "").lower()
                mined = to_int(d.get("block_number"))
                if mined > head:
                    head = mined
                if h in pending:
                    detect_head, detect_ms = pending[h]
                    lead_ms = round(now_ms - detect_ms, 1)
                    srv_ms = int(d.get("confirmation_latency_ms") or 0)
                    if mined > detect_head and lead_ms > 0 and srv_ms > 0:
                        verified.append((h, detect_head, mined, lead_ms, srv_ms))
                        print(f"tx={h} head={detect_head} -> mined={mined} client_lead_ms={lead_ms} server_ms={srv_ms}")

    assert len(verified) >= 10, f"only {len(verified)} verified pre-confirm txs"
    leads = sorted(x[3] for x in verified)
    print(f"verified={len(verified)} client_lead_ms min={leads[0]} p50={statistics.median(leads):.1f} max={leads[-1]}")
    for h, _, mined, _, _ in verified[:3]:
        blk = rpc("eth_getBlockByNumber", [hex(mined), False])
        assert h in [t.lower() for t in blk["transactions"]], f"{h} not in block {mined}"
        rec = rpc("eth_getTransactionReceipt", [h, hex(mined)])
        assert rec and to_int(rec["blockNumber"]) == mined
    print("on-chain block and receipt cross-check passed for 3/3 samples")

asyncio.run(verify())
```

