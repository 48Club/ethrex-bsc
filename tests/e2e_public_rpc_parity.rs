//! Comprehensive Public RPC parity tests against official `go-bsc v1.8.3`, covering:
//! 1. Public RPC security, `--http.api` / `--ws.api` namespace gating, `rpc_modules`, and log/tx caps.
//! 2. `go-bsc` GasPrice Oracle (`eth_gasPrice` / `eth_maxPriorityFeePerGas`), `eth_feeHistory`,
//!    distinct-validator `eth_getFinalizedHeader` / `eth_getFinalizedBlock`, mempool admission
//!    (`NanoBlackList`, `RPCTxFeeCap`, EIP-155 replay protection), WebSocket `eth_subscribe("newHeads")`,
//!    and Mainnet (`56`) vs Chapel Testnet (`97`) historical & overridden EVM simulation parity.
//! 3. JSON schema parity (`RpcTransaction.blockTimestamp`, pre-Cancun `withdrawals` omission, and
//!    zero-DOM native `milliTimestamp` / `totalDifficulty` on blocks, headers, and `eth_simulateV1`,
//!    plus `milliTimestamp` on `newHeads`).

use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use bytes::Bytes;
use clap::Parser;
use ethereum_types::{Address, H256, U256};
use ethrex_bsc::{
    chainspec::{BscChainSpec, bsc::bsc_mainnet, bsc_chapel::bsc_testnet},
    cli::Cli,
    consensus::parlia::SnapshotProvider,
    evm::sign_legacy_system_tx,
    node::{BscNodeConfig, BscNodeHandle, miner::MinerSigner},
    rpc::gpo::BscGpoConfig,
};
use ethrex_common::types::{
    Block, BlockBody, BlockHeader, GenesisAccount, LegacyTransaction, Transaction, TxKind,
};
use ethrex_rpc::RpcNamespace;
use secp256k1::{Message, SECP256K1};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Contract deployed in genesis that returns `(milli_timestamp, opcode_0x44, staticcall_coinbase_ok)`
/// as 96 ABI-encoded bytes (`3 x 32` bytes):
/// - word 0 (`[0..32]`): output of `STATICCALL` to `0x70` (`MILLI_TIMESTAMP`), or `0xdead` if call failed
/// - word 1 (`[32..64]`): `PREVRANDAO` / `DIFFICULTY` (`0x44`)
/// - word 2 (`[64..96]`): return status (`0` or `1`) of `STATICCALL` to `COINBASE` (`0x41`)
const INSPECT_CONTRACT: Address = ethereum_types::H160([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xbe, 0xef, 0x01,
]);

fn build_inspect_bytecode() -> Bytes {
    let code: Vec<u8> = vec![
        // Initialize M[0..32] = 0xdead in case 0x70 returns empty or fails
        0x61, 0xde, 0xad, // PUSH2 0xdead
        0x5f, // PUSH0
        0x52, // MSTORE(0, 0xdead)
        // STATICCALL(gas=5000, addr=0x70, argsOffset=0, argsSize=0, retOffset=0, retSize=32)
        0x60, 0x20, // PUSH1 32
        0x5f, // PUSH0
        0x5f, // PUSH0
        0x5f, // PUSH0
        0x60, 0x70, // PUSH1 0x70
        0x61, 0x13, 0x88, // PUSH2 5000
        0xfa, // STATICCALL -> [ok]
        0x50, // POP
        // M[32..64] = PREVRANDAO / DIFFICULTY (0x44)
        0x44, // PREVRANDAO
        0x60, 0x20, // PUSH1 32
        0x52, // MSTORE(32, opcode_0x44)
        // M[64..96] = STATICCALL(gas=5000, addr=COINBASE, 0, 0, 0, 0)
        0x5f, // PUSH0
        0x5f, // PUSH0
        0x5f, // PUSH0
        0x5f, // PUSH0
        0x41, // COINBASE
        0x61, 0x13, 0x88, // PUSH2 5000
        0xfa, // STATICCALL -> [coinbase_ok]
        0x60, 0x40, // PUSH1 64
        0x52, // MSTORE(64, coinbase_ok)
        // RETURN(0, 96)
        0x60, 0x60, // PUSH1 96
        0x5f, // PUSH0
        0xf3, // RETURN
    ];
    Bytes::from(code)
}

async fn rpc_post(addr: SocketAddr, method: &str, params: Value) -> Value {
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }))
    .unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect HTTP RPC");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8(resp).expect("UTF-8 HTTP response");
    let (_, json_part) = resp_str
        .split_once("\r\n\r\n")
        .expect("HTTP header separator");
    let trimmed = json_part.trim();
    let json_body = if let Some(start) = trimmed.find('{') {
        let end = trimmed.rfind('}').unwrap();
        &trimmed[start..=end]
    } else {
        trimmed
    };
    serde_json::from_str(json_body)
        .unwrap_or_else(|e| panic!("invalid JSON-RPC response for {method}: {e}\nraw={resp_str}"))
}

/// Signs an unprotected pre-EIP-155 legacy transaction (`v = 27 + rec_id`).
fn sign_unprotected_legacy_tx(mut tx: LegacyTransaction, signer: &MinerSigner) -> Transaction {
    let mut buf = Vec::with_capacity(128);
    ethrex_rlp::structs::Encoder::new(&mut buf)
        .encode_field(&tx.nonce)
        .encode_field(&tx.gas_price)
        .encode_field(&tx.gas)
        .encode_field(&tx.to)
        .encode_field(&tx.value)
        .encode_field(&tx.data)
        .finish();
    let sighash = H256::from_slice(&Keccak256::digest(&buf));
    let msg = Message::from_digest(*sighash.as_fixed_bytes());
    let sig = SECP256K1.sign_ecdsa_recoverable(&msg, signer.secret_key());
    let (rec_id, compact) = sig.serialize_compact();
    tx.v = U256::from(27u64 + (i32::from(rec_id) as u64));
    tx.r = U256::from_big_endian(&compact[..32]);
    tx.s = U256::from_big_endian(&compact[32..64]);
    Transaction::LegacyTransaction(tx)
}

/// Minimal RFC 6455 masked client text frame encoder.
fn ws_encode_masked_text(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x81); // FIN + text opcode
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    frame
}

/// Minimal RFC 6455 unmasked server text frame reader.
async fn ws_read_text_frame(stream: &mut TcpStream) -> String {
    loop {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.unwrap();
        let opcode = hdr[0] & 0x0f;
        let len_code = (hdr[1] & 0x7f) as usize;
        let len = if len_code < 126 {
            len_code
        } else if len_code == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.unwrap();
            u16::from_be_bytes(ext) as usize
        } else {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.unwrap();
            u64::from_be_bytes(ext) as usize
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        if opcode == 0x1 {
            return String::from_utf8(payload).unwrap();
        }
    }
}

#[test]
fn test_cli_defaults_match_gobsc_public_rpc_safety() {
    let cli = Cli::try_parse_from(["ethrex-bsc", "--memory"]).expect("parse default CLI");
    let cfg = cli.opts.to_node_config().expect("to_node_config");
    let expected_public: HashSet<RpcNamespace> =
        [RpcNamespace::Eth, RpcNamespace::Net, RpcNamespace::Web3]
            .into_iter()
            .collect();
    assert_eq!(cfg.http_api, expected_public);
    assert_eq!(cfg.ws_api, expected_public);
    assert_eq!(cfg.http_cors_domains, Some(Vec::new()));
    assert_eq!(cfg.rpc_gas_cap, 50_000_000);
    assert_eq!(cfg.rpc_evm_timeout, std::time::Duration::from_secs(5));
    assert_eq!(
        cfg.rpc_tx_fee_cap_wei,
        Some(U256::from_dec_str("1000000000000000000").unwrap())
    );
    assert_eq!(cfg.rpc_max_blocks_per_filter, 5_000);
    assert_eq!(cfg.txpool_price_limit, 1);
    assert_eq!(cfg.gpo.blocks, 20);
    assert_eq!(cfg.gpo.percentile, 60);
    assert_eq!(cfg.gpo.oracle_threshold, 1_000);
    assert_eq!(cfg.gpo.default_price, U256::from(50_000_000u64));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_public_rpc_namespace_gating_gpo_schema_mempool_and_ws() {
    let val1 = MinerSigner::dev_signer();
    let val2 =
        MinerSigner::from_hex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
            .unwrap();
    let val3 =
        MinerSigner::from_hex("5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a")
            .unwrap();
    let user =
        MinerSigner::from_hex("7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6")
            .unwrap();

    let thousand_bnb = U256::from_dec_str("1000000000000000000000").unwrap();
    let mut funded = BTreeMap::new();
    for addr in [
        val1.address(),
        val2.address(),
        val3.address(),
        user.address(),
    ] {
        funded.insert(addr, thousand_bnb);
    }

    // 3-validator devnet (`period = 1`, `epoch = 200`, `turn_length = 2`) so consecutive blocks
    // share the same in-turn coinbase (`(number / 2) % 3`), exercising distinct-validator finality.
    let mut spec = BscChainSpec::local_devnet_with_turn_length(
        714,
        &[val1.address(), val2.address(), val3.address()],
        funded,
        1,
        200,
        3,
    );
    spec.genesis.alloc.insert(
        INSPECT_CONTRACT,
        GenesisAccount {
            code: build_inspect_bytecode(),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );
    let chain_spec = Arc::new(
        BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&spec.genesis).unwrap(),
            spec.hardforks.clone(),
            spec.parlia,
        )
        .unwrap(),
    );

    let mut cfg = BscNodeConfig::in_memory_dev(chain_spec.clone(), Some(val1.clone()));
    cfg.mining_enabled = false;
    // Public HTTP exposes ONLY `eth,net,web3`; WS additionally exposes `parlia` to verify
    // independent `--http.api` vs `--ws.api` gating!
    cfg.http_api = BscNodeConfig::default_public_rpc_api();
    cfg.ws_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.ws_api = [
        RpcNamespace::Eth,
        RpcNamespace::Net,
        RpcNamespace::Web3,
        RpcNamespace::Parlia,
    ]
    .into_iter()
    .collect();
    cfg.txpool_price_limit = 1;
    cfg.gpo = BscGpoConfig::default();

    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let ws_addr = node.ws_local_addr.unwrap();

    // 1. Verify `rpc_modules` and strict public namespace gating on HTTP
    let modules = rpc_post(http_addr, "rpc_modules", json!([])).await;
    assert_eq!(
        modules["result"],
        json!({"eth": "1.0", "net": "1.0", "rpc": "1.0", "web3": "1.0"})
    );
    for forbidden in [
        "debug_setHead",
        "admin_nodeInfo",
        "miner_start",
        "miner_mining",
        "parlia_getValidators",
        "txpool_status",
    ] {
        let res = rpc_post(http_addr, forbidden, json!([])).await;
        assert!(
            res["error"].is_object(),
            "expected {forbidden} to be blocked under --http.api=eth,net,web3, got {res}"
        );
    }

    // Standard compatibility stubs & genesis safe/finalized/syncing defaults
    assert_eq!(
        rpc_post(http_addr, "eth_syncing", json!([])).await["result"],
        json!(false)
    );
    assert_eq!(
        rpc_post(http_addr, "eth_getBlockByNumber", json!(["safe", false])).await["result"]["number"],
        json!("0x0")
    );
    assert_eq!(
        rpc_post(
            http_addr,
            "eth_getBlockByNumber",
            json!(["finalized", false])
        )
        .await["result"]["number"],
        json!("0x0")
    );
    assert_eq!(
        rpc_post(http_addr, "eth_accounts", json!([])).await["result"],
        json!([])
    );
    assert_eq!(
        rpc_post(http_addr, "eth_etherbase", json!([])).await["result"],
        rpc_post(http_addr, "eth_coinbase", json!([])).await["result"]
    );
    assert_eq!(
        rpc_post(
            http_addr,
            "eth_getUncleByBlockNumberAndIndex",
            json!(["0x0", "0x0"])
        )
        .await["result"],
        Value::Null
    );
    assert!(
        rpc_post(
            http_addr,
            "eth_getUncleByBlockNumberAndIndex",
            json!([123, {}])
        )
        .await["error"]
            .is_object()
    );

    // Log range limit (`RangeLimit = 5000`)
    let over_range = rpc_post(
        http_addr,
        "eth_getLogs",
        json!([{"fromBlock": "0x0", "toBlock": "0x1389"}]),
    )
    .await;
    assert!(
        over_range["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("5000"),
        "expected 5000 block range error, got {over_range}"
    );

    // 2. Open WebSocket connection, verify `--ws.api` allows `parlia_getValidators` & `rpc_modules`,
    //    and subscribe to `newHeads` BEFORE mining blocks!
    let mut ws_stream = TcpStream::connect(ws_addr).await.unwrap();
    let handshake = format!(
        "GET / HTTP/1.1\r\nHost: {ws_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_stream.write_all(handshake.as_bytes()).await.unwrap();
    let mut hs_buf = Vec::with_capacity(256);
    while !hs_buf.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        let n = ws_stream.read(&mut byte).await.unwrap();
        assert!(
            n == 1 && hs_buf.len() < 4_096,
            "incomplete WS upgrade headers"
        );
        hs_buf.push(byte[0]);
    }
    let hs_str = std::str::from_utf8(&hs_buf).unwrap();
    assert!(
        hs_str.contains("101 Switching Protocols"),
        "WS handshake: {hs_str}"
    );

    ws_stream
        .write_all(&ws_encode_masked_text(
            r#"{"jsonrpc":"2.0","id":10,"method":"rpc_modules","params":[]}"#,
        ))
        .await
        .unwrap();
    let ws_mods: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(
        ws_mods["result"],
        json!({"eth": "1.0", "net": "1.0", "parlia": "1.0", "rpc": "1.0", "web3": "1.0"})
    );

    ws_stream
        .write_all(&ws_encode_masked_text(
            r#"{"jsonrpc":"2.0","id":11,"method":"eth_subscribe","params":["newHeads"]}"#,
        ))
        .await
        .unwrap();
    let sub_resp: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    let sub_id = sub_resp["result"]
        .as_str()
        .expect("subscription id")
        .to_string();

    // 3. Submit a valid user tx (0.1 Gwei) via `eth_sendRawTransaction`, plus verify mempool rejections!
    // 3a. Unprotected legacy tx rejected
    let unprot_tx = sign_unprotected_legacy_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(100_000_000u64),
            gas: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x44)),
            value: U256::from(1u64),
            data: Bytes::new(),
            ..Default::default()
        },
        &user,
    );
    let unprot_res = rpc_post(
        http_addr,
        "eth_sendRawTransaction",
        json!([format!(
            "0x{}",
            hex::encode(unprot_tx.encode_canonical_to_vec())
        )]),
    )
    .await;
    assert!(
        unprot_res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("EIP-155"),
        "expected EIP-155 protection error, got {unprot_res}"
    );

    // 3b. Excessive fee (> 1.0 BNB) rejected
    let high_fee_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from_dec_str("100000000000000").unwrap(), // 0.0001 BNB/gas * 21,000 = 2.1 BNB
            gas: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x44)),
            value: U256::zero(),
            data: Bytes::new(),
            ..Default::default()
        },
        0,
        714,
        user.secret_key(),
    );
    let fee_res = rpc_post(
        http_addr,
        "eth_sendRawTransaction",
        json!([format!(
            "0x{}",
            hex::encode(high_fee_tx.encode_canonical_to_vec())
        )]),
    )
    .await;
    assert!(
        fee_res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("exceeds the configured cap (1.00 ether)"),
        "expected RPCTxFeeCap error, got {fee_res}"
    );

    // 3c. Nano blacklisted recipient (`0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc`) rejected
    let blacklisted_addr = Address::from_str("0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc").unwrap();
    let bl_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(100_000_000u64),
            gas: 21_000,
            to: TxKind::Call(blacklisted_addr),
            value: U256::from(1u64),
            data: Bytes::new(),
            ..Default::default()
        },
        0,
        714,
        user.secret_key(),
    );
    let bl_res = rpc_post(
        http_addr,
        "eth_sendRawTransaction",
        json!([format!(
            "0x{}",
            hex::encode(bl_tx.encode_canonical_to_vec())
        )]),
    )
    .await;
    assert!(
        bl_res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("sender or to in black list"),
        "expected Nano blacklist mempool error, got {bl_res}"
    );

    // 3d. Valid user tx admitted
    let valid_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(100_000_000u64), // 0.1 Gwei
            gas: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x55)),
            value: U256::from(123u64),
            data: Bytes::new(),
            ..Default::default()
        },
        0,
        714,
        user.secret_key(),
    );
    let send_res = rpc_post(
        http_addr,
        "eth_sendRawTransaction",
        json!([format!(
            "0x{}",
            hex::encode(valid_tx.encode_canonical_to_vec())
        )]),
    )
    .await;
    let valid_tx_hash = send_res["result"].as_str().expect("tx hash").to_string();

    // 4. Mine 4 blocks with rotating validators (`turn_length = 3`: #1 & #2 signed by V0, #3 & #4 signed
    //    by V1) to test WS `newHeads`, GPO, `blockTimestamp`, and finality!
    let signers = [val1.clone(), val2.clone(), val3.clone()];
    let base_ms = (chain_spec.genesis.timestamp + 2) * 1_000 + 375;
    let mut mined_blocks = Vec::new();
    for step in 0..4u64 {
        let ts_ms = base_ms + step * 1_000;
        let head_num = node.ctx.store.get_latest_block_number().unwrap();
        let head_hdr = node.ctx.store.get_block_header(head_num).unwrap().unwrap();
        let snap = node
            .ctx
            .snapshot_provider
            .snapshot(head_hdr.hash())
            .unwrap()
            .unwrap();
        let inturn = snap.inturn_validator_for(head_num + 1);
        let chosen = signers
            .iter()
            .find(|s| s.address() == inturn)
            .unwrap()
            .clone();
        let m =
            ethrex_bsc::node::miner::BscMiner::new(node.ctx.clone(), chosen, node.importer.clone());
        let blk = m.mine_one_block(Some(ts_ms)).await.unwrap();
        mined_blocks.push((ts_ms, blk));
    }

    // 4a. Verify WebSocket `newHeads` notification matches `go-bsc` `types.Header.MarshalJSON()`
    //     (omitting both `milliTimestamp` and `totalDifficulty`).
    let ws_notif: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(ws_notif["method"], json!("eth_subscription"));
    assert_eq!(ws_notif["params"]["subscription"], json!(sub_id));
    assert!(
        ws_notif["params"]["result"]
            .get("milliTimestamp")
            .is_none()
    );
    assert!(
        ws_notif["params"]["result"]
            .get("totalDifficulty")
            .is_none()
    );

    // 4b. Verify `eth_gasPrice` & `eth_maxPriorityFeePerGas` are NOT polluted to `0x1` by Parlia
    //     0-gasPrice system transactions — both return `0x2faf080` (`0.05 Gwei`)!
    let gp = rpc_post(http_addr, "eth_gasPrice", json!([])).await;
    let tip = rpc_post(http_addr, "eth_maxPriorityFeePerGas", json!([])).await;
    assert_eq!(gp["result"], json!("0x2faf080"));
    assert_eq!(tip["result"], json!("0x2faf080"));

    // 4c. Verify `eth_feeHistory` projects `0x0` next `baseFeePerGas` on BSC
    let fh = rpc_post(
        http_addr,
        "eth_feeHistory",
        json!(["0x3", "latest", [50.0]]),
    )
    .await;
    let base_fees = fh["result"]["baseFeePerGas"].as_array().unwrap();
    assert_eq!(base_fees.len(), 4);
    assert!(
        base_fees.iter().all(|v| v == "0x0"),
        "BSC baseFeePerGas must stay 0x0: {base_fees:?}"
    );

    // 4d. Verify `RpcTransaction.blockTimestamp` on `eth_getTransactionByHash` AND `eth_getBlockByNumber(..., true)`
    let b1_ts_secs = mined_blocks[0].1.header.timestamp;
    let expected_block_ts = format!("0x{b1_ts_secs:x}");
    let tx_by_hash = rpc_post(
        http_addr,
        "eth_getTransactionByHash",
        json!([valid_tx_hash]),
    )
    .await;
    assert_eq!(
        tx_by_hash["result"]["blockTimestamp"],
        json!(expected_block_ts)
    );

    let blk1_full = rpc_post(http_addr, "eth_getBlockByNumber", json!(["0x1", true])).await;
    assert_eq!(
        blk1_full["result"]["milliTimestamp"],
        json!(format!("0x{:x}", mined_blocks[0].0))
    );
    assert_eq!(
        blk1_full["result"]["transactions"][0]["blockTimestamp"],
        json!(expected_block_ts)
    );
    assert_eq!(blk1_full["result"]["withdrawals"], json!([]));

    // Second call hits `RpcResultCache` and returns identical payload
    let blk1_cached = rpc_post(http_addr, "eth_getBlockByNumber", json!(["0x1", true])).await;
    assert_eq!(blk1_full["result"], blk1_cached["result"]);

    // 4e. Verify `eth_getFinalizedHeader` & `eth_getFinalizedBlock` distinct-`coinbase` walk!
    // With 3 sorted validators `[V0, V1, V2]` and `turn_length = 3`, Parlia's in-turn schedule
    // `validators[(n / 3) % 3]` assigns:
    //   #1..=#2 -> V0, #3..=#5 -> V1, #6..=#7 -> V2.
    // Mining through head #7 produces multi-block runs sharing coinbases (`#6 == #7`, `#3 == #4 == #5`,
    // `#1 == #2`), so from head #7:
    //   - 1 distinct validator (`1`) -> #7 (`0x7`)
    //   - 2 distinct validators (`-1`, `-2`) -> skips #6 (still V2) and lands on #5 (`0x5`)
    //   - 3 distinct validators (`-3`) -> skips #6 (V2) and #5..=#3 (V1) and lands on #2 (`0x2`, NOT `7 - 3 = 4`)
    for step in 4..7u64 {
        let ts_ms = base_ms + step * 1_000;
        let head_num = node.ctx.store.get_latest_block_number().unwrap();
        let head_hdr = node.ctx.store.get_block_header(head_num).unwrap().unwrap();
        let snap = node
            .ctx
            .snapshot_provider
            .snapshot(head_hdr.hash())
            .unwrap()
            .unwrap();
        let inturn = snap.inturn_validator_for(head_num + 1);
        let chosen = signers
            .iter()
            .find(|s| s.address() == inturn)
            .unwrap()
            .clone();
        let m =
            ethrex_bsc::node::miner::BscMiner::new(node.ctx.clone(), chosen, node.importer.clone());
        let _ = m.mine_one_block(Some(ts_ms)).await.unwrap();
    }

    let cb = |n: u64| {
        node.ctx
            .store
            .get_block_header(n)
            .unwrap()
            .unwrap()
            .coinbase
    };
    assert_eq!(cb(1), cb(2));
    assert_eq!(cb(3), cb(4));
    assert_eq!(cb(4), cb(5));
    assert_eq!(cb(6), cb(7));
    assert_ne!(cb(5), cb(6));
    assert_ne!(cb(2), cb(3));

    let fin1_hdr = rpc_post(http_addr, "eth_getFinalizedHeader", json!([1])).await;
    assert_eq!(fin1_hdr["result"]["number"], json!("0x7"));
    let fin2_hdr = rpc_post(http_addr, "eth_getFinalizedHeader", json!([-1])).await;
    assert_eq!(fin2_hdr["result"]["number"], json!("0x5"));
    let fin3_hdr = rpc_post(http_addr, "eth_getFinalizedHeader", json!([-3])).await;
    assert_eq!(fin3_hdr["result"]["number"], json!("0x2"));
    let fin3_blk = rpc_post(http_addr, "eth_getFinalizedBlock", json!([-3, false])).await;
    assert_eq!(fin3_blk["result"]["number"], json!("0x2"));

    // Drain remaining `newHeads` frames (#2..=#7) and verify `Blockchain::notify_canonical_head_advanced`
    // (used by SnapSync and deep FullSync) also delivers `newHeads` notifications with deduplication!
    for expected_num in 2..=7u64 {
        let frame: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
        assert_eq!(
            frame["params"]["result"]["number"],
            json!(format!("0x{expected_num:x}"))
        );
    }
    let (base_ver, base_hdr) = node.ctx.store.canonical_head_snapshot();
    // Stateless SnapSync anchor header (even after `SnapSyncActiveGuard` drops and
    // `is_snap_sync_active() == false`) must NOT emit a phantom `newHeads` frame or advance
    // `HeadNotifierSlot`'s watermark.
    let mut stateless_anchor_hdr = base_hdr.clone();
    stateless_anchor_hdr.number = 100_000;
    stateless_anchor_hdr.state_root = H256::from_low_u64_be(0xdead_beef);
    stateless_anchor_hdr.hash = Default::default();
    assert!(!node.ctx.store.is_snap_sync_active());
    node.ctx
        .blockchain
        .notify_canonical_head_advanced(base_ver + 1, stateless_anchor_hdr);

    let mut synced_hdr = base_hdr.clone();
    synced_hdr.number = 8;
    synced_hdr.timestamp += 1;
    synced_hdr.hash = Default::default();
    node.ctx
        .blockchain
        .notify_canonical_head_advanced(base_ver + 1, synced_hdr.clone());
    // Both an out-of-order stale version (`base_ver`) and a duplicate hash must be discarded.
    node.ctx
        .blockchain
        .notify_canonical_head_advanced(base_ver, base_hdr);
    node.ctx.notify_new_head(synced_hdr.clone());
    let mut synced_hdr_9 = synced_hdr;
    synced_hdr_9.number = 9;
    synced_hdr_9.timestamp += 1;
    synced_hdr_9.hash = Default::default();
    node.ctx
        .blockchain
        .notify_canonical_head_advanced(base_ver + 2, synced_hdr_9);
    let sync_frame_8: Value =
        serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(sync_frame_8["params"]["result"]["number"], json!("0x8"));
    let sync_frame_9: Value =
        serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(sync_frame_9["params"]["result"]["number"], json!("0x9"));

    // Verify default empty `--http.corsdomain` denies cross-origin browser requests (`Origin` header).
    let cors_probe = format!(
        "POST / HTTP/1.1\r\nHost: {http_addr}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 58\r\nConnection: close\r\n\r\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}}"
    );
    let mut cors_stream = TcpStream::connect(http_addr).await.unwrap();
    cors_stream.write_all(cors_probe.as_bytes()).await.unwrap();
    let mut cors_raw = Vec::new();
    cors_stream.read_to_end(&mut cors_raw).await.unwrap();
    let cors_headers = String::from_utf8(cors_raw)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .0
        .to_ascii_lowercase();
    assert!(
        !cors_headers.contains("access-control-allow-origin"),
        "empty default --http.corsdomain must not emit Access-Control-Allow-Origin: {cors_headers}"
    );
    let fin_bad = rpc_post(http_addr, "eth_getFinalizedHeader", json!([4])).await;
    assert!(
        fin_bad["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("neither within the range [1,3] nor the range [-3,-1]")
    );

    // 5. Verify `eth_call` & `eth_simulateV1` BSC BlockOverrides (`prevRandao < 1000`, `time`, `0x44`, `0x70`, coinbase prohibition)
    // 5a. Default `eth_call` on block #1: word0 = block1 milliTimestamp, word1 = difficulty (2), word2 = 0 (STATICCALL to COINBASE prohibited!)
    let call_res = rpc_post(
        http_addr,
        "eth_call",
        json!([{"to": format!("{INSPECT_CONTRACT:#x}")}, "0x1"]),
    )
    .await;
    let out_bytes = hex::decode(
        call_res["result"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    assert_eq!(out_bytes.len(), 96);
    assert_eq!(
        U256::from_big_endian(&out_bytes[0..32]),
        U256::from(mined_blocks[0].0)
    );
    assert_eq!(U256::from_big_endian(&out_bytes[32..64]), U256::from(2u64));
    assert_eq!(U256::from_big_endian(&out_bytes[64..96]), U256::zero());

    // 5b. Override `time` ONLY (`0x6b200000` = 1,797,259,264): `0x70` returns `time * 1000 + 0`, while `0x44` STILL returns `difficulty` (`2`)!
    let t_ov = 1_797_259_264u64;
    let call_time_ov = rpc_post(
        http_addr,
        "eth_call",
        json!([
            {"to": format!("{INSPECT_CONTRACT:#x}")},
            "0x1",
            {},
            {"time": format!("0x{t_ov:x}")}
        ]),
    )
    .await;
    let out_t = hex::decode(
        call_time_ov["result"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    assert_eq!(
        U256::from_big_endian(&out_t[0..32]),
        U256::from(t_ov * 1_000)
    );
    assert_eq!(U256::from_big_endian(&out_t[32..64]), U256::from(2u64));

    // 5c. Override `time` + `prevRandao = 500` (`0x01f4`): `0x70` returns `time * 1000 + 500` AND `0x44` returns `500`!
    let randao_500 = format!("{:#x}", H256::from_low_u64_be(500));
    let call_randao_ov = rpc_post(
        http_addr,
        "eth_call",
        json!([
            {"to": format!("{INSPECT_CONTRACT:#x}")},
            "0x1",
            {},
            {"time": format!("0x{t_ov:x}"), "prevRandao": randao_500}
        ]),
    )
    .await;
    let out_r = hex::decode(
        call_randao_ov["result"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap();
    assert_eq!(
        U256::from_big_endian(&out_r[0..32]),
        U256::from(t_ov * 1_000 + 500)
    );
    assert_eq!(U256::from_big_endian(&out_r[32..64]), U256::from(500u64));

    // 5d. Override `prevRandao = 1000` (`>= 1000`) -> rejected matching `go-bsc`!
    let randao_1000 = format!("{:#x}", H256::from_low_u64_be(1_000));
    let bad_randao = rpc_post(
        http_addr,
        "eth_call",
        json!([
            {"to": format!("{INSPECT_CONTRACT:#x}")},
            "0x1",
            {},
            {"prevRandao": randao_1000}
        ]),
    )
    .await;
    assert!(
        bad_randao["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("must be less than 1000"),
        "expected prevRandao < 1000 error, got {bad_randao}"
    );

    // 5e. `eth_simulateV1` returns `milliTimestamp`, cumulative `totalDifficulty`,
    //     `blockTimestamp`, effective `gasPrice` (`0.05 Gwei` rather than `3 Gwei`
    //     `maxFeePerGas` when `baseFee == 0`), and `0x44` = `2`!
    let sim_res = rpc_post(
        http_addr,
        "eth_simulateV1",
        json!([
            {
                "blockStateCalls": [{
                    "blockOverrides": {"prevRandao": randao_500},
                    "calls": [{
                        "from": format!("{:#x}", user.address()),
                        "to": format!("{INSPECT_CONTRACT:#x}"),
                        "maxFeePerGas": "0xb2d05e00",
                        "maxPriorityFeePerGas": "0x2faf080"
                    }]
                }],
                "returnFullTransactions": true,
                "validation": true
            },
            "0x1"
        ]),
    )
    .await;
    let sim_blk = &sim_res["result"][0];
    assert!(sim_blk.get("milliTimestamp").is_none());
    assert_eq!(sim_blk["totalDifficulty"], json!("0x5")); // block #1 TD (3) + sim difficulty (2) = 5
    assert_eq!(sim_blk["baseFeePerGas"], json!("0x0"));
    assert_eq!(
        sim_blk["requestsHash"],
        json!("0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert!(
        sim_blk["transactions"][0]["blockTimestamp"]
            .as_str()
            .is_some()
    );
    assert_eq!(sim_blk["transactions"][0]["gasPrice"], json!("0x2faf080"));

    // 5f. Verify post-SnapSync `resolve_or_backfill_total_difficulty` reconstructs cumulative TD
    //     across headers whose per-block TD was not populated during header-only SnapSync!
    let anchor_hdr = BlockHeader {
        number: 100,
        difficulty: U256::from(2u64),
        ..Default::default()
    };
    let anchor_hash = anchor_hdr.hash();
    let h101 = BlockHeader {
        parent_hash: anchor_hash,
        number: 101,
        difficulty: U256::from(2u64),
        ..Default::default()
    };
    let h101_hash = h101.hash();
    let h102 = BlockHeader {
        parent_hash: h101_hash,
        number: 102,
        difficulty: U256::from(2u64),
        ..Default::default()
    };
    let h102_hash = h102.hash();
    node.ctx
        .store
        .add_block_headers(vec![anchor_hdr, h101.clone(), h102.clone()])
        .await
        .unwrap();
    node.ctx
        .store
        .set_block_total_difficulty(anchor_hash, U256::from(200u64))
        .unwrap();
    let backfilled = ethrex_bsc::evm::executor::resolve_or_backfill_total_difficulty(
        &node.ctx.store,
        &h102,
        h102_hash,
    );
    assert_eq!(backfilled, U256::from(204u64));
    assert_eq!(
        node.ctx
            .store
            .get_block_total_difficulty(h101_hash)
            .unwrap(),
        Some(U256::from(202u64))
    );

    // 5g. Verify EIP-1898 `requireCanonical: true` rejects non-canonical stored header `h101_hash`.
    let non_canon_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "parlia_getValidators",
        "params": [{"blockHash": format!("{h101_hash:#x}"), "requireCanonical": true}]
    })
    .to_string();
    ws_stream
        .write_all(&ws_encode_masked_text(&non_canon_req))
        .await
        .unwrap();
    let non_canon_resp: Value =
        serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert!(
        non_canon_resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not currently canonical"),
        "expected non-canonical EIP-1898 rejection, got {non_canon_resp}"
    );

    // 5h. Verify EIP-1898 `{"blockNumber": "0x<32-byte-hash>"}` is rejected.
    let bad_bn_hash_req = json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "parlia_getValidators",
        "params": [{"blockNumber": format!("{h101_hash:#x}")}]
    })
    .to_string();
    ws_stream
        .write_all(&ws_encode_masked_text(&bad_bn_hash_req))
        .await
        .unwrap();
    let bad_bn_hash_resp: Value =
        serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert!(
        bad_bn_hash_resp["error"].is_object(),
        "expected 32-byte hash inside EIP-1898 blockNumber to be rejected, got {bad_bn_hash_resp}"
    );

    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mainnet_56_vs_chapel_97_fork_and_schema_divergences() {
    let blacklisted_addr = Address::from_str("0x489A8756C18C0b8B24EC2a2b9FF3D4d447F79BEc").unwrap();
    let relocated_dest = Address::repeat_byte(0x99);

    // Prepare both official Mainnet (`56`) and official Chapel Testnet (`97`) nodes with
    // `INSPECT_CONTRACT` injected so we can exercise exact `56` vs `97` fork differences via RPC!
    let mut mainnet_spec = bsc_mainnet();
    mainnet_spec.genesis.alloc.insert(
        INSPECT_CONTRACT,
        GenesisAccount {
            code: build_inspect_bytecode(),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );
    let mut chapel_spec = bsc_testnet();
    chapel_spec.genesis.alloc.insert(
        INSPECT_CONTRACT,
        GenesisAccount {
            code: build_inspect_bytecode(),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );

    let mainnet_rebuilt = BscChainSpec::from_raw_genesis_and_hardforks(
        &serde_json::to_string(&mainnet_spec.genesis).unwrap(),
        mainnet_spec.hardforks.clone(),
        mainnet_spec.parlia,
    )
    .unwrap();
    let chapel_rebuilt = BscChainSpec::from_raw_genesis_and_hardforks(
        &serde_json::to_string(&chapel_spec.genesis).unwrap(),
        chapel_spec.hardforks.clone(),
        chapel_spec.parlia,
    )
    .unwrap();

    let mut cfg_56 = BscNodeConfig::in_memory_dev(Arc::new(mainnet_rebuilt), None);
    cfg_56.http_api = BscNodeConfig::default_public_rpc_api();
    let mut node_56 = BscNodeHandle::init_core(&cfg_56).await.unwrap();
    node_56.start_services(&cfg_56).await.unwrap();
    let addr_56 = node_56.http_local_addr.unwrap();

    let mut cfg_97 = BscNodeConfig::in_memory_dev(Arc::new(chapel_rebuilt), None);
    cfg_97.http_api = BscNodeConfig::default_public_rpc_api();
    let mut node_97 = BscNodeHandle::init_core(&cfg_97).await.unwrap();
    node_97.start_services(&cfg_97).await.unwrap();
    let addr_97 = node_97.http_local_addr.unwrap();

    // 1. Pre-Cancun genesis block (`0x0`) on both `56` and `97` MUST omit `"withdrawals"`
    //    (matching `go-bsc`, which only includes `"withdrawals"` when `b.Withdrawals() != nil`),
    //    and `eth_feeHistory` on pre-Cancun genesis MUST succeed without `no_blob_base_fee` error!
    for addr in [addr_56, addr_97] {
        let gen_blk = rpc_post(addr, "eth_getBlockByNumber", json!(["0x0", false])).await;
        assert!(
            gen_blk["result"].get("withdrawals").is_none(),
            "pre-Cancun block must omit withdrawals: {}",
            gen_blk["result"]
        );
        assert!(gen_blk["result"]["milliTimestamp"].is_string());
        assert!(gen_blk["result"]["totalDifficulty"].is_string());

        let fh_gen = rpc_post(addr, "eth_feeHistory", json!(["0x1", "0x0", []])).await;
        assert_eq!(
            fh_gen["result"]["baseFeePerGas"],
            json!(["0x0", "0x0"]),
            "pre-London / BSC genesis feeHistory failed: {fh_gen}"
        );
        assert_eq!(fh_gen["result"]["baseFeePerBlobGas"], json!(["0x0", "0x0"]));

        for method in ["eth_coinbase", "eth_etherbase"] {
            let eb_res = rpc_post(addr, method, json!([])).await;
            assert_eq!(
                eb_res["error"]["message"],
                json!("etherbase must be explicitly specified")
            );
        }
    }

    // 2. Divergence A — Nano Blacklist block height (`21,962,149` on Mainnet `56` vs `23,482,428` on Chapel `97`):
    //    At block `22,500,000` (`0x15752a0`), Nano IS active on Mainnet `56` (so `eth_call` to a
    //    blacklisted address fails with `"block blacklist account"`), whereas Nano is NOT YET active
    //    on Chapel `97` (so `eth_call` succeeds)! At block `23,500,000` (`0x1669520`), both reject!
    let blk_22_5m = "0x15752a0";
    let blk_23_5m = "0x1669520";
    let post_cancun_ts = "0x66800000";

    let call_56_nano = rpc_post(
        addr_56,
        "eth_call",
        json!([
            {"to": format!("{blacklisted_addr:#x}")},
            "0x0",
            {},
            {"number": blk_22_5m, "time": post_cancun_ts}
        ]),
    )
    .await;
    assert!(
        call_56_nano["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("block blacklist account"),
        "Mainnet 56 at 22.5M must block Nano blacklist: {call_56_nano}"
    );

    let call_97_pre_nano = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{blacklisted_addr:#x}")},
            "0x0",
            {},
            {"number": blk_22_5m, "time": post_cancun_ts}
        ]),
    )
    .await;
    assert_eq!(
        call_97_pre_nano["result"],
        json!("0x"),
        "Chapel 97 at 22.5M is pre-Nano and must allow call: {call_97_pre_nano}"
    );

    let call_97_post_nano = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{blacklisted_addr:#x}")},
            "0x0",
            {},
            {"number": blk_23_5m, "time": post_cancun_ts}
        ]),
    )
    .await;
    assert!(
        call_97_post_nano["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("block blacklist account"),
        "Chapel 97 at 23.5M must block Nano blacklist: {call_97_post_nano}"
    );

    // 3. Divergence B — Chapel `Cancun..Haber` gap (`1_713_330_442..1_716_962_820`):
    //    `0x100` (`P256VERIFY`) is inactive on Chapel `97` at `ts = 1_716_962_819` (`0x6656c603`,
    //    post-Cancun, 1s pre-Haber) -> `movePrecompileToAddress` rejected, then active at
    //    `ts = 1_716_962_820` (`0x6656c604`, exact Chapel Haber activation timestamp)!
    let p256_addr = "0x0000000000000000000000000000000000000100";
    let chapel_gap_res = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{relocated_dest:#x}")},
            "0x0",
            {p256_addr: {"movePrecompileToAddress": format!("{relocated_dest:#x}")}},
            {"number": "0x2800000", "time": "0x6656c603"}
        ]),
    )
    .await;
    assert!(
        chapel_gap_res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a precompile"),
        "Chapel Cancun..Haber gap must not activate 0x100: {chapel_gap_res}"
    );

    let chapel_haber_res = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{relocated_dest:#x}")},
            "0x0",
            {p256_addr: {"movePrecompileToAddress": format!("{relocated_dest:#x}")}},
            {"number": "0x2800000", "time": "0x6656c604"}
        ]),
    )
    .await;
    assert_eq!(chapel_haber_res["result"], json!("0x"));

    // 4. Divergence C — Hooke PQ precompiles (`0x71` `MLDSA65VERIFY`):
    //    At `ts = 1_797_834_600` (`0x6b28c768`, exact Chapel Hooke activation timestamp), Hooke IS
    //    active on Chapel `97` (`0x71` is a valid precompile for `movePrecompileToAddress`), whereas
    //    Hooke is UNSCHEDULED on Mainnet `56` (`0x71` is rejected as not a precompile)!
    let mldsa_addr = "0x0000000000000000000000000000000000000071";
    let hooke_ts_hex = "0x6b28c768";
    let high_blk_hex = "0x6000000";

    let hooke_97 = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{relocated_dest:#x}")},
            "0x0",
            {mldsa_addr: {"movePrecompileToAddress": format!("{relocated_dest:#x}")}},
            {"number": high_blk_hex, "time": hooke_ts_hex}
        ]),
    )
    .await;
    assert!(
        hooke_97.get("error").is_none()
            || !hooke_97["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("is not a precompile"),
        "Chapel 97 at Hooke timestamp must recognize 0x71 as precompile: {hooke_97}"
    );

    let hooke_56 = rpc_post(
        addr_56,
        "eth_call",
        json!([
            {"to": format!("{relocated_dest:#x}")},
            "0x0",
            {mldsa_addr: {"movePrecompileToAddress": format!("{relocated_dest:#x}")}},
            {"number": high_blk_hex, "time": hooke_ts_hex}
        ]),
    )
    .await;
    assert!(
        hooke_56["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a precompile"),
        "Mainnet 56 (Hooke unscheduled) must not recognize 0x71 as precompile: {hooke_56}"
    );

    // 4b. Verify BEP-702 CAS20 factory address (`0xCA5F...`) rejects `movePrecompileToAddress`,
    //     matching `go-bsc v1.8.3` `internal/ethapi/override/override.go:71-95`.
    let cas20_factory = "0xca5f000000000000000000000000000000000000";
    let cas20_move = rpc_post(
        addr_97,
        "eth_call",
        json!([
            {"to": format!("{relocated_dest:#x}")},
            "0x0",
            {cas20_factory: {"movePrecompileToAddress": format!("{relocated_dest:#x}")}},
            {"number": high_blk_hex, "time": hooke_ts_hex}
        ]),
    )
    .await;
    assert!(
        cas20_move["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not a precompile"),
        "CAS20 factory address must reject movePrecompileToAddress: {cas20_move}"
    );

    // 5. Verify GPO percentile sampling above `oracle_threshold` while skipping coinbase txs & <4 wei tips!
    let store = &node_56.ctx.store;
    let user_signer =
        MinerSigner::from_hex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
            .unwrap();
    let coinbase_signer = MinerSigner::dev_signer();
    let gen_hdr = store.get_block_header(0).unwrap().unwrap();

    // Synthesize a canonical block #1 in a separate in-memory store to unit-test `compute_suggested_tip_cap`
    let sys_zero_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::zero(),
            gas: 100_000,
            to: TxKind::Call(Address::repeat_byte(0x10)),
            ..Default::default()
        },
        0,
        56,
        coinbase_signer.secret_key(),
    );
    let low_3wei_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(3u64), // < ignore_price (4 wei) -> ignored!
            gas: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x20)),
            ..Default::default()
        },
        0,
        56,
        user_signer.secret_key(),
    );
    let two_gwei = U256::from(2_000_000_000u64);
    let user_2gwei_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 1,
            gas_price: two_gwei,
            gas: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x20)),
            ..Default::default()
        },
        1,
        56,
        user_signer.secret_key(),
    );
    let b1 = Block::new(
        BlockHeader {
            parent_hash: gen_hdr.hash(),
            coinbase: coinbase_signer.address(),
            number: 1,
            gas_limit: 30_000_000,
            timestamp: gen_hdr.timestamp + 3,
            difficulty: U256::from(2u64),
            ..Default::default()
        },
        BlockBody {
            transactions: vec![sys_zero_tx, low_3wei_tx, user_2gwei_tx],
            ommers: Vec::new(),
            withdrawals: None,
        },
    );
    let b1_hash = b1.header.hash();
    store.add_block(b1).await.unwrap();
    store
        .forkchoice_update(vec![(1, b1_hash)], 1, b1_hash, Some(0), Some(0))
        .await
        .unwrap();

    // With threshold = 0, GPO samples `user_2gwei_tx` (ignoring 0-wei coinbase tx and 3-wei < 4-wei tx)
    // and recommends `2 Gwei`! With default threshold = 1000, GPO keeps `default_price = 0.05 Gwei`!
    let sampled = ethrex_bsc::rpc::gpo::compute_suggested_tip_cap(
        store,
        1,
        U256::from(50_000_000u64),
        U256::from(50_000_000u64),
        U256::from(100_000_000_000u64),
        U256::from(4u64),
        20,
        60,
        0,
    )
    .unwrap();
    assert_eq!(sampled, two_gwei);

    let below_threshold = ethrex_bsc::rpc::gpo::compute_suggested_tip_cap(
        store,
        1,
        U256::from(50_000_000u64),
        U256::from(50_000_000u64),
        U256::from(100_000_000_000u64),
        U256::from(4u64),
        20,
        60,
        1_000,
    )
    .unwrap();
    assert_eq!(below_threshold, U256::from(50_000_000u64));

    node_56.shutdown().await;
    node_97.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_rpc_evm_timeout_aborts_infinite_loop_call() {
    let spec = Arc::new(BscChainSpec::devnet_default());
    let mut cfg = BscNodeConfig::in_memory_dev(spec, None);
    cfg.http_api = BscNodeConfig::default_public_rpc_api();
    cfg.rpc_gas_cap = 0; // Lift gas cap so timeout, not OOG, terminates the loop
    cfg.rpc_evm_timeout = std::time::Duration::from_millis(2);

    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();

    let loop_target = Address::repeat_byte(0xee);
    // `5b` JUMPDEST; `5f` PUSH0; `56` JUMP -> tight infinite jump loop
    let res = rpc_post(
        http_addr,
        "eth_call",
        json!([
            {"to": format!("{loop_target:#x}"), "gas": "0x7fffffffffffffff"},
            "0x0",
            {format!("{loop_target:#x}"): {"code": "0x5b5f56"}}
        ]),
    )
    .await;
    assert!(
        res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("timeout"),
        "expected --rpc.evmtimeout to abort infinite-loop eth_call, got: {res}"
    );

    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_fifth_pass_audit_public_rpc_parity() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let spec = Arc::new(BscChainSpec::devnet_default());
    let mut cfg = BscNodeConfig::in_memory_dev(spec.clone(), None);
    cfg.http_api = BscNodeConfig::default_public_rpc_api();
    cfg.ws_addr = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.ws_api = BscNodeConfig::default_public_rpc_api();
    cfg.ws_origins = Some(Vec::new()); // default: deny non-localhost browser Origins

    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let ws_addr = node.ws_local_addr.unwrap();

    // 1. `/debug/pprof/allocs` must NOT be exposed when `debug` namespace is disabled.
    {
        let mut s = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        s.write_all(
            format!("GET /debug/pprof/allocs HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf);
        assert!(
            head.starts_with("HTTP/1.1 404"),
            "expected 404 on /debug/pprof/allocs when debug API disabled, got: {head}"
        );
    }

    // 2. WebSocket Origin check: evil Origin -> 403, localhost Origin -> 101, omitted Origin -> 101.
    for (origin_hdr, expected_prefix) in [
        (Some("https://evil.example"), "HTTP/1.1 403"),
        (Some("http://localhost:3000"), "HTTP/1.1 101"),
        (None, "HTTP/1.1 101"),
    ] {
        let mut s = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
        let origin_line = origin_hdr
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {ws_addr}\r\n{origin_line}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with(expected_prefix),
            "origin={origin_hdr:?}: expected {expected_prefix}, got {resp:?}"
        );
    }

    // 3. eth_feeHistory: 2-param call with blockCount=0 returns oldestBlock="0x0".
    let fh = rpc_post(http_addr, "eth_feeHistory", json!(["0x0", "latest"])).await;
    assert_eq!(fh["result"]["oldestBlock"], "0x0", "got: {fh}");

    // 4. eth_getLogs: explicit null blockHash allowed with fromBlock/toBlock; "pending" rejected.
    let logs_null = rpc_post(
        http_addr,
        "eth_getLogs",
        json!([{"blockHash": null, "fromBlock": "0x0", "toBlock": "0x0"}]),
    )
    .await;
    assert!(logs_null["result"].is_array(), "got: {logs_null}");
    let logs_pending = rpc_post(
        http_addr,
        "eth_getLogs",
        json!([{"fromBlock": "pending", "toBlock": "pending"}]),
    )
    .await;
    assert_eq!(logs_pending["error"]["code"], -32602, "got: {logs_pending}");
    assert!(
        logs_pending["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("pending logs are not supported"),
        "got: {logs_pending}"
    );

    // 5. BlockOverrides error codes: prevRandao >= 1000 -> -32000; time overflow in simulateV1 -> -38021.
    let bad_randao = rpc_post(
        http_addr,
        "eth_call",
        json!([
            {"to": "0x0000000000000000000000000000000000000004", "data": "0x"},
            "0x0",
            {},
            {"prevRandao": "0x00000000000000000000000000000000000000000000000000000000000003e8"}
        ]),
    )
    .await;
    assert_eq!(bad_randao["error"]["code"], -32000, "got: {bad_randao}");

    let overflow_ts = rpc_post(
        http_addr,
        "eth_simulateV1",
        json!([{
            "blockStateCalls": [{
                "blockOverrides": { "time": "0xffffffffffffffff" },
                "calls": []
            }]
        }, "0x0"]),
    )
    .await;
    assert_eq!(overflow_ts["error"]["code"], -38021, "got: {overflow_ts}");

    // 6. EIP-1898 requireCanonical: true rejects non-canonical side-fork hash on standard eth_getBalance.
    let genesis = node.ctx.store.get_block_header(0).unwrap().unwrap();
    let mut side_hdr = genesis.clone();
    side_hdr.number = 1;
    side_hdr.parent_hash = genesis.hash();
    side_hdr.timestamp = genesis.timestamp + 3;
    side_hdr.gas_used = 0;
    side_hdr.extra_data = bytes::Bytes::from(vec![0u8; 97]);
    side_hdr.hash = Default::default();
    let side_hash = side_hdr.hash();
    node.ctx.store.add_block_headers(vec![side_hdr]).await.unwrap();
    let req_canon = rpc_post(
        http_addr,
        "eth_getBalance",
        json!(["0x0000000000000000000000000000000000000001", {"blockHash": format!("{side_hash:#x}"), "requireCanonical": true}]),
    )
    .await;
    assert_eq!(req_canon["error"]["code"], -32000, "got: {req_canon}");
    assert!(
        req_canon["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("not currently canonical"),
        "got: {req_canon}"
    );

    // 7. Bohr+ eth_simulateV1 skips zero parentBeaconBlockRoot EIP-4788 call to BEACON_ROOTS_ADDRESS.
    let beacon_addr = "0x000f3df6d732807ef1319fb7b8bb8522d0beac02";
    // `32 73 ff..fe 14 60 22 57 5f 54 5f 52 60 20 5f f3 5b 60 01 5f 55 00`:
    // if ORIGIN == 0xffff...fffe (EIP-4788 system call), SSTORE(0, 1); else return SLOAD(0).
    let sim_beacon = rpc_post(
        http_addr,
        "eth_simulateV1",
        json!([{
            "blockStateCalls": [{
                "stateOverrides": {
                    beacon_addr: { "code": "0x3273fffffffffffffffffffffffffffffffffffffffe146022575f545f5260205ff35b60015f5500" }
                },
                "calls": [{
                    "to": beacon_addr,
                    "data": "0x"
                }]
            }]
        }, "0x0"]),
    )
    .await;
    assert_eq!(
        sim_beacon["result"][0]["calls"][0]["returnData"],
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        "expected EIP-4788 zero beaconRoot system call to be skipped, got: {sim_beacon}"
    );

    node.shutdown().await;
}

async fn rpc_post_raw(addr: SocketAddr, method: &str, params: Value) -> String {
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }))
    .unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect HTTP RPC");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8(resp).expect("UTF-8 HTTP response");
    let (_, json_part) = resp_str
        .split_once("\r\n\r\n")
        .expect("HTTP header separator");
    json_part.trim().to_string()
}

async fn ws_connect(ws_addr: SocketAddr) -> TcpStream {
    let mut ws_stream = TcpStream::connect(ws_addr).await.unwrap();
    let handshake = format!(
        "GET / HTTP/1.1\r\nHost: {ws_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_stream.write_all(handshake.as_bytes()).await.unwrap();
    let mut header_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        let n = ws_stream.read(&mut byte).await.unwrap();
        assert!(n > 0, "EOF during WS handshake");
        header_buf.push(byte[0]);
    }
    let header_str = String::from_utf8_lossy(&header_buf);
    assert!(
        header_str.starts_with("HTTP/1.1 101"),
        "expected WS 101 upgrade, got: {header_str}"
    );
    ws_stream
}

fn sign_eip155_legacy_tx(
    mut tx: LegacyTransaction,
    chain_id: u64,
    signer: &MinerSigner,
) -> Transaction {
    let mut buf = Vec::with_capacity(128);
    ethrex_rlp::structs::Encoder::new(&mut buf)
        .encode_field(&tx.nonce)
        .encode_field(&tx.gas_price)
        .encode_field(&tx.gas)
        .encode_field(&tx.to)
        .encode_field(&tx.value)
        .encode_field(&tx.data)
        .encode_field(&chain_id)
        .encode_field(&0u8)
        .encode_field(&0u8)
        .finish();
    let digest = Keccak256::digest(&buf);
    let msg = Message::from_digest(digest.into());
    let sig = SECP256K1.sign_ecdsa_recoverable(&msg, signer.secret_key());
    let (rec_id, compact) = sig.serialize_compact();
    tx.v = U256::from((i32::from(rec_id) as u64) + 35 + chain_id * 2);
    tx.r = U256::from_big_endian(&compact[..32]);
    tx.s = U256::from_big_endian(&compact[32..64]);
    Transaction::LegacyTransaction(tx)
}

#[tokio::test]
async fn test_diffblock_disabled_by_default_and_enabled_with_big_int_and_pruning() {
    let signer = MinerSigner::dev_signer();
    let validator = signer.address();
    let relay = Address::from_str("0x000000000000000000000000000000000000babe").unwrap();
    let forwarder = Address::from_str("0x000000000000000000000000000000000000cafe").unwrap();
    let recipient = Address::from_str("0x000000000000000000000000000000000000d00d").unwrap();

    // Relay bytecode: CALL(gas=100000, addr=forwarder, value=0, 0,0,0,0) so `tx.to == relay`
    // while `forwarder` experiences an exact -10 BNB internal native balance delta.
    let mut relay_code = Vec::new();
    relay_code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x5f]); // retLen, retOff, argLen, argOff, value=0
    relay_code.push(0x73); // PUSH20 forwarder
    relay_code.extend_from_slice(forwarder.as_bytes());
    relay_code.extend_from_slice(&[0x62, 0x01, 0x86, 0xa0]); // PUSH3 100000
    relay_code.extend_from_slice(&[0xf1, 0x50, 0x00]); // CALL, POP, STOP

    // Forwarder bytecode: CALL(gas=50000, addr=recipient, value=10 BNB (0x8ac7230489e80000), 0,0,0,0)
    let ten_bnb = U256::from(10_000_000_000_000_000_000u128);
    let mut fwd_code = Vec::new();
    fwd_code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f]); // retLen, retOff, argLen, argOff
    fwd_code.push(0x67); // PUSH8 10 BNB
    fwd_code.extend_from_slice(&10_000_000_000_000_000_000u64.to_be_bytes());
    fwd_code.push(0x73); // PUSH20 recipient
    fwd_code.extend_from_slice(recipient.as_bytes());
    fwd_code.extend_from_slice(&[0x61, 0xc3, 0x50]); // PUSH2 50000
    fwd_code.extend_from_slice(&[0xf1, 0x50, 0x00]); // CALL, POP, STOP

    let mut funded = BTreeMap::new();
    funded.insert(validator, U256::from(100_000_000_000_000_000_000u128));
    funded.insert(forwarder, ten_bnb.saturating_mul(U256::from(5u64)));
    let mut spec = BscChainSpec::local_devnet(714, &[validator], funded, 1, 200);
    spec.genesis.alloc.insert(
        relay,
        GenesisAccount {
            code: Bytes::from(relay_code),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );
    spec.genesis.alloc.insert(
        forwarder,
        GenesisAccount {
            code: Bytes::from(fwd_code),
            storage: BTreeMap::new(),
            balance: ten_bnb.saturating_mul(U256::from(5u64)),
            nonce: 1,
        },
    );
    let spec = Arc::new(
        BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&spec.genesis).unwrap(),
            spec.hardforks.clone(),
            spec.parlia,
        )
        .unwrap(),
    );

    // 1. Default node (`--diffblock` omitted): both diff methods rejected with -32000.
    let mut cfg_off = BscNodeConfig::in_memory_dev(spec.clone(), Some(signer.clone()));
    cfg_off.mining_enabled = false;
    cfg_off.diff_block_retention = None;
    let mut node_off = BscNodeHandle::init_core(&cfg_off).await.unwrap();
    node_off.start_services(&cfg_off).await.unwrap();
    let addr_off = node_off.http_local_addr.unwrap();

    for (method, params) in [
        ("eth_getDiffAccounts", json!(["0x0"])),
        (
            "eth_getDiffAccountsWithScope",
            json!(["0x0", [format!("{forwarder:#x}")]]),
        ),
    ] {
        let resp = rpc_post(addr_off, method, params).await;
        assert_eq!(resp["error"]["code"], -32000, "{method} got: {resp}");
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("--diffblock"),
            "{method} got: {resp}"
        );
    }
    node_off.shutdown().await;

    // 2. Node with `--diffblock 2` enabled.
    let mut cfg = BscNodeConfig::in_memory_dev(spec, Some(signer.clone()));
    cfg.mining_enabled = false;
    cfg.diff_block_retention = Some(2);
    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let miner = node.miner.clone().unwrap();

    // Submit a non-empty-calldata tx invoking `relay` -> `forwarder` (moves 10 BNB > i64::MAX wei internally).
    let tx_call = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(1_000_000_000u64),
            gas: 300_000,
            to: TxKind::Call(relay),
            value: U256::zero(),
            data: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx_call_hash = tx_call.hash(&ethrex_crypto::NativeCrypto);
    let raw_call = format!("0x{}", hex::encode(tx_call.encode_canonical_to_vec()));
    let send_res = rpc_post(http_addr, "eth_sendRawTransaction", json!([raw_call])).await;
    assert!(send_res.get("error").is_none(), "send failed: {send_res}");

    let base_ms = node.ctx.store.get_block_header(0).unwrap().unwrap().timestamp * 1_000;
    let blk1 = miner.mine_one_block(Some(base_ms + 1_000)).await.unwrap();
    assert_eq!(blk1.header.number, 1);

    // Block 1 dirty accounts must include forwarder, recipient, and validator.
    let dirty_resp = rpc_post(http_addr, "eth_getDiffAccounts", json!(["0x1"])).await;
    let dirty: Vec<String> = serde_json::from_value(dirty_resp["result"].clone()).unwrap();
    assert!(dirty.contains(&format!("{forwarder:#x}")), "dirty={dirty:?}");
    assert!(dirty.contains(&format!("{recipient:#x}")), "dirty={dirty:?}");

    // Raw HTTP body check: exact unquoted signed >64-bit decimal deltas (-10 BNB and +10 BNB)!
    let raw_scope = rpc_post_raw(
        http_addr,
        "eth_getDiffAccountsWithScope",
        json!(["0x1", [format!("{forwarder:#x}"), format!("{recipient:#x}")]]),
    )
    .await;
    assert!(
        raw_scope.contains(r#""Number":1"#),
        "expected PascalCase Number: {raw_scope}"
    );
    assert!(
        raw_scope.contains(&format!(r#""TxHash":"{tx_call_hash:#x}""#)),
        "expected tx hash: {raw_scope}"
    );
    assert!(
        raw_scope.contains(&format!(r#""{forwarder:#x}":-10000000000000000000"#)),
        "expected exact unquoted negative 10 BNB delta: {raw_scope}"
    );
    assert!(
        raw_scope.contains(&format!(r#""{recipient:#x}":10000000000000000000"#)),
        "expected exact unquoted positive 10 BNB delta: {raw_scope}"
    );

    // When `tx.to` (`relay`) is included in `accounts`, `go-bsc` skips the tx.
    let scope_skip_to = rpc_post(
        http_addr,
        "eth_getDiffAccountsWithScope",
        json!(["0x1", [format!("{relay:#x}"), format!("{recipient:#x}")]]),
    )
    .await;
    assert_eq!(
        scope_skip_to["result"]["Transactions"],
        json!([]),
        "tx whose `to` is in accounts must be skipped: {scope_skip_to}"
    );

    // Mine block 2 with a plain empty-calldata transfer -> skipped by eth_getDiffAccountsWithScope.
    let tx_plain = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: 1,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(recipient),
            value: U256::from(12345u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let raw_plain = format!("0x{}", hex::encode(tx_plain.encode_canonical_to_vec()));
    let _ = rpc_post(http_addr, "eth_sendRawTransaction", json!([raw_plain])).await;
    let _ = miner.mine_one_block(Some(base_ms + 2_000)).await.unwrap();
    let scope_b2 = rpc_post(
        http_addr,
        "eth_getDiffAccountsWithScope",
        json!(["0x2", [format!("{recipient:#x}")]]),
    )
    .await;
    assert_eq!(
        scope_b2["result"]["Transactions"],
        json!([]),
        "empty-calldata tx must be skipped: {scope_b2}"
    );

    // Mine blocks 3 & 4 so block 1 falls outside `--diffblock 2` retention, then flush.
    let _ = miner.mine_one_block(Some(base_ms + 3_000)).await.unwrap();
    let _ = miner.mine_one_block(Some(base_ms + 4_000)).await.unwrap();
    node.ctx.diff_manager.flush().await;

    let pruned_resp = rpc_post(http_addr, "eth_getDiffAccounts", json!(["0x1"])).await;
    assert_eq!(pruned_resp["error"]["code"], -32000, "got: {pruned_resp}");
    assert!(
        pruned_resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("retention"),
        "got: {pruned_resp}"
    );

    node.shutdown().await;
}

#[tokio::test]
async fn test_bsc_extension_eth_rpc_methods_and_blob_sidecars() {
    let signer = MinerSigner::dev_signer();
    let validator = signer.address();
    let receiver = Address::from_str("0x000000000000000000000000000000000000beef").unwrap();
    let mut funded = BTreeMap::new();
    funded.insert(validator, U256::from(100_000_000_000_000_000_000u128));
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[validator], funded, 1, 200));

    let mut cfg = BscNodeConfig::in_memory_dev(spec, Some(signer.clone()));
    cfg.mining_enabled = false;
    cfg.rpc_tx_sync_default_timeout = std::time::Duration::from_millis(250);
    cfg.rpc_tx_sync_max_timeout = std::time::Duration::from_secs(2);
    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let miner = node.miner.clone().unwrap();

    // 1. eth_pendingTransactions returns [] on keyless node.
    let pending = rpc_post(http_addr, "eth_pendingTransactions", json!([])).await;
    assert_eq!(pending["result"], json!([]));

    // 2. Submit tx + mine block 1.
    let tx1 = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(receiver),
            value: U256::from(42u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx1_hash = tx1.hash(&ethrex_crypto::NativeCrypto);
    let raw1 = format!("0x{}", hex::encode(tx1.encode_canonical_to_vec()));
    let _ = rpc_post(http_addr, "eth_sendRawTransaction", json!([raw1])).await;
    let base_ms = node.ctx.store.get_block_header(0).unwrap().unwrap().timestamp * 1_000;
    let blk1 = miner.mine_one_block(Some(base_ms + 1_000)).await.unwrap();
    let blk1_hash = blk1.header.hash();

    // 3. eth_getBlockMevInfo: normal block, BEP-675 v2 header, and missing block.
    let mev1 = rpc_post(http_addr, "eth_getBlockMevInfo", json!(["0x1"])).await;
    assert_eq!(mev1["result"]["blockNumber"], "0x1");
    assert_eq!(mev1["result"]["miner"], format!("{validator:#x}"));
    assert!(mev1["result"].get("version").is_none());
    assert!(mev1["result"].get("builder").is_none());

    let builder_addr = Address::from_str("0x1111111111111111111111111111111111111111").unwrap();
    let mut req_hash_bytes = [0u8; 32];
    req_hash_bytes[11] = 2;
    req_hash_bytes[12..32].copy_from_slice(builder_addr.as_bytes());
    let mut mev_hdr = blk1.header.clone();
    mev_hdr.number = 999;
    mev_hdr.requests_hash = Some(H256::from(req_hash_bytes));
    mev_hdr.hash = Default::default();
    let mev_hdr_hash = mev_hdr.hash();
    node.ctx
        .store
        .add_block_headers(vec![mev_hdr])
        .await
        .unwrap();
    let mev_v2 = rpc_post(
        http_addr,
        "eth_getBlockMevInfo",
        json!([format!("{mev_hdr_hash:#x}")]),
    )
    .await;
    assert_eq!(mev_v2["result"]["version"], "v2");
    assert_eq!(mev_v2["result"]["builder"], format!("{builder_addr:#x}"));

    let mev_missing = rpc_post(http_addr, "eth_getBlockMevInfo", json!(["0xdead"])).await;
    assert_eq!(mev_missing["error"]["code"], -32000);

    // 4. eth_getTransactionsByBlockNumber, eth_getTransactionReceiptsByBlockNumber, eth_getTransactionDataAndReceipt.
    let txs_b1 = rpc_post(http_addr, "eth_getTransactionsByBlockNumber", json!(["0x1"])).await;
    assert!(!txs_b1["result"].as_array().unwrap().is_empty());
    let txs_missing = rpc_post(
        http_addr,
        "eth_getTransactionsByBlockNumber",
        json!(["0xdead"]),
    )
    .await;
    assert!(txs_missing["result"].is_null());

    let rcpts_b1 = rpc_post(
        http_addr,
        "eth_getTransactionReceiptsByBlockNumber",
        json!(["0x1"]),
    )
    .await;
    assert!(!rcpts_b1["result"].as_array().unwrap().is_empty());
    let rcpts_missing = rpc_post(
        http_addr,
        "eth_getTransactionReceiptsByBlockNumber",
        json!(["0xdead"]),
    )
    .await;
    assert_eq!(rcpts_missing["error"]["code"], -32000);

    let dnr = rpc_post(
        http_addr,
        "eth_getTransactionDataAndReceipt",
        json!([format!("{tx1_hash:#x}")]),
    )
    .await;
    assert_eq!(dnr["result"]["txData"]["hash"], format!("{tx1_hash:#x}"));
    assert_eq!(
        dnr["result"]["txData"]["to"],
        ethrex_bsc::rpc::bsc_methods::format_eip55_address(receiver)
    );
    assert_eq!(
        dnr["result"]["receipt"]["transactionHash"],
        format!("{tx1_hash:#x}")
    );
    let dnr_missing = rpc_post(
        http_addr,
        "eth_getTransactionDataAndReceipt",
        json!(["0x0000000000000000000000000000000000000000000000000000000000000001"]),
    )
    .await;
    assert!(dnr_missing["result"].is_null());

    // 5. eth_getBlobSidecars & eth_getBlobSidecarByTxHash (full vs 32B truncated vs null).
    let mut blob = vec![0xaa; 131_072];
    blob[0] = 0x12;
    blob[31] = 0x34;
    node.ctx.blob_sidecars.put(
        &node.ctx.store,
        1,
        blk1_hash,
        vec![ethrex_bsc::rpc::blob_sidecars::BscBlobSidecar {
            blobs: vec![Bytes::from(blob)],
            commitments: vec![Bytes::from(vec![0xc0; 48])],
            proofs: vec![Bytes::from(vec![0xd0; 48])],
            block_number: 1,
            block_hash: blk1_hash,
            tx_index: 0,
            tx_hash: tx1_hash,
        }],
    );
    let sc_full = rpc_post(http_addr, "eth_getBlobSidecars", json!(["0x1", true])).await;
    assert_eq!(
        sc_full["result"][0]["blobSidecar"]["blobs"][0]
            .as_str()
            .unwrap()
            .len(),
        2 + 131_072 * 2
    );
    let sc_short = rpc_post(http_addr, "eth_getBlobSidecars", json!(["0x1", false])).await;
    let short_hex = sc_short["result"][0]["blobSidecar"]["blobs"][0]
        .as_str()
        .unwrap();
    assert_eq!(short_hex.len(), 2 + 32 * 2);
    assert!(short_hex.starts_with("0x12") && short_hex.ends_with("34"));

    let sc_by_tx = rpc_post(
        http_addr,
        "eth_getBlobSidecarByTxHash",
        json!([format!("{tx1_hash:#x}"), false]),
    )
    .await;
    assert_eq!(sc_by_tx["result"]["txHash"], format!("{tx1_hash:#x}"));
    let sc_missing = rpc_post(http_addr, "eth_getBlobSidecars", json!(["0xdead"])).await;
    assert!(sc_missing["result"].is_null());

    // Strict BlockNumber parsing rejects null and leading-zero hex with -32602.
    let sc_null = rpc_post(http_addr, "eth_getBlobSidecars", json!([null])).await;
    assert_eq!(sc_null["error"]["code"], -32602);
    let sc_lz = rpc_post(http_addr, "eth_getBlobSidecars", json!(["0x01"])).await;
    assert_eq!(sc_lz["error"]["code"], -32602);

    // Wide 128-bit filter IDs return filter-not-found / false cleanly.
    let wide_id = "0xb5c0000000000000ffffffffffffffff";
    let gl_err = rpc_post(http_addr, "eth_getFilterLogs", json!([wide_id])).await;
    assert_eq!(gl_err["error"]["code"], -32000);
    let uninst = rpc_post(http_addr, "eth_uninstallFilter", json!([wide_id])).await;
    assert_eq!(uninst["result"], json!(false));

    // P2P disabled reports net_listening = false and net_peerCount = "0x0".
    let listening = rpc_post(http_addr, "net_listening", json!([])).await;
    assert_eq!(listening["result"], json!(false));
    let peers = rpc_post(http_addr, "net_peerCount", json!([])).await;
    assert_eq!(peers["result"], json!("0x0"));

    // Regression [DC-01]: ensure `may_intercept_async` / `handle_raw_sync` routes these over live HTTP.
    let pending_hdr = rpc_post(http_addr, "eth_getHeaderByNumber", json!(["pending"])).await;
    assert!(pending_hdr["result"]["hash"].is_null(), "got: {pending_hdr}");
    assert!(pending_hdr["result"]["nonce"].is_null(), "got: {pending_hdr}");
    assert!(pending_hdr["result"]["miner"].is_null(), "got: {pending_hdr}");
    let pending_blk =
        rpc_post(http_addr, "eth_getBlockByNumber", json!(["pending", false])).await;
    assert!(pending_blk["result"]["hash"].is_null(), "got: {pending_blk}");
    assert!(pending_blk["result"]["nonce"].is_null(), "got: {pending_blk}");
    assert!(pending_blk["result"]["miner"].is_null(), "got: {pending_blk}");
    let bad_raw = rpc_post(http_addr, "eth_sendRawTransaction", json!(["0xdeadbeef"])).await;
    assert_eq!(bad_raw["error"]["code"], -32000, "got: {bad_raw}");
    let too_many_slots: Vec<String> = (0..1025)
        .map(|i| format!("{:#x}", H256::from_low_u64_be(i)))
        .collect();
    let sv_limit = rpc_post(
        http_addr,
        "eth_getStorageValues",
        json!([{ format!("{validator:#x}"): too_many_slots }, "latest"]),
    )
    .await;
    assert_eq!(sv_limit["error"]["code"], -38026, "got: {sv_limit}");

    // 6. eth_fillTransaction fills nonce, gas, chainId, and EIP-1559 fee defaults, and rejects EIP-7702 creation.
    let bad_7702 = rpc_post(
        http_addr,
        "eth_fillTransaction",
        json!([{
            "from": format!("{validator:#x}"),
            "authorizationList": []
        }]),
    )
    .await;
    assert!(bad_7702.get("error").is_some());
    let expected_nonce = rpc_post(
        http_addr,
        "eth_getTransactionCount",
        json!([format!("{validator:#x}"), "pending"]),
    )
    .await["result"]
        .as_str()
        .unwrap()
        .to_string();
    let fill = rpc_post(
        http_addr,
        "eth_fillTransaction",
        json!([{
            "from": format!("{validator:#x}"),
            "to": format!("{receiver:#x}"),
            "value": "0x10"
        }]),
    )
    .await;
    assert!(fill.get("error").is_none(), "fill failed: {fill}");
    assert!(fill["result"]["raw"].as_str().unwrap().starts_with("0x02"));
    assert_eq!(fill["result"]["tx"]["chainId"], "0x2ca"); // 714
    assert_eq!(fill["result"]["tx"]["nonce"], expected_nonce);
    assert!(fill["result"]["tx"].get("from").is_none());
    assert!(fill["result"]["tx"].get("gasPrice").is_none());
    assert_eq!(fill["result"]["tx"]["yParity"], "0x0");

    // 7. eth_sendRawTransactionConditional (fail vs pass).
    let base_nonce = u64::from_str_radix(expected_nonce.trim_start_matches("0x"), 16).unwrap();
    let tx2 = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: base_nonce,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(receiver),
            value: U256::from(1u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx2_hash = tx2.hash(&ethrex_crypto::NativeCrypto);
    let raw2 = format!("0x{}", hex::encode(tx2.encode_canonical_to_vec()));
    let cond_fail = rpc_post(
        http_addr,
        "eth_sendRawTransactionConditional",
        json!([raw2, {"blockNumberMax": "0x0"}]),
    )
    .await;
    assert_eq!(cond_fail["error"]["code"], -32000);
    assert!(
        cond_fail["error"]["message"]
            .as_str()
            .unwrap()
            .contains("BlockNumberMax")
    );

    let cond_ok = rpc_post(
        http_addr,
        "eth_sendRawTransactionConditional",
        json!([raw2, {"blockNumberMin": "0x1", "blockNumberMax": "0x10"}]),
    )
    .await;
    assert_eq!(cond_ok["result"], format!("{tx2_hash:#x}"));

    // 8. eth_sendRawTransactionSync: timeout code 4 with tx_hash in data, then mined receipt happy path.
    let tx3 = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: base_nonce + 1,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(receiver),
            value: U256::from(2u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx3_hash = tx3.hash(&ethrex_crypto::NativeCrypto);
    let raw3 = format!("0x{}", hex::encode(tx3.encode_canonical_to_vec()));
    let sync_timeout =
        rpc_post(http_addr, "eth_sendRawTransactionSync", json!([raw3, 120])).await;
    assert_eq!(sync_timeout["error"]["code"], 4, "got: {sync_timeout}");
    assert_eq!(
        sync_timeout["error"]["data"],
        format!("{tx3_hash:#x}"),
        "got: {sync_timeout}"
    );

    let tx4 = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: base_nonce + 2,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(receiver),
            value: U256::from(3u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx4_hash = tx4.hash(&ethrex_crypto::NativeCrypto);
    let raw4 = format!("0x{}", hex::encode(tx4.encode_canonical_to_vec()));
    let miner_task = miner.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let _ = miner_task.mine_one_block(Some(base_ms + 2_000)).await;
    });
    let sync_ok = rpc_post(http_addr, "eth_sendRawTransactionSync", json!([raw4, 2000])).await;
    assert_eq!(
        sync_ok["result"]["transactionHash"],
        format!("{tx4_hash:#x}"),
        "got: {sync_ok}"
    );

    node.shutdown().await;
}

#[tokio::test]
async fn test_bsc_filters_and_ws_subscriptions_extension() {
    use ethrex_bsc::consensus::parlia::{BlsSigner, VoteData};

    let signer = MinerSigner::dev_signer();
    let validator = signer.address();
    let receiver = Address::from_str("0x000000000000000000000000000000000000feed").unwrap();
    let mut funded = BTreeMap::new();
    funded.insert(validator, U256::from(100_000_000_000_000_000_000u128));
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[validator], funded, 1, 200));

    let mut cfg = BscNodeConfig::in_memory_dev(spec, Some(signer.clone()));
    cfg.mining_enabled = false;
    cfg.ws_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.ws_api = [RpcNamespace::Eth, RpcNamespace::Net, RpcNamespace::Web3]
        .into_iter()
        .collect();
    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let ws_addr = node.ws_local_addr.unwrap();
    let miner = node.miner.clone().unwrap();

    // 1. Polling filters: eth_newVotesFilter & eth_newFinalizedHeaderFilter.
    let vf_id = rpc_post(http_addr, "eth_newVotesFilter", json!([])).await["result"]
        .as_str()
        .unwrap()
        .to_string();
    let ff_id = rpc_post(http_addr, "eth_newFinalizedHeaderFilter", json!([])).await["result"]
        .as_str()
        .unwrap()
        .to_string();

    let mut ws_stream = ws_connect(ws_addr).await;

    // Subscribe to newVotes, newFinalizedHeaders, and transactionReceipts.
    ws_stream
        .write_all(&ws_encode_masked_text(
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["newVotes"]}"#,
        ))
        .await
        .unwrap();
    let sub_votes: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    let votes_sub_id = sub_votes["result"].as_str().unwrap().to_string();

    ws_stream
        .write_all(&ws_encode_masked_text(
            r#"{"jsonrpc":"2.0","id":2,"method":"eth_subscribe","params":["newFinalizedHeaders"]}"#,
        ))
        .await
        .unwrap();
    let sub_fin: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    let fin_sub_id = sub_fin["result"].as_str().unwrap().to_string();

    // Reject > 200 transactionHashes in transactionReceipts subscription.
    let too_many: Vec<String> = (0..201)
        .map(|i| format!("{:#x}", H256::from_low_u64_be(i)))
        .collect();
    let bad_rcpt_sub = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "eth_subscribe",
        "params": ["transactionReceipts", {"transactionHashes": too_many}]
    })
    .to_string();
    ws_stream
        .write_all(&ws_encode_masked_text(&bad_rcpt_sub))
        .await
        .unwrap();
    let bad_resp: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert!(bad_resp.get("error").is_some(), "expected >200 error: {bad_resp}");

    // Emit a verified BLS vote and check both polling filter and WS subscription.
    let bls = BlsSigner::from_seed(&[0x55; 32]).unwrap();
    let vote = bls.sign_vote(VoteData {
        source_number: 0,
        source_hash: node.ctx.chain_spec.genesis_hash(),
        target_number: 1,
        target_hash: H256::repeat_byte(0xab),
    });
    let vote_hash = vote.hash();
    let _ = node.ctx.vote_pool.verify_and_insert(vote, 0).unwrap();

    let vote_notif: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(vote_notif["params"]["subscription"], votes_sub_id);
    assert_eq!(vote_notif["params"]["result"]["VoteAddress"].as_array().unwrap().len(), 48);
    assert_eq!(vote_notif["params"]["result"]["Signature"].as_array().unwrap().len(), 96);
    assert_eq!(vote_notif["params"]["result"]["Data"]["TargetNumber"], 1);

    let vf_changes = rpc_post(http_addr, "eth_getFilterChanges", json!([vf_id])).await;
    assert_eq!(vf_changes["result"], json!([format!("{vote_hash:#x}")]));
    assert_eq!(
        rpc_post(http_addr, "eth_uninstallFilter", json!([vf_id])).await["result"],
        json!(true)
    );

    // Mine block 1 and notify finalized header.
    let tx = sign_eip155_legacy_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price: U256::from(1_000_000_000u64),
            gas: 21_000,
            to: TxKind::Call(receiver),
            value: U256::from(7u64),
            data: Bytes::new(),
            ..Default::default()
        },
        714,
        &signer,
    );
    let tx_hash = tx.hash(&ethrex_crypto::NativeCrypto);
    let rcpt_sub_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "eth_subscribe",
        "params": ["transactionReceipts", {"transactionHashes": [format!("{tx_hash:#x}")]}]
    })
    .to_string();
    ws_stream
        .write_all(&ws_encode_masked_text(&rcpt_sub_req))
        .await
        .unwrap();
    let sub_rcpt: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    let rcpt_sub_id = sub_rcpt["result"].as_str().unwrap().to_string();

    let raw_tx = format!("0x{}", hex::encode(tx.encode_canonical_to_vec()));
    let _ = rpc_post(http_addr, "eth_sendRawTransaction", json!([raw_tx])).await;
    let base_ms = node.ctx.store.get_block_header(0).unwrap().unwrap().timestamp * 1_000;
    let blk1 = miner.mine_one_block(Some(base_ms + 1_000)).await.unwrap();
    let blk1_hash = blk1.header.hash();

    let rcpt_notif: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(rcpt_notif["params"]["subscription"], rcpt_sub_id);
    assert_eq!(rcpt_notif["params"]["result"].as_array().unwrap().len(), 1);
    assert_eq!(
        rcpt_notif["params"]["result"][0]["transactionHash"],
        format!("{tx_hash:#x}")
    );

    node.ctx
        .events
        .notify_finalized_header_if_advanced(blk1.header.clone());
    let fin_notif: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(fin_notif["params"]["subscription"], fin_sub_id);
    assert!(fin_notif["params"]["result"].get("milliTimestamp").is_none());
    assert!(fin_notif["params"]["result"].get("totalDifficulty").is_none());

    let ff_changes = rpc_post(http_addr, "eth_getFilterChanges", json!([ff_id])).await;
    assert_eq!(ff_changes["result"], json!([format!("{blk1_hash:#x}")]));

    // Unsubscribe cleanly.
    let unsub_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "eth_unsubscribe",
        "params": [votes_sub_id]
    })
    .to_string();
    ws_stream
        .write_all(&ws_encode_masked_text(&unsub_req))
        .await
        .unwrap();
    let unsub_resp: Value = serde_json::from_str(&ws_read_text_frame(&mut ws_stream).await).unwrap();
    assert_eq!(unsub_resp["result"], json!(true));

    node.shutdown().await;
}
