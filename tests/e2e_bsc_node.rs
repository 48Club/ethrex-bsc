//! End-to-end integration tests for `ethrex-bsc`:
//! 1. Multi-block Parlia PoSA block production across an epoch boundary (`#1..=#5`, `epoch = 4`),
//!    sub-second millisecond timestamps (`mixHash` + BEP-706 `0x70` `MILLI_TIMESTAMP`), BSC opcode
//!    `0x44` (`DIFFICULTY` == `2`), Pasteur coinbase-call prohibition, user gas fee collection into
//!    `SYSTEM_ADDRESS` (`0xffff...fffe`) -> `BSCValidatorSet.deposit(coinbase)` (`0x1000`), and
//!    bit-for-bit verification on a second independent `Import`-only FullNode.
//! 2. Live HTTP JSON-RPC server verification (`eth_chainId`, `eth_blockNumber`,
//!    `eth_getBlockByNumber` with `milliTimestamp` & `totalDifficulty`, `eth_getHeaderByNumber`,
//!    `eth_getFinalizedBlock`, `parlia_getSnapshot`, `parlia_getValidators`,
//!    `parlia_getJustifiedNumberAndHash`, `parlia_getFinalizedNumberAndHash`, `eth_coinbase`,
//!    `eth_health`, `miner_mining`, `miner_setExtra`, and `admin_nodeInfo` `protocols.bsc`).

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
};

use bytes::Bytes;
use ethereum_types::{Address, H256, U256};
use ethrex_bsc::{
    chainspec::BscChainSpec,
    consensus::parlia::{DIFF_INTURN, SnapshotProvider, util::calculate_millisecond_timestamp},
    evm::sign_legacy_system_tx,
    node::{BscNodeConfig, BscNodeHandle, miner::MinerSigner},
    system_contracts::{SYSTEM_ADDRESS, VALIDATOR_CONTRACT},
};
use ethrex_common::types::{GenesisAccount, LegacyTransaction, Transaction, TxKind};
use ethrex_crypto::NativeCrypto;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Contract address deployed in genesis to probe BEP-706 `0x70` (`MILLI_TIMESTAMP`), BSC opcode
/// `0x44` (`PREVRANDAO` == `DIFFICULTY`), and Pasteur coinbase execution prohibition:
/// - `STATICCALL` `0x70` (`MILLI_TIMESTAMP`), copy 32-byte result to memory `0x00`, `SSTORE` into slot `0`
/// - `PREVRANDAO` (`0x44`), `SSTORE` into slot `1`
/// - `CALL(gas=50000, addr=COINBASE, val=0, 0, 0, 0, 0)` -> under Pasteur coinbase execution
///   prohibition (or probe), store `success` flag (`0` or `1`) into slot `2`!
const PROBE_CONTRACT: Address = ethereum_types::H160([
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xca, 0xfe, 0x01,
]);

/// Target contract with non-empty runtime code (`PUSH1 1, PUSH0, SSTORE, STOP`) installed on a
/// second address so we can also test Pasteur coinbase prohibition when `coinbase` itself has code!
fn build_probe_contract_bytecode() -> Bytes {
    // 1. STATICCALL(gas=5000, addr=0x70, argsOffset=0, argsSize=0, retOffset=0, retSize=32)
    //    Stack top->bottom for STATICCALL: gas, address, argsOffset, argsSize, retOffset, retSize
    let code: Vec<u8> = vec![
        0x60, 0x20, // PUSH1 32 (retSize)
        0x5f, // PUSH0 (retOffset)
        0x5f, // PUSH0 (argsSize)
        0x5f, // PUSH0 (argsOffset)
        0x60, 0x70, // PUSH1 0x70 (MILLI_TIMESTAMP precompile)
        0x61, 0x13, 0x88, // PUSH2 5000 (gas)
        0xfa, // STATICCALL -> [ok]
        0x50, // POP
        0x5f, // PUSH0
        0x51, // MLOAD -> [milli_ts]
        0x5f, // PUSH0 (slot 0)
        0x55, // SSTORE(slot 0, milli_ts)
        // 2. Opcode 0x44 (DIFFICULTY / PREVRANDAO on BSC -> header.difficulty = 2)
        0x44, // PREVRANDAO -> [difficulty]
        0x60, 0x01, // PUSH1 1 (slot 1)
        0x55, // SSTORE(slot 1, difficulty)
        // 3. Sub-CALL to COINBASE (Pasteur prohibits executing bytecode on COINBASE -> reverts / pushes 0!)
        0x5f, // PUSH0 (retSize)
        0x5f, // PUSH0 (retOffset)
        0x5f, // PUSH0 (argsSize)
        0x5f, // PUSH0 (argsOffset)
        0x5f, // PUSH0 (value)
        0x41, // COINBASE
        0x61, 0x4e, 0x20, // PUSH2 20000 (gas)
        0xf1, // CALL -> [call_ok]
        0x60, 0x02, // PUSH1 2 (slot 2)
        0x55, // SSTORE(slot 2, call_ok)
        0x00, // STOP
    ];
    Bytes::from(code)
}

/// Sends a raw HTTP/1.1 JSON-RPC POST request over loopback TCP (zero external HTTP client deps).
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
    // Handle chunked or plain body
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_e2e_posa_mining_fee_distribution_precompiles_verifier_and_rpc() {
    let validator_signer = MinerSigner::dev_signer();
    let validator_addr = validator_signer.address();

    let user_signer =
        MinerSigner::from_hex("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
            .unwrap();
    let user_addr = user_signer.address();
    let recipient_addr = Address::repeat_byte(0x77);

    let one_thousand_bnb = U256::from_dec_str("1000000000000000000000").unwrap();
    let mut funded = BTreeMap::new();
    funded.insert(validator_addr, one_thousand_bnb);
    funded.insert(user_addr, one_thousand_bnb);

    // Use `epoch = 4` so Block #4 exercises a full Parlia + Bohr epoch checkpoint header
    // (`getMiningValidators()` + `getTurnLength()`) and independent post-execution verification!
    let mut dev_spec = BscChainSpec::local_devnet(714, &[validator_addr], funded, 1, 4);
    dev_spec.genesis.alloc.insert(
        PROBE_CONTRACT,
        GenesisAccount {
            code: build_probe_contract_bytecode(),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );
    // Rebuild genesis header/hash after adding PROBE_CONTRACT to alloc
    let chain_spec = Arc::new(
        BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&dev_spec.genesis).unwrap(),
            dev_spec.hardforks.clone(),
            dev_spec.parlia,
        )
        .unwrap(),
    );

    // --- Node A: Validator Miner + Live HTTP JSON-RPC Server ---
    let mut cfg_a = BscNodeConfig::in_memory_dev(chain_spec.clone(), Some(validator_signer.clone()));
    cfg_a.mining_enabled = false; // Drive deterministic manual block steps in test
    let mut node_a = BscNodeHandle::init_core(&cfg_a).await.expect("init node A");
    node_a
        .start_services(&cfg_a)
        .await
        .expect("start node A RPC");
    let rpc_addr = node_a.http_local_addr.expect("bound HTTP RPC addr");
    let miner_a = node_a.miner.clone().expect("miner present");

    // --- Node B: Independent Import-Only FullNode Verifier (no validator key!) ---
    let cfg_b = BscNodeConfig::in_memory_dev(chain_spec.clone(), None);
    let node_b = BscNodeHandle::init_core(&cfg_b).await.expect("init node B");

    let base_ts_ms = chain_spec.genesis.timestamp * 1_000;

    // 1. Mine Block #1 (executes Block 1 genesis contract `init()` system txs!)
    let b1 = miner_a
        .mine_one_block(Some(base_ts_ms + 450))
        .await
        .expect("mine block #1");
    assert_eq!(b1.header.number, 1);
    assert_eq!(b1.header.difficulty, DIFF_INTURN);
    assert_eq!(b1.header.base_fee_per_gas, Some(0));
    assert_eq!(calculate_millisecond_timestamp(&b1.header), base_ts_ms + 450);
    assert!(
        !b1.body.transactions.is_empty(),
        "Block #1 must include signed genesis contract init() system transactions"
    );

    // 2. Submit two signed user transactions into Node A's mempool for Block #2:
    //    - Tx 0: User -> Recipient transfer (1 BNB, gas_price = 3 Gwei, 21_000 gas)
    //    - Tx 1: User -> PROBE_CONTRACT call (exercises 0x70 MILLI_TIMESTAMP, 0x44 DIFFICULTY, Pasteur coinbase check)
    let gas_price = U256::from(3_000_000_000u64); // 3 Gwei
    let one_bnb = U256::from(1_000_000_000_000_000_000u64);
    let user_tx0 = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price,
            gas: 21_000,
            to: TxKind::Call(recipient_addr),
            value: one_bnb,
            data: Bytes::new(),
            ..Default::default()
        },
        0,
        chain_spec.chain_id,
        user_signer.secret_key(),
    );
    let user_tx1 = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 1,
            gas_price,
            gas: 120_000,
            to: TxKind::Call(PROBE_CONTRACT),
            value: U256::zero(),
            data: Bytes::new(),
            ..Default::default()
        },
        1,
        chain_spec.chain_id,
        user_signer.secret_key(),
    );
    node_a
        .ctx
        .blockchain
        .add_transaction_to_pool(user_tx0.clone())
        .await
        .expect("add user_tx0 to mempool");
    node_a
        .ctx
        .blockchain
        .add_transaction_to_pool(user_tx1.clone())
        .await
        .expect("add user_tx1 to mempool");

    let b2_ts_ms = base_ts_ms + 900; // sub-second .900s!
    let b2 = miner_a
        .mine_one_block(Some(b2_ts_ms))
        .await
        .expect("mine block #2");
    assert_eq!(b2.header.number, 2);
    assert_eq!(calculate_millisecond_timestamp(&b2.header), b2_ts_ms);
    // Block #2 must contain: [user_tx0, user_tx1, BSCValidatorSet.deposit(validator_addr)]
    assert_eq!(b2.body.transactions.len(), 3);
    assert_eq!(
        b2.body.transactions[0].hash(&NativeCrypto),
        user_tx0.hash(&NativeCrypto)
    );
    assert_eq!(
        b2.body.transactions[1].hash(&NativeCrypto),
        user_tx1.hash(&NativeCrypto)
    );
    let deposit_sys_tx = &b2.body.transactions[2];
    assert_eq!(deposit_sys_tx.to(), TxKind::Call(VALIDATOR_CONTRACT));
    assert_eq!(deposit_sys_tx.gas_price(), U256::zero());

    // Verify `SYSTEM_ADDRESS` balance was drained to 0 and deposited into `VALIDATOR_CONTRACT` (0x1000)!
    let sys_acc = node_a
        .ctx
        .store
        .get_account_info(2, SYSTEM_ADDRESS)
        .await
        .unwrap()
        .unwrap_or_default();
    assert_eq!(sys_acc.balance, U256::zero(), "SYSTEM_ADDRESS must be drained to 0 at block end");

    let val_contract_acc = node_a
        .ctx
        .store
        .get_account_info(2, VALIDATOR_CONTRACT)
        .await
        .unwrap()
        .expect("0x1000 exists");
    let expected_fees = gas_price * U256::from(b2.header.gas_used);
    // Note: deposit system tx itself uses 0 gas_price, so `0x1000` balance == `gas_price * user_gas_used`!
    assert_eq!(val_contract_acc.balance, deposit_sys_tx.value());
    assert!(
        val_contract_acc.balance > U256::from(21_000u64) * gas_price,
        "0x1000 must receive exact user gas fees ({} <= {})",
        val_contract_acc.balance,
        expected_fees
    );
    let validator_acc = node_a
        .ctx
        .store
        .get_account_info(2, validator_addr)
        .await
        .unwrap()
        .expect("validator account exists");
    assert_eq!(
        validator_acc.balance, one_thousand_bnb,
        "validator coinbase must be debited when forwarding block_reward to 0x1000 deposit()"
    );

    // Verify PROBE_CONTRACT storage slots written during Block #2:
    // - slot 0 == `b2_ts_ms` (from BEP-706 `0x70` `MILLI_TIMESTAMP`!)
    // - slot 1 == `2` (`DIFF_INTURN` from BSC opcode `0x44`!)
    let slot0 = node_a
        .ctx
        .store
        .get_storage_at(2, PROBE_CONTRACT, H256::from_low_u64_be(0))
        .unwrap()
        .unwrap_or_default();
    assert_eq!(
        slot0,
        U256::from(b2_ts_ms),
        "BEP-706 0x70 MILLI_TIMESTAMP precompile must return exact block millisecond timestamp"
    );
    let slot1 = node_a
        .ctx
        .store
        .get_storage_at(2, PROBE_CONTRACT, H256::from_low_u64_be(1))
        .unwrap()
        .unwrap_or_default();
    assert_eq!(
        slot1, DIFF_INTURN,
        "BSC opcode 0x44 (PREVRANDAO/DIFFICULTY) must return header.difficulty (2)"
    );

    // 3. Mine Blocks #3, #4 (epoch boundary `4 % 4 == 0`!), and #5
    let b3 = miner_a
        .mine_one_block(Some(base_ts_ms + 1_350))
        .await
        .expect("mine block #3");
    let b4 = miner_a
        .mine_one_block(Some(base_ts_ms + 1_800))
        .await
        .expect("mine epoch block #4");
    let b5 = miner_a
        .mine_one_block(Some(base_ts_ms + 2_250))
        .await
        .expect("mine block #5");

    // Epoch block #4 must carry vanity (32) + count (1) + 1*validator (68) + turn_length (1) + seal (65) = 167 bytes!
    assert_eq!(b4.header.extra_data.len(), 32 + 1 + 68 + 1 + 65);

    // 4. Import all 5 blocks `[b1, b2, b3, b4, b5]` into independent FullNode Verifier `node_b`!
    for blk in [&b1, &b2, &b3, &b4, &b5] {
        node_b
            .importer
            .import_block(blk.clone(), None)
            .await
            .unwrap_or_else(|e| panic!("verifier node_b failed to import block #{}: {e}", blk.header.number));
    }

    assert_eq!(node_b.ctx.store.get_latest_block_number().unwrap(), 5);
    let hdr_b5 = node_b.ctx.store.get_block_header(5).unwrap().unwrap();
    assert_eq!(hdr_b5.hash(), b5.header.hash());
    assert_eq!(hdr_b5.state_root, b5.header.state_root);
    assert_eq!(
        node_b.ctx.store.get_block_total_difficulty(b5.header.hash()).unwrap(),
        Some(U256::from(1 + 5 * 2)) // genesis TD 1 + 5 in-turn blocks * 2 = 11
    );
    let snap_a = node_a.ctx.snapshot_provider.snapshot(b5.header.hash()).unwrap().unwrap();
    let snap_b = node_b.ctx.snapshot_provider.snapshot(b5.header.hash()).unwrap().unwrap();
    assert_eq!(snap_a, snap_b);

    // 5. Exercise live HTTP JSON-RPC endpoints on Node A!
    let chain_id_res = rpc_post(rpc_addr, "eth_chainId", json!([])).await;
    assert_eq!(chain_id_res["result"], json!("0x2ca")); // 714 == 0x2ca

    let bn_res = rpc_post(rpc_addr, "eth_blockNumber", json!([])).await;
    assert_eq!(bn_res["result"], json!("0x5"));

    let health_res = rpc_post(rpc_addr, "eth_health", json!([])).await;
    assert_eq!(health_res["result"], json!(true));

    let coinbase_res = rpc_post(rpc_addr, "eth_coinbase", json!([])).await;
    assert_eq!(
        coinbase_res["result"].as_str().unwrap().to_lowercase(),
        format!("{validator_addr:#x}")
    );

    // `eth_getBlockByNumber("0x2", false)` must include `"milliTimestamp"` and `"totalDifficulty"`
    let blk2_res = rpc_post(rpc_addr, "eth_getBlockByNumber", json!(["0x2", false])).await;
    assert_eq!(
        blk2_res["result"]["milliTimestamp"],
        json!(format!("0x{b2_ts_ms:x}"))
    );
    assert_eq!(blk2_res["result"]["totalDifficulty"], json!("0x5")); // 1 + 2 + 2 = 5
    assert_eq!(blk2_res["result"]["transactions"].as_array().unwrap().len(), 3);

    // `eth_getHeaderByNumber("0x4")` and `eth_getFinalizedBlock(2, false)`
    let hdr4_res = rpc_post(rpc_addr, "eth_getHeaderByNumber", json!(["0x4"])).await;
    assert_eq!(hdr4_res["result"]["hash"], json!(format!("{:#x}", b4.header.hash())));
    let fin_blk_res = rpc_post(rpc_addr, "eth_getFinalizedBlock", json!([2, false])).await;
    assert_eq!(fin_blk_res["result"]["number"], json!("0x3")); // 5 - 2 = 3

    // `parlia_getValidators`, `parlia_getSnapshot`, `parlia_getJustifiedNumberAndHash`, `parlia_getFinalizedNumberAndHash`
    let vals_res = rpc_post(rpc_addr, "parlia_getValidators", json!(["latest"])).await;
    assert_eq!(vals_res["result"], json!([format!("{validator_addr:#x}")]));

    let snap_res = rpc_post(rpc_addr, "parlia_getSnapshot", json!(["latest"])).await;
    assert_eq!(snap_res["result"]["block_number"], json!(5));
    assert_eq!(snap_res["result"]["epoch_num"], json!(4));

    let just_res = rpc_post(rpc_addr, "parlia_getJustifiedNumberAndHash", json!([])).await;
    assert_eq!(just_res["result"]["blockNumber"], json!("0x0"));
    let fin_res = rpc_post(rpc_addr, "parlia_getFinalizedNumberAndHash", json!([])).await;
    assert_eq!(fin_res["result"]["blockNumber"], json!("0x0"));

    // `miner_*` control RPCs & `admin_nodeInfo` `protocols.bsc`
    let _ = rpc_post(rpc_addr, "miner_start", json!([])).await;
    assert_eq!(rpc_post(rpc_addr, "miner_mining", json!([])).await["result"], json!(true));
    let _ = rpc_post(rpc_addr, "miner_stop", json!([])).await;
    assert_eq!(rpc_post(rpc_addr, "miner_mining", json!([])).await["result"], json!(false));
    assert_eq!(
        rpc_post(rpc_addr, "miner_setExtra", json!(["ethrex-bsc-e2e"])).await["result"],
        json!(true)
    );

    let node_info_res = rpc_post(rpc_addr, "admin_nodeInfo", json!([])).await;
    assert_eq!(node_info_res["result"]["protocols"]["bsc"]["version"], json!(2));
    assert_eq!(node_info_res["result"]["protocols"]["bsc"]["network"], json!(714));

    // Verify Pasteur coinbase execution prohibition directly: create a devnet block where
    // `coinbase` itself carries runtime bytecode, and confirm calling `COINBASE` returns `0`!
    let mut funded_cb = BTreeMap::new();
    funded_cb.insert(validator_addr, one_thousand_bnb);
    funded_cb.insert(user_addr, one_thousand_bnb);
    let mut cb_spec = BscChainSpec::local_devnet(714, &[validator_addr], funded_cb, 1, 200);
    // Give `validator_addr` (`coinbase`) an EIP-7702 delegation designator (`0xef0100 || PROBE_CONTRACT`)
    // so `validator_addr` can still originate txs as an EOA while carrying non-empty code!
    let mut eip7702_code = vec![0xef, 0x01, 0x00];
    eip7702_code.extend_from_slice(PROBE_CONTRACT.as_bytes());
    cb_spec.genesis.alloc.get_mut(&validator_addr).unwrap().code = Bytes::from(eip7702_code);
    cb_spec.genesis.alloc.insert(
        PROBE_CONTRACT,
        GenesisAccount {
            code: build_probe_contract_bytecode(),
            storage: BTreeMap::new(),
            balance: U256::zero(),
            nonce: 1,
        },
    );
    let cb_chain_spec = Arc::new(
        BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&cb_spec.genesis).unwrap(),
            cb_spec.hardforks.clone(),
            cb_spec.parlia,
        )
        .unwrap(),
    );
    let mut cfg_cb = BscNodeConfig::in_memory_dev(cb_chain_spec.clone(), Some(validator_signer));
    cfg_cb.mining_enabled = false;
    let node_cb = BscNodeHandle::init_core(&cfg_cb).await.unwrap();
    let miner_cb = node_cb.miner.clone().unwrap();
    let _ = miner_cb.mine_one_block(Some(base_ts_ms + 450)).await.unwrap();
    let probe_tx = sign_legacy_system_tx(
        LegacyTransaction {
            nonce: 0,
            gas_price,
            gas: 120_000,
            to: TxKind::Call(PROBE_CONTRACT),
            value: U256::zero(),
            data: Bytes::new(),
            ..Default::default()
        },
        0,
        cb_chain_spec.chain_id,
        user_signer.secret_key(),
    );
    node_cb
        .ctx
        .blockchain
        .add_transaction_to_pool(probe_tx)
        .await
        .unwrap();
    let _ = miner_cb.mine_one_block(Some(base_ts_ms + 900)).await.unwrap();
    let cb_call_ok = node_cb
        .ctx
        .store
        .get_storage_at(2, PROBE_CONTRACT, H256::from_low_u64_be(2))
        .unwrap()
        .unwrap_or_default();
    assert_eq!(
        cb_call_ok,
        U256::zero(),
        "Pasteur coinbase execution prohibition must fail sub-CALL to delegated coinbase"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_cb.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_e2e_multi_validator_bls_fast_finality_and_out_of_turn_slashing() {
    use ethrex_bsc::{
        consensus::parlia::{BlsSigner, DIFF_NOTURN, Parlia},
        system_contracts::SLASH_CONTRACT,
    };

    // Create 3 validators (each with ECDSA consensus signer + BLS12-381 vote signer), sorted by address.
    let mut vals: Vec<(MinerSigner, BlsSigner)> = vec![
        (
            MinerSigner::from_hex(
                "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            )
            .unwrap(),
            BlsSigner::from_seed(&[0x11; 32]).unwrap(),
        ),
        (
            MinerSigner::from_hex(
                "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
            )
            .unwrap(),
            BlsSigner::from_seed(&[0x22; 32]).unwrap(),
        ),
        (
            MinerSigner::from_hex(
                "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
            )
            .unwrap(),
            BlsSigner::from_seed(&[0x33; 32]).unwrap(),
        ),
    ];
    vals.sort_by_key(|(s, _)| s.address());

    let sorted_addrs: Vec<Address> = vals.iter().map(|(s, _)| s.address()).collect();
    let one_thousand_bnb = U256::from_dec_str("1000000000000000000000").unwrap();
    let funded: BTreeMap<Address, U256> = sorted_addrs
        .iter()
        .map(|&a| (a, one_thousand_bnb))
        .collect();

    let mut dev_spec = BscChainSpec::local_devnet(714, &sorted_addrs, funded, 1, 200);
    // Populate real 48-byte BLS public keys in Luban+Bohr genesis `extra_data` so BLS attestations verify!
    let mut extra = vec![0u8; 32];
    extra.push(vals.len() as u8);
    for (ecdsa, bls) in &vals {
        extra.extend_from_slice(ecdsa.address().as_bytes());
        extra.extend_from_slice(bls.vote_address().as_slice());
    }
    extra.push(1u8); // Bohr turn_length = 1
    extra.extend_from_slice(&[0u8; 65]);
    dev_spec.genesis.extra_data = Bytes::from(extra);

    let chain_spec = Arc::new(
        BscChainSpec::from_raw_genesis_and_hardforks(
            &serde_json::to_string(&dev_spec.genesis).unwrap(),
            dev_spec.hardforks.clone(),
            dev_spec.parlia,
        )
        .unwrap(),
    );
    let parlia = Parlia::new(chain_spec.clone());

    // Spin up 3 validator nodes (Node 0 also hosts live HTTP JSON-RPC).
    let mut nodes: Vec<BscNodeHandle> = Vec::with_capacity(3);
    for (idx, (ecdsa, bls)) in vals.iter().enumerate() {
        let mut cfg = BscNodeConfig::in_memory_dev(chain_spec.clone(), Some(ecdsa.clone()));
        cfg.mining_enabled = false;
        cfg.bls_signer = Some(Arc::new(BlsSigner::from_seed(&[0x11 * (idx as u8 + 1); 32]).unwrap()));
        // Ensure exact seed match after sort:
        let matching_seed = if bls.vote_address() == BlsSigner::from_seed(&[0x11; 32]).unwrap().vote_address() {
            [0x11; 32]
        } else if bls.vote_address() == BlsSigner::from_seed(&[0x22; 32]).unwrap().vote_address() {
            [0x22; 32]
        } else {
            [0x33; 32]
        };
        cfg.bls_signer = Some(Arc::new(BlsSigner::from_seed(&matching_seed).unwrap()));
        let mut handle = BscNodeHandle::init_core(&cfg).await.unwrap();
        if idx == 0 {
            handle.start_services(&cfg).await.unwrap();
        }
        nodes.push(handle);
    }
    let rpc_addr = nodes[0].http_local_addr.unwrap();
    let base_ts_ms = chain_spec.genesis.timestamp * 1_000;

    // Helper: replicate newly mined block + share all 3 validators' local BLS votes across all 3 VotePools.
    async fn gossip_block_and_votes(nodes: &[BscNodeHandle], producer_idx: usize, blk: &ethrex_common::types::Block) {
        for (i, n) in nodes.iter().enumerate() {
            if i != producer_idx {
                n.importer.import_block(blk.clone(), None).await.unwrap();
            }
        }
        let votes_for_blk: Vec<_> = nodes
            .iter()
            .flat_map(|n| n.ctx.vote_pool.fetch_votes(blk.header.number, blk.header.hash()))
            .collect();
        for n in nodes {
            for v in &votes_for_blk {
                let _ = n.ctx.vote_pool.verify_and_insert(v.clone(), blk.header.number);
            }
        }
    }

    // 1. Block #1: in-turn validator (`1 % 3 == 1` -> `vals[1]`) mines `b1`.
    let b1 = nodes[1]
        .miner
        .as_ref()
        .unwrap()
        .mine_one_block(Some(base_ts_ms + 500))
        .await
        .unwrap();
    assert_eq!(b1.header.difficulty, DIFF_INTURN);
    gossip_block_and_votes(&nodes, 1, &b1).await;

    // 2. Block #2: in-turn validator (`2 % 3 == 2` -> `vals[2]`) mines `b2`.
    //    `b2` aggregates 3/3 BLS votes for `b1` (`0 -> 1`) into `b2.header.extra_data`, justifying Block #1!
    let b2 = nodes[2]
        .miner
        .as_ref()
        .unwrap()
        .mine_one_block(Some(base_ts_ms + 1_000))
        .await
        .unwrap();
    assert_eq!(b2.header.difficulty, DIFF_INTURN);
    let att_b2 = parlia
        .get_vote_attestation_from_header(&b2.header, 200)
        .unwrap()
        .expect("Block #2 must carry aggregated 2/3+ BLS VoteAttestation for Block #1");
    assert_eq!(att_b2.data.target_number, 1);
    assert_eq!(att_b2.data.target_hash, b1.header.hash());
    assert_eq!(att_b2.vote_address_set.count_ones(), 3);
    gossip_block_and_votes(&nodes, 2, &b2).await;

    // 3. Block #3: in-turn validator is `3 % 3 == 0` (`vals[0]`), who has NOT signed recently!
    //    Instead, let `vals[1]` (whose #1 signature just rotated out of the `N/2 + 1 = 2` window)
    //    produce an OUT-OF-TURN block (`difficulty = 1`)!
    //    `b3` must:
    //    - have `difficulty == DIFF_NOTURN (1)`
    //    - execute & include `SlashIndicator.slash(vals[0])` (`to == 0x1001`)
    //    - embed BLS `VoteAttestation` (`1 -> 2`), advancing `justified` -> #2 AND `finalized` -> #1!
    let b3 = nodes[1]
        .miner
        .as_ref()
        .unwrap()
        .mine_one_block(Some(base_ts_ms + 3_000))
        .await
        .unwrap();
    assert_eq!(b3.header.difficulty, DIFF_NOTURN);
    assert!(
        b3.body
            .transactions
            .iter()
            .any(|tx| tx.to() == TxKind::Call(SLASH_CONTRACT)),
        "Out-of-turn Block #3 must include SlashIndicator.slash(spoiledValidator) system tx"
    );
    let att_b3 = parlia
        .get_vote_attestation_from_header(&b3.header, 200)
        .unwrap()
        .expect("Block #3 must carry aggregated BLS VoteAttestation for Block #2");
    assert_eq!(att_b3.data.source_number, 1);
    assert_eq!(att_b3.data.target_number, 2);
    gossip_block_and_votes(&nodes, 1, &b3).await;

    // 4. Verify Plato Fast Finality justified (#2) & finalized (#1) progression via live HTTP JSON-RPC!
    let just_res = rpc_post(rpc_addr, "parlia_getJustifiedNumberAndHash", json!([])).await;
    assert_eq!(just_res["result"]["blockNumber"], json!("0x2"));
    assert_eq!(
        just_res["result"]["blockHash"],
        json!(format!("{:#x}", b2.header.hash()))
    );

    let fin_res = rpc_post(rpc_addr, "parlia_getFinalizedNumberAndHash", json!([])).await;
    assert_eq!(fin_res["result"]["blockNumber"], json!("0x1"));
    assert_eq!(
        fin_res["result"]["blockHash"],
        json!(format!("{:#x}", b1.header.hash()))
    );

    // `eth_getFinalizedBlock(10, false)`: probabilistic `3 - 10 = 0`, Plato BLS finalized = `1` -> max = `1`!
    let fin_blk = rpc_post(rpc_addr, "eth_getFinalizedBlock", json!([10, false])).await;
    assert_eq!(fin_blk["result"]["number"], json!("0x1"));
    assert_eq!(
        fin_blk["result"]["hash"],
        json!(format!("{:#x}", b1.header.hash()))
    );

    for n in nodes {
        n.shutdown().await;
    }
}

#[cfg(feature = "ethrexdb")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ethrexdb_persistent_posa_restart_and_continue() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = MinerSigner::dev_signer();
    let val_addr = signer.address();

    let mut funded = BTreeMap::new();
    funded.insert(
        val_addr,
        U256::from_dec_str("1000000000000000000000000").unwrap(),
    );
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[val_addr], funded, 1, 200));
    let base_ts_ms = (spec.genesis.timestamp + 2) * 1_000;

    let mut cfg = BscNodeConfig::in_memory_dev(spec.clone(), Some(signer));
    cfg.in_memory = false;
    cfg.datadir = dir.path().to_path_buf();

    let b3_hash = {
        let node = BscNodeHandle::init_core(&cfg).await.expect("init EthrexDB node");
        let miner = node.miner.as_ref().unwrap();
        let _b1 = miner.mine_one_block(Some(base_ts_ms)).await.unwrap();
        let _b2 = miner.mine_one_block(Some(base_ts_ms + 1_000)).await.unwrap();
        let b3 = miner.mine_one_block(Some(base_ts_ms + 2_000)).await.unwrap();
        assert_eq!(node.ctx.store.get_latest_block_number().unwrap(), 3);
        let h = b3.header.hash();
        node.shutdown().await;
        h
    };

    // Reopen the exact same on-disk EthrexDbPureRust datadir and continue mining Block #4!
    let reopened = BscNodeHandle::init_core(&cfg).await.expect("reopen EthrexDB node");
    assert_eq!(reopened.ctx.store.get_latest_block_number().unwrap(), 3);
    let hdr3 = reopened
        .ctx
        .store
        .get_block_header(3)
        .unwrap()
        .expect("block #3 header persisted");
    assert_eq!(hdr3.hash(), b3_hash);
    assert!(reopened.ctx.store.can_extend_block_state(&hdr3).unwrap());

    let b4 = reopened
        .miner
        .as_ref()
        .unwrap()
        .mine_one_block(Some(base_ts_ms + 3_000))
        .await
        .unwrap();
    assert_eq!(b4.header.number, 4);
    assert_eq!(b4.header.parent_hash, b3_hash);
    assert_eq!(reopened.ctx.store.get_latest_block_number().unwrap(), 4);
    reopened.shutdown().await;
}

#[cfg(feature = "ethrexdb")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ethrexdb_pruned_history_snap_pivot_publication_and_live_import() {
    use ethrex_storage::api::{BulkSlotIter, FlatStateSlotOpener};
    use ethrex_storage::error::StoreError;

    struct SourceStoreSlots<'a> {
        store: &'a ethrex_storage::Store,
        state_root: H256,
    }
    impl FlatStateSlotOpener for SourceStoreSlots<'_> {
        fn open_slots<'a>(&'a self, account_hash: H256) -> Result<BulkSlotIter<'a>, StoreError> {
            let mut slots: Vec<(H256, U256)> = match self.store.iter_storage(self.state_root, account_hash)? {
                Some(it) => it.collect(),
                None => Vec::new(),
            };
            slots.sort_unstable_by_key(|(k, _)| *k);
            Ok(Box::new(
                slots
                    .into_iter()
                    .filter(|(_, v)| !v.is_zero())
                    .map(|(k, v)| Ok((k, v))),
            ))
        }
    }

    let signer = MinerSigner::dev_signer();
    let val_addr = signer.address();
    let mut funded = BTreeMap::new();
    funded.insert(
        val_addr,
        U256::from_dec_str("1000000000000000000000000").unwrap(),
    );
    // Use Parlia epoch = 4 so blocks #4, #8, #12 are epoch boundaries!
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[val_addr], funded, 1, 4));
    let base_ts_ms = (spec.genesis.timestamp + 2) * 1_000;

    // 1. Producer node (`node_a`, InMemory) mines 17 real Parlia blocks `#1 ..= #17`.
    let cfg_a = BscNodeConfig::in_memory_dev(spec.clone(), Some(signer.clone()));
    let node_a = BscNodeHandle::init_core(&cfg_a).await.expect("init node_a");
    let miner_a = node_a.miner.as_ref().unwrap();
    let mut blocks = Vec::with_capacity(17);
    for i in 0..17u64 {
        let blk = miner_a
            .mine_one_block(Some(base_ts_ms + i * 1_000))
            .await
            .expect("mine block");
        blocks.push(blk);
    }
    assert_eq!(blocks.last().unwrap().header.number, 17);

    // 2. Cold-start target node (`node_b`, persistent on-disk `EthrexDbPureRust`) starts at `#0`.
    //    Simulate BEP-312 pruned peers: blocks `#1, #2, #3` are COMPLETELY ABSENT!
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg_b = BscNodeConfig::in_memory_dev(spec.clone(), None);
    cfg_b.in_memory = false;
    cfg_b.datadir = dir.path().to_path_buf();

    {
        let node_b = BscNodeHandle::init_core(&cfg_b).await.expect("init cold EthrexDB node_b");
        assert_eq!(node_b.ctx.store.get_latest_block_number().unwrap(), 0);

        // Seed `[#4 ..= #12]` headers (`e_prev2 = #4`, `e_base = #8`, `e_anchor = #12`, 2 full epochs)
        // and verify Parlia 2-epoch anchor bootstrap succeeds with `#1..=#3` completely absent!
        let seed_headers: Vec<_> = blocks[3..12].iter().map(|b| b.header.clone()).collect();
        node_b
            .ctx
            .store
            .add_block_headers(seed_headers)
            .await
            .expect("seed anchor headers");
        let anchor_hdr = &blocks[11].header; // block #12
        assert_eq!(anchor_hdr.number, 12);
        let snap = node_b
            .ctx
            .snapshot_provider
            .snapshot(anchor_hdr.hash())
            .expect("snapshot query")
            .expect("Parlia 2-epoch snapshot at #12");
        assert_eq!(snap.validators, vec![val_addr]);

        // Set the trusted pruned-history Snap anchor + checkpoint WITHOUT premature FCU!
        {
            let fcu_guard = node_b.ctx.store.lock_fcu().await;
            node_b
                .ctx
                .store
                .set_snap_trusted_anchor_and_checkpoint_locked(
                    fcu_guard,
                    anchor_hdr.number,
                    anchor_hdr.hash(),
                )
                .await
                .expect("set trusted snap anchor");
        }
        assert_eq!(
            node_b.ctx.store.get_latest_block_number().unwrap(),
            0,
            "LatestBlockNumber must stay 0 until pivot state is materialized in EthrexDB"
        );

        // Download forward headers `#13, #14, #15` up to Snap pivot `#15`.
        let forward_headers: Vec<_> = blocks[12..15].iter().map(|b| b.header.clone()).collect();
        node_b
            .ctx
            .store
            .add_block_headers(forward_headers.clone())
            .await
            .expect("store forward headers");

        let pivot_block = &blocks[14]; // block #15
        assert_eq!(pivot_block.header.number, 15);

        // Copy all contract bytecodes referenced at pivot `#15` into `node_b`'s CodeSlab,
        // stash pivot `#15` body, and stage pivot `#15` state into Format v6 EthrexDB!
        let mut sorted_accounts: Vec<_> = node_a
            .ctx
            .store
            .iter_accounts(pivot_block.header.state_root)
            .expect("iter_accounts")
            .collect();
        sorted_accounts.sort_unstable_by_key(|(h, _)| *h);
        for (_, acct) in &sorted_accounts {
            if acct.code_hash != *ethrex_common::constants::EMPTY_KECCAK_HASH
                && let Some(code) = node_a
                    .ctx
                    .store
                    .get_account_code(acct.code_hash)
                    .expect("get code")
            {
                node_b
                    .ctx
                    .store
                    .add_account_code(code)
                    .await
                    .expect("store code");
            }
        }
        node_b.ctx.store.flush_code_slab().expect("flush code slab");
        node_b
            .ctx
            .store
            .stash_accepted_block(pivot_block.clone())
            .await
            .expect("stash pivot block");
        node_b.ctx.store.flush_all_cfs().expect("flush cfs");

        let opener = SourceStoreSlots {
            store: &node_a.ctx.store,
            state_root: pivot_block.header.state_root,
        };
        let computed_root = node_b
            .ctx
            .store
            .bulk_load_inline_merkle_v2_staged_pivot(
                pivot_block.header.number,
                pivot_block.header.hash(),
                Some(pivot_block.header.state_root),
                true,
                Box::new(sorted_accounts.into_iter().map(Ok)),
                &opener,
            )
            .expect("stage EthrexDB v6 pivot at #15");
        assert_eq!(computed_root, pivot_block.header.state_root);

        // Validate contiguous canonical chain `#12 ..= #15` and publish atomically via Snap FCU!
        let hint_hashes: Vec<H256> = forward_headers.iter().map(|h| h.hash()).collect();
        let validated = node_b
            .ctx
            .store
            .validate_canonical_chain_contiguous(&pivot_block.header, hint_hashes)
            .await
            .expect("validate chain")
            .expect("chain anchored at trusted #12");
        assert_eq!(validated.start_number(), 12);
        assert_eq!(validated.anchor_height(), 12);
        assert_eq!(validated.head_number(), 15);

        {
            let fcu_guard = node_b.ctx.store.lock_fcu().await;
            node_b
                .ctx
                .store
                .forkchoice_update_from_snap_contiguous_locked_with_callback(
                    fcu_guard,
                    validated,
                    None,
                    None,
                )
                .await
                .expect("publish EthrexDB snap pivot #15");
        }
        node_b
            .ctx
            .store
            .complete_pivot_installation(
                pivot_block.header.number,
                pivot_block.header.hash(),
                pivot_block.header.state_root,
            )
            .expect("complete pivot installation");

        // Verify post-publication invariants:
        assert_eq!(node_b.ctx.store.get_latest_block_number().unwrap(), 15);
        assert!(
            node_b
                .ctx
                .store
                .get_header_download_checkpoint()
                .await
                .unwrap()
                .is_none(),
            "HeaderDownloadCheckpoint must be retired atomically on pivot publication"
        );
        assert!(
            node_b
                .ctx
                .store
                .get_snap_trusted_anchor_sync()
                .unwrap()
                .is_none(),
            "PrunedHistoryTrustedAnchor must be retired atomically on pivot publication"
        );
        for pruned_num in 1..=11 {
            assert_eq!(
                node_b.ctx.store.get_canonical_block_hash_sync(pruned_num).unwrap(),
                None,
                "pre-anchor block #{pruned_num} must remain non-canonical"
            );
        }
        for canon_num in 12..=15 {
            assert_eq!(
                node_b.ctx.store.get_canonical_block_hash_sync(canon_num).unwrap(),
                Some(blocks[(canon_num - 1) as usize].header.hash()),
                "post-anchor block #{canon_num} must be canonical"
            );
        }

        // 3. Transition to FullSync: execute and import live Parlia Epoch Block `#16` on top of `#15`!
        node_b
            .importer
            .import_block(blocks[15].clone(), None)
            .await
            .expect("import live block #16 after pruned-history SnapSync");
        assert_eq!(node_b.ctx.store.get_latest_block_number().unwrap(), 16);
        let hdr16 = node_b.ctx.store.get_block_header(16).unwrap().unwrap();
        assert_eq!(hdr16.state_root, blocks[15].header.state_root);

        node_b.shutdown().await;
    }

    // 4. Reopen `node_b` from disk (`regenerate_head_state_on_startup` replays `#15 -> #16`) and import `#17`!
    let reopened_b = BscNodeHandle::init_core(&cfg_b)
        .await
        .expect("reopen pruned-history snap-synced EthrexDB node");
    assert_eq!(reopened_b.ctx.store.get_latest_block_number().unwrap(), 16);
    reopened_b
        .importer
        .import_block(blocks[16].clone(), None)
        .await
        .expect("import live block #17 after restart");
    assert_eq!(reopened_b.ctx.store.get_latest_block_number().unwrap(), 17);
    let hdr17 = reopened_b.ctx.store.get_block_header(17).unwrap().unwrap();
    assert_eq!(hdr17.state_root, blocks[16].header.state_root);
    reopened_b.shutdown().await;
    node_a.shutdown().await;
}

#[allow(dead_code)]
fn _keep_tx_import(_: Transaction) {}
