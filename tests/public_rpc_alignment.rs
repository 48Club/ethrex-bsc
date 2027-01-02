use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use ethereum_types::{Address, U256};
use ethrex_bsc::{
    chainspec::BscChainSpec,
    node::{BscNodeConfig, BscNodeHandle, miner::MinerSigner},
};
use serde_json::{Value, json};

async fn start_public_node(diff_block: bool, identity: &str) -> (BscNodeHandle, String) {
    let signer = MinerSigner::dev_signer();
    let validator = signer.address();
    let mut funded = BTreeMap::new();
    funded.insert(
        validator,
        U256::from_dec_str("1000000000000000000000000").unwrap(),
    );
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[validator], funded, 1, 200));
    let mut cfg = BscNodeConfig::in_memory_dev(spec, None);
    cfg.ws_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    cfg.diff_block = diff_block;
    cfg.identity = identity.to_string();
    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let http_addr = node.http_local_addr.unwrap();
    let url = format!("http://{http_addr}");
    (node, url)
}

async fn rpc_call(client: &reqwest::Client, url: &str, method: &str, params: Value) -> Value {
    let resp = client
        .post(url)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json::<Value>().await.unwrap()
}

#[tokio::test]
async fn public_rpc_security_and_namespace_isolation() {
    let (node, url) = start_public_node(false, "pub-test").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Non-public namespaces must fail closed with -32601 even with CustomRpcHandler installed.
    for method in [
        "parlia_getSnapshot",
        "miner_start",
        "admin_nodeInfo",
        "debug_getRawBlock",
        "txpool_status",
        "engine_exchangeCapabilities",
    ] {
        let body = rpc_call(&client, &url, method, json!([])).await;
        assert_eq!(
            body["error"]["code"], -32601,
            "expected -32601 for {method}, got {body}"
        );
    }

    // Non-go-bsc upstream methods must be removed.
    for method in ["eth_callBundle", "eth_capabilities", "eth_getBlockAccessList"] {
        let body = rpc_call(&client, &url, method, json!([])).await;
        assert_eq!(
            body["error"]["code"], -32601,
            "expected -32601 for removed method {method}, got {body}"
        );
    }

    // Public pprof routes must be gone (404).
    for path in ["/debug/pprof/allocs", "/debug/pprof/allocs/flamegraph"] {
        let resp = client
            .get(format!("{url}{path}"))
            .header("host", "localhost")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "expected 404 for {path}");
    }

    // HTTP strict validation: GET / -> 200, PUT / -> 405, wrong Content-Type -> 415, bad Host -> 403.
    let get_ok = client
        .get(&url)
        .header("host", "localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(get_ok.status(), 200);

    let put_resp = client
        .put(&url)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 405);

    let ct_resp = client
        .post(&url)
        .header("host", "localhost")
        .header("content-type", "text/plain")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(ct_resp.status(), 415);

    let vhost_resp = client
        .post(&url)
        .header("host", "evil.example")
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"net_version","params":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(vhost_resp.status(), 403);

    node.shutdown().await;
}

#[tokio::test]
async fn diffblock_false_and_true_alignment() {
    let (node_off, url_off) = start_public_node(false, "").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let r1 = rpc_call(&client, &url_off, "eth_getDiffAccounts", json!(["0x0"])).await;
    assert_eq!(r1["error"]["code"], -32000);
    assert_eq!(
        r1["error"]["message"],
        "blockchain does not support get diff accounts"
    );

    let r2 = rpc_call(
        &client,
        &url_off,
        "eth_getDiffAccountsWithScope",
        json!(["0x0", []]),
    )
    .await;
    assert_eq!(r2["error"]["code"], -32000);
    assert_eq!(
        r2["error"]["message"],
        "blockchain not support get diff accounts"
    );
    node_off.shutdown().await;

    let (node_on, url_on) = start_public_node(true, "").await;
    let r3 = rpc_call(&client, &url_on, "eth_getDiffAccounts", json!(["0x0"])).await;
    assert_eq!(r3["result"], json!([]));

    let r4 = rpc_call(
        &client,
        &url_on,
        "eth_getDiffAccountsWithScope",
        json!(["0x0", []]),
    )
    .await;
    assert_eq!(r4["result"]["Number"], json!(0));
    assert_eq!(r4["result"]["Transactions"], json!([]));
    node_on.shutdown().await;
}

#[tokio::test]
async fn eth_net_web3_go_bsc_alignment() {
    let (node, url) = start_public_node(false, "48club").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // web3_clientVersion includes --identity and real rustc version; rejects extra params.
    let ver = rpc_call(&client, &url, "web3_clientVersion", json!([])).await;
    let ver_str = ver["result"].as_str().unwrap();
    assert!(
        ver_str.starts_with("ethrex-bsc/48club/"),
        "unexpected clientVersion: {ver_str}"
    );
    let ver_bad = rpc_call(&client, &url, "web3_clientVersion", json!(["extra"])).await;
    assert_eq!(ver_bad["error"]["code"], -32602);

    // web3_sha3 odd-length hex error.
    let sha_bad = rpc_call(&client, &url, "web3_sha3", json!(["0x123"])).await;
    assert_eq!(sha_bad["error"]["code"], -32602);
    assert_eq!(
        sha_bad["error"]["message"],
        "invalid argument 0: hex string of odd length"
    );

    // net_nodeInfo exposed under Net with protocols.bsc; 0-param enforced.
    let ni = rpc_call(&client, &url, "net_nodeInfo", json!([])).await;
    assert!(ni["result"]["protocols"]["bsc"].is_object(), "got {ni}");
    let ni_bad = rpc_call(&client, &url, "net_nodeInfo", json!([1])).await;
    assert_eq!(ni_bad["error"]["code"], -32602);

    // net_version / net_listening / net_peerCount 0-param checks.
    for m in ["net_version", "net_listening", "net_peerCount"] {
        let bad = rpc_call(&client, &url, m, json!([1])).await;
        assert_eq!(bad["error"]["code"], -32602, "expected -32602 for {m}");
    }

    // eth_coinbase / eth_etherbase return go-bsc error when unset.
    for m in ["eth_coinbase", "eth_etherbase"] {
        let cb = rpc_call(&client, &url, m, json!([])).await;
        assert_eq!(cb["error"]["code"], -32000);
        assert_eq!(
            cb["error"]["message"],
            "etherbase must be explicitly specified"
        );
    }

    // Standard empty/null/stub getters.
    assert_eq!(
        rpc_call(&client, &url, "eth_accounts", json!([])).await["result"],
        json!([])
    );
    assert_eq!(
        rpc_call(&client, &url, "eth_pendingTransactions", json!([])).await["result"],
        json!([])
    );
    assert_eq!(
        rpc_call(
            &client,
            &url,
            "eth_getUncleByBlockNumberAndIndex",
            json!(["0x0", "0x0"])
        )
        .await["result"],
        Value::Null
    );
    assert_eq!(
        rpc_call(&client, &url, "eth_getBlobSidecars", json!(["0x0"])).await["result"],
        Value::Null
    );
    let sign_err = rpc_call(
        &client,
        &url,
        "eth_sign",
        json!([format!("{:#x}", Address::zero()), "0x1234"]),
    )
    .await;
    assert_eq!(sign_err["error"]["code"], -32000);
    assert_eq!(sign_err["error"]["message"], "unknown account");

    // eth_getBlockMevInfo on genesis.
    let mev = rpc_call(&client, &url, "eth_getBlockMevInfo", json!(["0x0"])).await;
    assert_eq!(mev["result"]["blockNumber"], json!("0x0"));

    // eth_getFinalizedHeader out-of-range error.
    let fin_err = rpc_call(&client, &url, "eth_getFinalizedHeader", json!([999])).await;
    assert_eq!(fin_err["error"]["code"], -32000);

    // BSC filter lifecycle.
    for method in ["eth_newFinalizedHeaderFilter", "eth_newVotesFilter"] {
        let created = rpc_call(&client, &url, method, json!([])).await;
        let fid = created["result"].as_str().unwrap();
        let changes = rpc_call(&client, &url, "eth_getFilterChanges", json!([fid])).await;
        assert_eq!(changes["result"], json!([]));
        let removed = rpc_call(&client, &url, "eth_uninstallFilter", json!([fid])).await;
        assert_eq!(removed["result"], json!(true));
    }

    node.shutdown().await;
}

#[tokio::test]
async fn evm_timeout_and_log_query_limit_and_edge_cases() {
    let signer = MinerSigner::dev_signer();
    let validator = signer.address();
    let mut funded = BTreeMap::new();
    funded.insert(
        validator,
        U256::from_dec_str("1000000000000000000000000").unwrap(),
    );
    let spec = Arc::new(BscChainSpec::local_devnet(714, &[validator], funded, 1, 200));
    let mut cfg = BscNodeConfig::in_memory_dev(spec, None);
    cfg.rpc_evm_timeout = std::time::Duration::from_millis(10);
    cfg.rpc_gas_cap = 50_000_000;
    cfg.rpc_log_query_limit = 2;
    let mut node = BscNodeHandle::init_core(&cfg).await.unwrap();
    node.start_services(&cfg).await.unwrap();
    let url = format!("http://{}", node.http_local_addr.unwrap());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Infinite loop contract (JUMPDEST; PUSH1 0; JUMP) must abort with -32000 timeout error.
    let target = "0x000000000000000000000000000000000000beef";
    let res = rpc_call(
        &client,
        &url,
        "eth_call",
        json!([
            { "to": target, "data": "0x", "gas": "0x2faf080" },
            "latest",
            { target: { "code": "0x5b600056" } }
        ]),
    )
    .await;
    assert_eq!(res["error"]["code"], -32000, "got {res}");
    assert!(
        res["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("execution aborted (timeout ="),
        "unexpected timeout error: {res}"
    );

    // --rpc.logquerylimit=2 rejects 3 addresses.
    let log_err = rpc_call(
        &client,
        &url,
        "eth_getLogs",
        json!([{
            "fromBlock": "0x0",
            "toBlock": "0x0",
            "address": [
                "0x0000000000000000000000000000000000000001",
                "0x0000000000000000000000000000000000000002",
                "0x0000000000000000000000000000000000000003"
            ]
        }]),
    )
    .await;
    assert_eq!(log_err["error"]["code"], -32000, "got {log_err}");
    assert_eq!(
        log_err["error"]["message"],
        "exceed max addresses or topics per search position"
    );

    // Missing block returns null for eth_getTransactionsByBlockNumber and -32000 for receipts.
    assert_eq!(
        rpc_call(&client, &url, "eth_getTransactionsByBlockNumber", json!(["0x9999"]))
            .await["result"],
        Value::Null
    );
    let r_err = rpc_call(
        &client,
        &url,
        "eth_getTransactionReceiptsByBlockNumber",
        json!(["0x9999"]),
    )
    .await;
    assert_eq!(r_err["error"]["code"], -32000, "got {r_err}");
    assert_eq!(r_err["error"]["message"], "block 39321 receipts not found");

    // Parameter type checks return -32602.
    for (method, params) in [
        ("eth_getBlobSidecars", json!(["not-a-block"])),
        ("eth_getBlobSidecars", json!(["0x0", "not-a-bool"])),
        ("eth_getBlobSidecarByTxHash", json!(["0x1234"])),
        (
            "eth_getUncleByBlockHashAndIndex",
            json!(["0x1234", "0x0"]),
        ),
        (
            "eth_getUncleByBlockNumberAndIndex",
            json!(["0x0", "not-hex"]),
        ),
        ("eth_sign", json!(["not-an-addr", "0x1234"])),
        ("eth_getTransactionDataAndReceipt", json!(["0x1234"])),
    ] {
        let bad = rpc_call(&client, &url, method, params).await;
        assert_eq!(
            bad["error"]["code"], -32602,
            "expected -32602 for {method}, got {bad}"
        );
    }

    // Unknown tx hash for eth_getTransactionDataAndReceipt returns null.
    let zero_hash = format!("{:#x}", ethereum_types::H256::zero());
    assert_eq!(
        rpc_call(&client, &url, "eth_getTransactionDataAndReceipt", json!([zero_hash]))
            .await["result"],
        Value::Null
    );

    node.shutdown().await;
}

async fn ws_send_text(stream: &mut tokio::net::TcpStream, payload: &str) {
    use tokio::io::AsyncWriteExt;
    let bytes = payload.as_bytes();
    let mut frame = Vec::with_capacity(bytes.len() + 14);
    frame.push(0x81); // FIN + text
    let mask = [0x11u8, 0x22, 0x33, 0x44];
    if bytes.len() < 126 {
        frame.push(0x80 | bytes.len() as u8);
    } else if bytes.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in bytes.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn ws_recv_text(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0u8; 2];
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut hdr))
        .await
        .expect("timed out reading WS frame header")
        .unwrap();
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.unwrap();
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    String::from_utf8(payload).unwrap()
}

#[tokio::test]
async fn ws_origin_check_and_live_subscriptions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (node, _http_url) = start_public_node(false, "ws-test").await;
    let ws_addr = node.ws_local_addr.unwrap();

    // Foreign Origin must be rejected with 403.
    let mut bad_ws = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
    bad_ws
        .write_all(
            b"GET / HTTP/1.1\r\n\
              Host: localhost\r\n\
              Origin: http://evil.example\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let n = bad_ws.read(&mut buf).await.unwrap();
    let status = String::from_utf8_lossy(&buf[..n]);
    assert!(status.starts_with("HTTP/1.1 403"), "expected 403, got {status}");

    // Default localhost origin with port must succeed with 101.
    let mut ws = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
    ws.write_all(
        b"GET / HTTP/1.1\r\n\
          Host: localhost\r\n\
          Origin: http://localhost:3000\r\n\
          Upgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        let r = ws.read(&mut tmp).await.unwrap();
        assert_eq!(r, 1, "WS handshake closed early");
        resp_buf.push(tmp[0]);
    }
    let resp_hdr = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_hdr.starts_with("HTTP/1.1 101"),
        "expected 101, got {resp_hdr}"
    );

    // Subscribe to newHeads, newFinalizedHeaders, newVotes.
    for (id, sub) in [
        (1, "newHeads"),
        (2, "newFinalizedHeaders"),
        (3, "newVotes"),
    ] {
        ws_send_text(
            &mut ws,
            &json!({"jsonrpc": "2.0", "id": id, "method": "eth_subscribe", "params": [sub]})
                .to_string(),
        )
        .await;
        let reply: Value = serde_json::from_str(&ws_recv_text(&mut ws).await).unwrap();
        let sub_id = reply["result"].as_str().expect("subscription id string");
        assert!(sub_id.starts_with("0x"), "bad sub id: {sub_id}");
        if sub_id != "0x0" {
            assert!(
                !sub_id.starts_with("0x0"),
                "subscription id must strip leading zeros (go-bsc encodeID): {sub_id}"
            );
        }
    }

    // Over 200 hashes on transactionReceipts must return -32000 exact go-bsc error.
    let too_many: Vec<String> = (0..201)
        .map(|i| format!("{:#x}", ethereum_types::H256::from_low_u64_be(i)))
        .collect();
    ws_send_text(
        &mut ws,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "eth_subscribe",
            "params": ["transactionReceipts", {"transactionHashes": too_many}]
        })
        .to_string(),
    )
    .await;
    let err_reply: Value = serde_json::from_str(&ws_recv_text(&mut ws).await).unwrap();
    assert_eq!(err_reply["error"]["code"], -32000, "got {err_reply}");
    assert_eq!(
        err_reply["error"]["message"],
        "exceed max number of transaction hashes allowed per transactionReceipts subscription"
    );

    // Non-go-bsc quoteRoute / quotePools subscriptions must be rejected.
    for sub in ["quoteRoute", "quotePools"] {
        ws_send_text(
            &mut ws,
            &json!({"jsonrpc": "2.0", "id": 5, "method": "eth_subscribe", "params": [sub]})
                .to_string(),
        )
        .await;
        let bad: Value = serde_json::from_str(&ws_recv_text(&mut ws).await).unwrap();
        assert!(bad["error"].is_object(), "expected error for {sub}, got {bad}");
    }

    // Push a vote envelope and verify live newVotes notification matches go-bsc JSON shape.
    let vote = ethrex_bsc::consensus::parlia::VoteEnvelope {
        vote_address: ethrex_bsc::consensus::parlia::VoteAddress([0xabu8; 48]),
        signature: ethrex_bsc::consensus::parlia::VoteSignature([0xcdu8; 96]),
        data: ethrex_bsc::consensus::parlia::VoteData {
            source_number: 1,
            source_hash: ethereum_types::H256::repeat_byte(0x01),
            target_number: 2,
            target_hash: ethereum_types::H256::repeat_byte(0x02),
        },
    };
    node.ctx.vote_pool.insert_verified(vote, 2);
    let notif: Value = serde_json::from_str(&ws_recv_text(&mut ws).await).unwrap();
    assert_eq!(notif["method"], "eth_subscription", "got {notif}");
    let v_json = &notif["params"]["result"];
    assert_eq!(v_json["VoteAddress"].as_array().unwrap().len(), 48);
    assert_eq!(v_json["Signature"].as_array().unwrap().len(), 96);
    assert_eq!(v_json["Data"]["SourceNumber"], 1);
    assert_eq!(v_json["Data"]["TargetNumber"], 2);

    node.shutdown().await;
}
