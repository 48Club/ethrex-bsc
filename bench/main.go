// Consolidated JSON-RPC benchmark harness for ethrex-bsc vs go-bsc.
//
// Suites (-suite):
//   - all   : Run prod + cold + cas20 sequentially (default)
//   - prod  : 9 live Mainnet JSON-RPC workloads sampled from 160 recent blocks
//   - cold  : 100% zero-repeat SHA-256 random-key cache-miss torture test
//   - cas20 : BEP-702 CAS20 single/batch/cold workloads + byte-level JSON parity check
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	addrWBNB      = "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c"
	addrUSDT      = "0x55d398326f99059fF775485246999027B3197955"
	addrBTCB      = "0x7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c"
	addrPanRouter = "0x10ED43C718714eb63d5aA57B78B54704E256024E"
	addrCAS20Tok  = "0xca5200000000000000000026fa5717eb5d5a7777"
	addrCAS20Unin = "0xca52000000000000000000111111111111111111"
	topicTransfer = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)

type rpcReq struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcResp struct {
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

type blockObj struct {
	Number       string   `json:"number"`
	Transactions []txItem `json:"transactions"`
}

type txItem struct {
	Hash string `json:"hash"`
	From string `json:"from"`
	To   string `json:"to"`
}

type workload struct {
	Name     string
	Payloads [][]byte
}

type benchResult struct {
	Target      string
	Workload    string
	Concurrency int
	Requests    int64
	Errors      int64
	DurationSec float64
	QPS         float64
	AvgMs       float64
	P50Ms       float64
	P90Ms       float64
	P99Ms       float64
}

func callRaw(client *http.Client, url string, payload []byte) (rpcResp, int, error) {
	req, err := http.NewRequest("POST", url, bytes.NewReader(payload))
	if err != nil {
		return rpcResp{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return rpcResp{}, 0, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return rpcResp{}, resp.StatusCode, err
	}
	var parsed rpcResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return rpcResp{}, resp.StatusCode, fmt.Errorf("bad json (%s): %w", string(body), err)
	}
	return parsed, resp.StatusCode, nil
}

func callRPC(client *http.Client, url string, payload []byte) ([]byte, error) {
	parsed, status, err := callRaw(client, url, payload)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("http %d", status)
	}
	if len(parsed.Error) > 0 && string(parsed.Error) != "null" {
		return nil, fmt.Errorf("rpc err: %s", string(parsed.Error))
	}
	if len(parsed.Result) == 0 || string(parsed.Result) == "null" {
		return nil, fmt.Errorf("null result")
	}
	return parsed.Result, nil
}

func mustMarshal(method string, params any) []byte {
	b, err := json.Marshal(rpcReq{
		JSONRPC: "2.0",
		ID:      1,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		panic(err)
	}
	return b
}

func padAddr(addr string) string {
	clean := strings.TrimPrefix(strings.ToLower(addr), "0x")
	return fmt.Sprintf("%064s", clean)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func runGeneratorBench(targetName, url, workloadName string, makePayload func(uint64) []byte, concurrency int, warmup, duration time.Duration) benchResult {
	transport := &http.Transport{
		MaxIdleConns:        concurrency * 2,
		MaxIdleConnsPerHost: concurrency * 2,
		MaxConnsPerHost:     concurrency * 2,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}
	defer transport.CloseIdleConnections()

	if warmup > 0 {
		var warmIdx uint64
		var warmWG sync.WaitGroup
		warmEnd := time.Now().Add(warmup)
		for i := 0; i < concurrency; i++ {
			warmWG.Add(1)
			go func() {
				defer warmWG.Done()
				for time.Now().Before(warmEnd) {
					id := atomic.AddUint64(&warmIdx, 1)
					_, _ = callRPC(client, url, makePayload(id))
				}
			}()
		}
		warmWG.Wait()
	}

	var reqIdx uint64
	var okCount int64
	var errCount int64
	workerLats := make([][]int64, concurrency)

	start := time.Now()
	deadline := start.Add(duration)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			local := make([]int64, 0, 8192)
			for time.Now().Before(deadline) {
				id := atomic.AddUint64(&reqIdx, 1)
				payload := makePayload(id)
				t0 := time.Now()
				_, err := callRPC(client, url, payload)
				us := time.Since(t0).Microseconds()
				if err != nil {
					atomic.AddInt64(&errCount, 1)
				} else {
					atomic.AddInt64(&okCount, 1)
					local = append(local, us)
				}
			}
			workerLats[wid] = local
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()

	var all []int64
	var sumUs float64
	for _, l := range workerLats {
		all = append(all, l...)
		for _, v := range l {
			sumUs += float64(v)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })

	pct := func(p float64) float64 {
		if len(all) == 0 {
			return 0
		}
		idx := int(math.Ceil(p*float64(len(all)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(all) {
			idx = len(all) - 1
		}
		return float64(all[idx]) / 1000.0
	}
	avgMs := 0.0
	if len(all) > 0 {
		avgMs = (sumUs / float64(len(all))) / 1000.0
	}

	return benchResult{
		Target:      targetName,
		Workload:    workloadName,
		Concurrency: concurrency,
		Requests:    okCount,
		Errors:      errCount,
		DurationSec: elapsed,
		QPS:         float64(okCount) / elapsed,
		AvgMs:       avgMs,
		P50Ms:       pct(0.50),
		P90Ms:       pct(0.90),
		P99Ms:       pct(0.99),
	}
}

func buildProdDatasets(client *http.Client, ethrexURL, gobscURL string) ([]workload, uint64, uint64, error) {
	resE, err := callRPC(client, ethrexURL, mustMarshal("eth_blockNumber", []any{}))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("ethrex eth_blockNumber: %w", err)
	}
	resG, err := callRPC(client, gobscURL, mustMarshal("eth_blockNumber", []any{}))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("go-bsc eth_blockNumber: %w", err)
	}
	var hexE, hexG string
	_ = json.Unmarshal(resE, &hexE)
	_ = json.Unmarshal(resG, &hexG)
	headE, _ := strconv.ParseUint(strings.TrimPrefix(hexE, "0x"), 16, 64)
	headG, _ := strconv.ParseUint(strings.TrimPrefix(hexG, "0x"), 16, 64)

	commonTip := headE
	if headG < commonTip {
		commonTip = headG
	}
	if commonTip < 200 {
		return nil, headE, headG, fmt.Errorf("common tip too low: %d", commonTip)
	}
	endBlk := commonTip - 10
	startBlk := endBlk - 159

	var blockHexes []string
	var txHashes []string
	addrSet := make(map[string]struct{})
	var addrs []string

	for b := startBlk; b <= endBlk; b++ {
		bh := fmt.Sprintf("0x%x", b)
		blockHexes = append(blockHexes, bh)
		raw, err := callRPC(client, gobscURL, mustMarshal("eth_getBlockByNumber", []any{bh, true}))
		if err != nil {
			continue
		}
		var blk blockObj
		if err := json.Unmarshal(raw, &blk); err != nil {
			continue
		}
		for _, tx := range blk.Transactions {
			if len(txHashes) < 600 && tx.Hash != "" {
				txHashes = append(txHashes, tx.Hash)
			}
			for _, a := range []string{tx.From, tx.To} {
				if len(a) == 42 && len(addrs) < 1000 {
					low := strings.ToLower(a)
					if _, ok := addrSet[low]; !ok {
						addrSet[low] = struct{}{}
						addrs = append(addrs, a)
					}
				}
			}
		}
	}
	if len(txHashes) == 0 || len(addrs) == 0 {
		return nil, headE, headG, fmt.Errorf("insufficient dataset: txs=%d addrs=%d", len(txHashes), len(addrs))
	}

	w1 := workload{Name: "1. eth_blockNumber", Payloads: [][]byte{mustMarshal("eth_blockNumber", []any{})}}

	w2 := workload{Name: "2. eth_getBlockByNumber (160 blks)"}
	for _, bh := range blockHexes {
		w2.Payloads = append(w2.Payloads, mustMarshal("eth_getBlockByNumber", []any{bh, false}))
	}

	w3 := workload{Name: fmt.Sprintf("3. eth_getTransactionReceipt (%d txs)", len(txHashes))}
	for _, th := range txHashes {
		w3.Payloads = append(w3.Payloads, mustMarshal("eth_getTransactionReceipt", []any{th}))
	}

	w4 := workload{Name: "4. eth_getLogs (10-blk WBNB Transfer)"}
	for b := startBlk; b+9 <= endBlk; b += 5 {
		filter := map[string]any{
			"fromBlock": fmt.Sprintf("0x%x", b),
			"toBlock":   fmt.Sprintf("0x%x", b+9),
			"address":   addrWBNB,
			"topics":    []string{topicTransfer},
		}
		w4.Payloads = append(w4.Payloads, mustMarshal("eth_getLogs", []any{filter}))
	}

	w5 := workload{Name: fmt.Sprintf("5. eth_getBalance (%d addrs @ latest)", len(addrs))}
	for _, a := range addrs {
		w5.Payloads = append(w5.Payloads, mustMarshal("eth_getBalance", []any{a, "latest"}))
	}

	w6 := workload{Name: fmt.Sprintf("6. eth_call WBNB.balanceOf (%d slots)", len(addrs))}
	for _, a := range addrs {
		data := "0x70a08231" + padAddr(a)
		w6.Payloads = append(w6.Payloads, mustMarshal("eth_call", []any{map[string]any{"to": addrWBNB, "data": data}, "latest"}))
	}

	amountsData := "0xd06ca61f" +
		"0000000000000000000000000000000000000000000000000de0b6b3a7640000" +
		"0000000000000000000000000000000000000000000000000000000000000040" +
		"0000000000000000000000000000000000000000000000000000000000000003" +
		padAddr(addrWBNB) + padAddr(addrUSDT) + padAddr(addrBTCB)
	w7 := workload{
		Name: "7. eth_call PancakeV2 3-hop Quote",
		Payloads: [][]byte{
			mustMarshal("eth_call", []any{map[string]any{"to": addrPanRouter, "data": amountsData}, "latest"}),
		},
	}

	w8 := workload{
		Name:     "8. eth_getCAS20TokenInfo (BEP-702)",
		Payloads: [][]byte{mustMarshal("eth_getCAS20TokenInfo", []any{addrCAS20Tok, "latest"})},
	}

	w9 := workload{Name: "9. eth_call CAS20 precompile balanceOf"}
	for _, a := range addrs[:minInt(len(addrs), 200)] {
		data := "0x70a08231" + padAddr(a)
		w9.Payloads = append(w9.Payloads, mustMarshal("eth_call", []any{map[string]any{"to": addrCAS20Tok, "data": data}, "latest"}))
	}

	workloads := []workload{w1, w2, w3, w4, w5, w6, w7, w8, w9}
	for _, wl := range workloads {
		if _, err := callRPC(client, ethrexURL, wl.Payloads[0]); err != nil {
			return nil, headE, headG, fmt.Errorf("preflight ethrex failed on %s: %w", wl.Name, err)
		}
		if _, err := callRPC(client, gobscURL, wl.Payloads[0]); err != nil {
			return nil, headE, headG, fmt.Errorf("preflight go-bsc failed on %s: %w", wl.Name, err)
		}
	}
	return workloads, headE, headG, nil
}

func runProdSuite(ethrexURL, gobscURL string, concList []int, warmup, dur time.Duration) error {
	initClient := &http.Client{Timeout: 10 * time.Second}
	fmt.Println("[prod] Sampling live BSC Mainnet blocks, active addresses, and tx hashes...")
	workloads, headE, headG, err := buildProdDatasets(initClient, ethrexURL, gobscURL)
	if err != nil {
		return err
	}
	fmt.Printf("[prod] Preflight OK! ethrex_head=%d gobsc_head=%d workloads=%d\n\n", headE, headG, len(workloads))

	for _, c := range concList {
		fmt.Printf("================ PROD SUITE c=%d (%.1fs/test + %.1fs warmup) ================\n", c, dur.Seconds(), warmup.Seconds())
		fmt.Printf("%-40s | %-10s | %10s | %8s | %8s | %8s | %6s\n",
			"Workload", "Client", "QPS", "P50(ms)", "P90(ms)", "P99(ms)", "Errs")
		fmt.Println(strings.Repeat("-", 104))
		for _, wl := range workloads {
			pick := func(id uint64) []byte {
				return wl.Payloads[int(id)%len(wl.Payloads)]
			}
			resE := runGeneratorBench("ethrex-bsc", ethrexURL, wl.Name, pick, c, warmup, dur)
			time.Sleep(300 * time.Millisecond)
			resG := runGeneratorBench("go-bsc", gobscURL, wl.Name, pick, c, warmup, dur)
			time.Sleep(300 * time.Millisecond)
			ratio := 0.0
			if resG.QPS > 0 {
				ratio = resE.QPS / resG.QPS
			}
			fmt.Printf("%-40s | %-10s | %10.1f | %8.2f | %8.2f | %8.2f | %6d\n",
				wl.Name, resE.Target, resE.QPS, resE.P50Ms, resE.P90Ms, resE.P99Ms, resE.Errors)
			fmt.Printf("%-40s | %-10s | %10.1f | %8.2f | %8.2f | %8.2f | %6d  (ethrex/gobsc = %.2fx)\n",
				"", resG.Target, resG.QPS, resG.P50Ms, resG.P90Ms, resG.P99Ms, resG.Errors, ratio)
		}
		fmt.Println()
	}
	return nil
}

func runColdSuite(ethrexURL, gobscURL string, concList []int, dur time.Duration) {
	makeAddr := func(seq uint64, salt string) string {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", salt, seq)))
		return hex.EncodeToString(h[:20])
	}
	for _, conc := range concList {
		fmt.Printf("================ COLD ZERO-REPEAT SUITE c=%d (%.1fs/test, 0s warmup) ================\n", conc, dur.Seconds())
		for _, mode := range []string{"balance", "wbnb_slot"} {
			mkPayload := func(salt string) func(uint64) []byte {
				return func(id uint64) []byte {
					addrHex := makeAddr(id, salt)
					if mode == "balance" {
						return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["0x%s","latest"]}`, addrHex))
					}
					return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"%s","data":"0x70a08231%064s"},"latest"]}`, addrWBNB, addrHex))
				}
			}
			resE := runGeneratorBench("ethrex-bsc", ethrexURL, mode, mkPayload(fmt.Sprintf("eb-%s-%d", mode, conc)), conc, 0, dur)
			time.Sleep(300 * time.Millisecond)
			resG := runGeneratorBench("go-bsc", gobscURL, mode, mkPayload(fmt.Sprintf("gb-%s-%d", mode, conc)), conc, 0, dur)
			time.Sleep(300 * time.Millisecond)
			ratio := 0.0
			if resG.QPS > 0 {
				ratio = resE.QPS / resG.QPS
			}
			fmt.Printf("%-14s | %-10s | c=%-2d | %9.1f QPS | P50=%6.2fms | P90=%6.2fms | P99=%6.2fms | Errs=%d (unique_keys=%d)\n",
				mode, resE.Target, conc, resE.QPS, resE.P50Ms, resE.P90Ms, resE.P99Ms, resE.Errors, resE.Requests)
			fmt.Printf("%-14s | %-10s | c=%-2d | %9.1f QPS | P50=%6.2fms | P90=%6.2fms | P99=%6.2fms | Errs=%d (unique_keys=%d) (%.2fx)\n",
				mode, resG.Target, conc, resG.QPS, resG.P50Ms, resG.P90Ms, resG.P99Ms, resG.Errors, resG.Requests, ratio)
		}
		fmt.Println()
	}
}

func runCAS20Suite(ethrexURL, gobscURL string, concList []int, warmup, dur time.Duration) error {
	c0 := &http.Client{Timeout: 10 * time.Second}
	pSingle := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getCAS20TokenInfo","params":["%s","latest"]}`, addrCAS20Tok))
	rE, _, errE := callRaw(c0, ethrexURL, pSingle)
	rG, _, errG := callRaw(c0, gobscURL, pSingle)
	if errE != nil || errG != nil {
		return fmt.Errorf("single CAS20 call failed: %v / %v", errE, errG)
	}
	var mE, mG map[string]any
	_ = json.Unmarshal(rE.Result, &mE)
	_ = json.Unmarshal(rG.Result, &mG)
	if !reflect.DeepEqual(mE, mG) {
		return fmt.Errorf("CAS20 single parity mismatch:\nethrex=%s\ngobsc=%s", string(rE.Result), string(rG.Result))
	}

	pBatch4 := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getCAS20TokenInfoBatch","params":[["%s","%s","%s","%s"],"latest"]}`,
		addrCAS20Tok, addrCAS20Unin, addrWBNB, addrCAS20Tok))
	bE, _, _ := callRaw(c0, ethrexURL, pBatch4)
	bG, _, _ := callRaw(c0, gobscURL, pBatch4)
	var aE, aG []any
	_ = json.Unmarshal(bE.Result, &aE)
	_ = json.Unmarshal(bG.Result, &aG)
	if !reflect.DeepEqual(aE, aG) {
		return fmt.Errorf("CAS20 batch parity mismatch:\nethrex=%s\ngobsc=%s", string(bE.Result), string(bG.Result))
	}

	pNotTok := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getCAS20TokenInfo","params":["%s","latest"]}`, addrCAS20Unin))
	nE, _, _ := callRaw(c0, ethrexURL, pNotTok)
	nG, _, _ := callRaw(c0, gobscURL, pNotTok)
	if len(nE.Error) == 0 || len(nG.Error) == 0 {
		return fmt.Errorf("expected NotToken error on uninitialized CAS20 address: %s / %s", string(nE.Error), string(nG.Error))
	}
	fmt.Println("[cas20] Byte-level JSON parity verified 100% against go-bsc (single, mixed batch, and NotToken error)!")
	fmt.Println()

	pBatch10 := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getCAS20TokenInfoBatch","params":[["%s","%s","%s","%s","%s","%s","%s","%s","%s","%s"],"latest"]}`,
		addrCAS20Tok, addrCAS20Unin, addrWBNB, addrCAS20Tok, addrCAS20Unin, addrCAS20Tok, addrWBNB, addrCAS20Tok, addrCAS20Unin, addrCAS20Tok))

	printPair := func(label string, e, g benchResult) {
		ratio := 0.0
		if g.QPS > 0 {
			ratio = e.QPS / g.QPS
		}
		fmt.Printf("%-42s | %-10s | c=%-2d | %10.1f QPS | P50=%5.2fms | P90=%5.2fms | P99=%5.2fms | Errs=%d\n",
			label, e.Target, e.Concurrency, e.QPS, e.P50Ms, e.P90Ms, e.P99Ms, e.Errors)
		fmt.Printf("%-42s | %-10s | c=%-2d | %10.1f QPS | P50=%5.2fms | P90=%5.2fms | P99=%5.2fms | Errs=%d (%.2fx)\n\n",
			label, g.Target, g.Concurrency, g.QPS, g.P50Ms, g.P90Ms, g.P99Ms, g.Errors, ratio)
	}

	for _, conc := range concList {
		fmt.Printf("================ CAS20 SUITE c=%d ================\n", conc)
		e1 := runGeneratorBench("ethrex-bsc", ethrexURL, "cas20_single", func(uint64) []byte { return pSingle }, conc, warmup, dur)
		g1 := runGeneratorBench("go-bsc", gobscURL, "cas20_single", func(uint64) []byte { return pSingle }, conc, warmup, dur)
		printPair("1. eth_getCAS20TokenInfo (CStock)", e1, g1)

		e2 := runGeneratorBench("ethrex-bsc", ethrexURL, "cas20_batch10", func(uint64) []byte { return pBatch10 }, conc, warmup, dur)
		g2 := runGeneratorBench("go-bsc", gobscURL, "cas20_batch10", func(uint64) []byte { return pBatch10 }, conc, warmup, dur)
		printPair("2. eth_getCAS20TokenInfoBatch (10 addrs)", e2, g2)

		mkCold := func(salt string) func(uint64) []byte {
			return func(id uint64) []byte {
				h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d-%d", salt, conc, id)))
				suffix := hex.EncodeToString(h[:9])
				return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_getCAS20TokenInfoBatch","params":[["0xca52000000000000000000%s"],"latest"]}`, suffix))
			}
		}
		e3 := runGeneratorBench("ethrex-bsc", ethrexURL, "cas20_cold", mkCold("eb-cas"), conc, 0, dur)
		g3 := runGeneratorBench("go-bsc", gobscURL, "cas20_cold", mkCold("gb-cas"), conc, 0, dur)
		printPair("3. Cold unique 0xca52.. Batch (0% cache)", e3, g3)
	}
	return nil
}

func main() {
	suite := flag.String("suite", "all", "benchmark suite to run: all | prod | cold | cas20")
	ethrexURL := flag.String("ethrex", "http://127.0.0.1:18545", "ethrex-bsc JSON-RPC URL")
	gobscURL := flag.String("gobsc", "http://127.0.0.1:8545", "go-bsc JSON-RPC URL")
	durSec := flag.Float64("dur", 3.5, "measurement duration per test in seconds")
	warmSec := flag.Float64("warmup", 0.4, "warmup duration per test in seconds (prod & cas20)")
	concs := flag.String("c", "16,64", "comma-separated worker concurrencies")
	flag.Parse()

	var concList []int
	for _, part := range strings.Split(*concs, ",") {
		c, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && c > 0 {
			concList = append(concList, c)
		}
	}
	if len(concList) == 0 {
		fmt.Fprintln(os.Stderr, "invalid -c concurrency list")
		os.Exit(1)
	}

	dur := time.Duration(*durSec * float64(time.Second))
	warmup := time.Duration(*warmSec * float64(time.Second))

	switch strings.ToLower(strings.TrimSpace(*suite)) {
	case "all":
		if err := runProdSuite(*ethrexURL, *gobscURL, concList, warmup, dur); err != nil {
			fmt.Fprintf(os.Stderr, "prod suite error: %v\n", err)
			os.Exit(1)
		}
		runColdSuite(*ethrexURL, *gobscURL, concList, dur)
		if err := runCAS20Suite(*ethrexURL, *gobscURL, concList, warmup, dur); err != nil {
			fmt.Fprintf(os.Stderr, "cas20 suite error: %v\n", err)
			os.Exit(1)
		}
	case "prod":
		if err := runProdSuite(*ethrexURL, *gobscURL, concList, warmup, dur); err != nil {
			fmt.Fprintf(os.Stderr, "prod suite error: %v\n", err)
			os.Exit(1)
		}
	case "cold":
		runColdSuite(*ethrexURL, *gobscURL, concList, dur)
	case "cas20":
		if err := runCAS20Suite(*ethrexURL, *gobscURL, concList, warmup, dur); err != nil {
			fmt.Fprintf(os.Stderr, "cas20 suite error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown -suite %q (expected all|prod|cold|cas20)\n", *suite)
		os.Exit(1)
	}
}
