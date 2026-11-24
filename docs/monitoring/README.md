# Monitoring with Prometheus + Grafana

Every node serves `GET /metrics` (Prometheus text format) on its RPC port – public chain data only,
same as `getChainInfo`. Same protections as the RPC: Host check (`RJ_CHAIN_HOSTS`), rate limit.
`RJ_METRICS=0` turns it off.

| Metric | Meaning |
|---|---|
| `rj_block_height`, `rj_finalized_height`, `rj_justified_height`, `rj_finality_lag_blocks` | chain and finality progress |
| `rj_head_age_seconds` | age of the newest block (blocks are only produced when transactions wait) |
| `rj_finality_evidence` | stored conflicting votes (should stay 0) |
| `rj_peers`, `rj_mempool_transactions`, `rj_mempool_records` | node health |
| `rj_validators`, `rj_validator_weight_total`, `rj_validator_weight{validator}`, `rj_validator_recent_blocks{validator}`, `rj_validator_last_block{validator}`, `rj_is_validator` | validator set |
| `rj_total_supply_rjc`, `rj_accounts`, `rj_transactions`, `rj_tokens`, `rj_pools`, `rj_multisig_wallets` | chain content |
| `rj_rpc_requests_total`, `rj_rpc_rate_limited_total` | RPC load / floods |
| `rj_build_info{version,chain_id,consensus}` | version |

Files: `prometheus.yml` (scrape config), `rj-alerts.yml` (alert rules: node down, finality stalled,
nodes diverge, no peers, slashing evidence, supply change, mempool, floods),
`grafana-dashboard.json` (import in Grafana → Dashboards → Import).

```bash
docker run -d --name rj-prom --network host -v $PWD/docs/monitoring:/etc/prometheus prom/prometheus
docker run -d --name rj-grafana --network host grafana/grafana   # http://127.0.0.1:3000
```
rj-watch stays the main alarm system (it also checks forks, supply and signatures); Prometheus and
Grafana add history and charts.
