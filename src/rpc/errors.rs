//! Error codes of the RPC (HTTP JSON-RPC and WebSocket use the same ones).
//!
//! | code   | name             | meaning                                                            |
//! |--------|------------------|--------------------------------------------------------------------|
//! | -32700 | PARSE_ERROR      | body is not valid JSON                                             |
//! | -32600 | INVALID_REQUEST  | JSON, but not a JSON-RPC request (no `method`, empty batch, …)     |
//! | -32601 | METHOD_NOT_FOUND | unknown method                                                     |
//! | -32602 | INVALID_PARAMS   | a parameter is missing or has the wrong form                       |
//! | -32603 | INTERNAL         | the node failed (bug, task crashed)                                |
//! | -32001 | NOT_FOUND        | the block, transaction, record, proposal … does not exist          |
//! | -32002 | REJECTED         | a transaction, record or block was refused; see `data.reason`      |
//! | -32003 | FAUCET_COOLDOWN  | the faucet already paid this IP or address; `data.retryAfter` (s)  |
//! | -32004 | UNAVAILABLE      | the feature is off on this node or network (faucet, state roots …) |
//! | -32005 | RATE_LIMITED     | too many requests from this IP                                     |
//! | -32006 | LIMIT_EXCEEDED   | too many subscriptions / batch entries / connections               |
//!
//! `message` stays a readable English sentence for people; programs should use `code` and, for
//! REJECTED, `data.reason` – a stable short name (see [`reason`]).
use serde_json::{json, Value};

pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL: i32 = -32603;
pub const NOT_FOUND: i32 = -32001;
pub const REJECTED: i32 = -32002;
pub const FAUCET_COOLDOWN: i32 = -32003;
pub const UNAVAILABLE: i32 = -32004;
pub const RATE_LIMITED: i32 = -32005;
pub const LIMIT_EXCEEDED: i32 = -32006;

/// Stable short name for why a transaction, record or block was refused.
/// The node's messages are sentences; this maps them to names wallets can switch on.
pub fn reason(msg: &str) -> &'static str {
    let m = msg.to_ascii_lowercase();
    let has = |s: &str| m.contains(s);
    if has("insufficient") {
        "insufficient_balance"
    } else if has("fee too low") || has("costs a fee") {
        "fee_too_low"
    } else if has("nonce already in use") {
        "nonce_pending"
    } else if has("nonce") {
        "bad_nonce"
    } else if has("too many pending") {
        "too_many_pending"
    } else if has("already known") {
        "duplicate"
    } else if has("mempool full") {
        "mempool_full"
    } else if has("signature") || has("does not match public key") {
        "bad_signature"
    } else if has("wrong chain") {
        "wrong_chain"
    } else if has("unknown token") {
        "unknown_token"
    } else if has("already taken") {
        "token_exists"
    } else if has("amount") || has("fee too large") || has("send to self") {
        "bad_amount"
    } else if has("not allowed") || has("not authorized") || has("not an owner") {
        "not_allowed"
    } else if has("timestamp") || has("too far") {
        "bad_time"
    } else if has("invalid block") || has("state root") || has("fork") {
        "bad_block"
    } else if has("not active") || has("activation") {
        "not_active"
    } else {
        "invalid"
    }
}

/// `data` for a REJECTED error
pub fn rejected_data(msg: &str) -> Value {
    json!({ "reason": reason(msg) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_for_node_messages() {
        for (m, r) in [
            ("Invalid transaction: Insufficient balance (including your pending transactions)", "insufficient_balance"),
            ("Invalid transaction: Insufficient TEST balance", "insufficient_balance"),
            ("Invalid transaction: Fee too low – at least 0.0001 RJC for 2500 bytes", "fee_too_low"),
            ("Invalid transaction: Nonce already used", "bad_nonce"),
            ("Invalid transaction: Nonce already in use (another transaction is pending) – please send again", "nonce_pending"),
            ("Invalid transaction: Transaction already known", "duplicate"),
            ("Invalid transaction: Invalid signature", "bad_signature"),
            ("Invalid transaction: Wrong chain: a (this node: b)", "wrong_chain"),
            ("Invalid transaction: Token symbol X is already taken", "token_exists"),
            ("Invalid transaction: Amount must be > 0", "bad_amount"),
            ("Invalid record: Mempool full", "mempool_full"),
            ("something else", "invalid"),
        ] {
            assert_eq!(reason(m), r, "{}", m);
        }
    }
}
