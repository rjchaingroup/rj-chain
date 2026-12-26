//! Read-only JSON-RPC client example.
//!
//! Start a node first, then run:
//!
//! ```text
//! cargo run --example rpc_client
//! cargo run --example rpc_client -- <address>
//! ```
//!
//! The endpoint defaults to `http://127.0.0.1:8545/rpc` and can be overridden
//! with the `RPC_URL` environment variable. Only read methods are called:
//! `getChainInfo`, `getLatestBlock` and, when an address is given,
//! `getBalance`. No keys are needed and nothing is submitted to the chain.
//!
//! This uses only the standard library plus `serde_json`, which is already a
//! dependency of this crate, so the example needs no extra crates.

use std::env;
use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::{json, Value};

fn main() {
    if let Err(error) = run() {
        eprintln!("rpc_client: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let url = env::var("RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8545/rpc".to_string());
    let address = env::args().nth(1);

    let info = call(&url, 1, "getChainInfo", json!({}))?;
    println!("Chain info:\n{}", serde_json::to_string_pretty(&info)?);

    let latest = call(&url, 2, "getLatestBlock", json!({}))?;
    println!("Latest block:\n{}", serde_json::to_string_pretty(&latest)?);

    match address {
        Some(address) => {
            let balance = call(&url, 3, "getBalance", json!({ "address": address }))?;
            println!("Balance:\n{}", serde_json::to_string_pretty(&balance)?);
        }
        None => println!("Pass an address as the first argument to also call getBalance."),
    }

    Ok(())
}

/// Sends one JSON-RPC request and returns its `result` value.
fn call(url: &str, id: u64, method: &str, params: Value) -> Result<Value, Box<dyn Error>> {
    let (host_port, path) = parse_url(url)?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();

    let mut stream = TcpStream::connect(&host_port)
        .map_err(|error| format!("could not connect to {host_port}: {error}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (_, payload) = response
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response from the RPC server")?;

    let value: Value = serde_json::from_str(payload.trim())
        .map_err(|error| format!("could not parse the RPC response as JSON: {error}"))?;
    if let Some(error) = value.get("error") {
        return Err(format!("{method} failed: {error}").into());
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method} response had no result field").into())
}

/// Splits an `http://host:port/path` URL into the socket address and path.
/// HTTPS is intentionally not supported: this example talks to a local node.
fn parse_url(url: &str) -> Result<(String, String), Box<dyn Error>> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("RPC_URL must start with http:// for this example, got {url}")
    })?;
    let (host_port, path) = match rest.split_once('/') {
        Some((host_port, path)) => (host_port.to_string(), format!("/{path}")),
        None => (rest.to_string(), "/rpc".to_string()),
    };
    if host_port.is_empty() {
        return Err(format!("RPC_URL has no host: {url}").into());
    }
    let host_port = if host_port.contains(':') {
        host_port
    } else {
        format!("{host_port}:8545")
    };
    Ok((host_port, path))
}
