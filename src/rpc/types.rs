use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    #[serde(default)]
    pub jsonrpc: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub id: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
    pub id: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    /// machine-readable details, e.g. `{"reason":"insufficient_balance"}` (see rpc::errors)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl RpcResponse {
    pub fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        RpcResponse { jsonrpc: "2.0".into(), result: Some(result), error: None, id }
    }
    /// Error response; REJECTED errors get `data.reason` automatically
    pub fn error(id: serde_json::Value, code: i32, message: impl Into<String>) -> Self {
        let message = message.into();
        let data = (code == super::errors::REJECTED).then(|| super::errors::rejected_data(&message));
        RpcResponse { jsonrpc: "2.0".into(), result: None, error: Some(RpcError { code, message, data }), id }
    }
    pub fn error_data(id: serde_json::Value, code: i32, message: impl Into<String>, data: serde_json::Value) -> Self {
        RpcResponse { jsonrpc: "2.0".into(), result: None, error: Some(RpcError { code, message: message.into(), data: Some(data) }), id }
    }
}
