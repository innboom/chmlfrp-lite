use crate::config::ConfigStore;
use crate::logging::LogBuffer;
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rand::Rng;
use reqwest::{Client, Method};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;

fn deserialize_flex_bool<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    Ok(value_to_bool(&val).unwrap_or(false))
}

fn deserialize_opt_flex_bool<'de, D>(deserializer: D) -> std::result::Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    Ok(value_to_bool(&val))
}

fn deserialize_string_or_null<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Ok(String::new()),
    }
}

fn deserialize_u16_or_null<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(0),
        Value::Number(n) => Ok(n.as_u64().and_then(|v| u16::try_from(v).ok()).unwrap_or(0)),
        Value::String(s) => Ok(s.trim().parse::<u16>().unwrap_or(0)),
        _ => Ok(0),
    }
}

fn deserialize_i64_or_null<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(0),
        Value::Number(n) => Ok(n.as_i64().unwrap_or(0)),
        Value::String(s) => Ok(s.trim().parse::<i64>().unwrap_or(0)),
        _ => Ok(0),
    }
}

fn deserialize_opt_u16<'de, D>(deserializer: D) -> std::result::Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(n.as_u64().and_then(|v| u16::try_from(v).ok())),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(None)
            } else {
                Ok(t.parse::<u16>().ok())
            }
        }
        _ => Err(de::Error::custom("expected number or string for u16")),
    }
}

fn deserialize_opt_u64<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(n.as_u64()),
        Value::String(s) => Ok(s.trim().parse::<u64>().ok()),
        _ => Ok(None),
    }
}

fn deserialize_opt_i64<'de, D>(deserializer: D) -> std::result::Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(n.as_i64()),
        Value::String(s) => Ok(s.trim().parse::<i64>().ok()),
        _ => Ok(None),
    }
}

fn deserialize_opt_f64<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => Ok(n.as_f64()),
        Value::String(s) => Ok(s.trim().parse::<f64>().ok()),
        _ => Ok(None),
    }
}

fn value_to_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Null => None,
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_i64().unwrap_or(0) != 0),
        Value::String(s) => {
            let norm = s.trim().to_ascii_lowercase();
            match norm.as_str() {
                "true" | "1" | "yes" | "on" => Some(true),
                "false" | "0" | "no" | "off" => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
pub struct ApiEnvelope<T> {
    pub code: i64,
    pub state: Option<String>,
    pub msg: Option<String>,
    pub data: Option<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    #[serde(default, deserialize_with = "deserialize_i64_or_null")]
    pub id: i64,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub usertoken: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub email: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub qq: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub usergroup: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub term: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub realname: String,
    #[serde(default, deserialize_with = "deserialize_i64_or_null")]
    pub tunnel: i64,
    #[serde(
        default,
        alias = "tunnnelCount",
        rename = "tunnelCount",
        deserialize_with = "deserialize_i64_or_null"
    )]
    pub tunnel_count: i64,
    #[serde(default, deserialize_with = "deserialize_i64_or_null")]
    pub bandwidth: i64,
    #[serde(default, deserialize_with = "deserialize_i64_or_null")]
    pub integral: i64,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub userimg: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub regtime: String,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub total_upload: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub total_download: Option<u64>,
    #[serde(
        default,
        rename = "totalCurConns",
        deserialize_with = "deserialize_opt_i64"
    )]
    pub total_cur_conns: Option<i64>,
}

impl UserInfo {
    pub fn is_vip(&self) -> bool {
        let g = self.usergroup.to_ascii_lowercase();
        !g.is_empty() && g != "免费用户" && g != "普通用户" && g != "user"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeItem {
    pub id: i64,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub area: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub nodegroup: String,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub china: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub web: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub udp: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub fangyu: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub ipv6: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub quic: bool,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatsItem {
    pub id: i64,
    pub node_name: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub state: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub nodegroup: String,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub bandwidth_usage_percent: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub current_upload_usage_percent: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub cpu_usage: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub cur_counts: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub client_counts: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub tunnel_counts: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub total_traffic_in: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub total_traffic_out: Option<u64>,
    #[serde(default)]
    pub coordinates: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub id: i64,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub area: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub ip: String,
    #[serde(
        default,
        rename = "realIp",
        deserialize_with = "deserialize_string_or_null"
    )]
    pub real_ip: String,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default, deserialize_with = "deserialize_u16_or_null")]
    pub port: u16,
    #[serde(
        default,
        rename = "adminPort",
        deserialize_with = "deserialize_opt_u16"
    )]
    pub admin_port: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub rport: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub state: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub nodetoken: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub apitoken: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub nodegroup: String,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub china: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub web: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub udp: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub fangyu: bool,
    #[serde(default, deserialize_with = "deserialize_opt_flex_bool")]
    pub toowhite: Option<bool>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub load1: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub load5: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub load15: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64")]
    pub bandwidth_usage_percent: Option<f64>,
    #[serde(default)]
    pub cpu_info: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub num_cores: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub memory_total: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub storage_total: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub storage_used: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub uptime_seconds: Option<u64>,
    #[serde(
        default,
        rename = "totalTrafficIn",
        deserialize_with = "deserialize_opt_u64"
    )]
    pub total_traffic_in: Option<u64>,
    #[serde(
        default,
        rename = "totalTrafficOut",
        deserialize_with = "deserialize_opt_u64"
    )]
    pub total_traffic_out: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatusInfo {
    pub node_details: Value,
    #[serde(default)]
    pub status_list: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeUptimeEntry {
    pub recorded_at: String,
    pub uptime: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeUptimeResponse {
    pub node_name: String,
    pub state: String,
    pub id: i64,
    #[serde(default)]
    pub history_uptime: Vec<NodeUptimeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelItem {
    pub id: i64,
    pub name: String,
    pub node: String,
    #[serde(rename = "type")]
    pub port_type: String,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub localip: String,
    #[serde(default, deserialize_with = "deserialize_u16_or_null")]
    pub nport: u16,
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub dorp: String,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub node_ip: Option<String>,
    #[serde(default)]
    pub node_ipv6: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u16")]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub node_token: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub encryption: bool,
    #[serde(default, deserialize_with = "deserialize_flex_bool")]
    pub compression: bool,
    #[serde(default)]
    pub ap: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub nodestate: Option<String>,
    #[serde(default)]
    pub uptime: Option<String>,
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub userid: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub today_traffic_in: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub today_traffic_out: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_i64")]
    pub cur_conns: Option<i64>,
    #[serde(default, rename = "forceHttps")]
    pub force_https: Option<String>,
    #[serde(default, rename = "ipRuleMode")]
    pub ip_rule_mode: Option<String>,
    #[serde(default, rename = "ipRules")]
    pub ip_rules: Option<Vec<String>>,
    #[serde(default, rename = "regionRuleMode")]
    pub region_rule_mode: Option<String>,
    #[serde(default, rename = "regionRules")]
    pub region_rules: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTunnelRequest {
    pub tunnelname: String,
    pub node: String,
    pub porttype: String,
    pub localip: String,
    pub localport: u16,
    pub encryption: bool,
    pub compression: bool,
    pub extraparams: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remoteport: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banddomain: Option<String>,
    #[serde(rename = "forceHttps", skip_serializing_if = "Option::is_none")]
    pub force_https: Option<bool>,
    #[serde(rename = "ipRuleMode", skip_serializing_if = "Option::is_none")]
    pub ip_rule_mode: Option<String>,
    #[serde(rename = "ipRules", skip_serializing_if = "Option::is_none")]
    pub ip_rules: Option<Vec<String>>,
    #[serde(rename = "regionRuleMode", skip_serializing_if = "Option::is_none")]
    pub region_rule_mode: Option<String>,
    #[serde(rename = "regionRules", skip_serializing_if = "Option::is_none")]
    pub region_rules: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTunnelRequest {
    pub tunnelid: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnelname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub porttype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub localip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub localport: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extraparams: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remoteport: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banddomain: Option<String>,
    #[serde(rename = "forceHttps", skip_serializing_if = "Option::is_none")]
    pub force_https: Option<bool>,
    #[serde(rename = "ipRuleMode", skip_serializing_if = "Option::is_none")]
    pub ip_rule_mode: Option<String>,
    #[serde(rename = "ipRules", skip_serializing_if = "Option::is_none")]
    pub ip_rules: Option<Vec<String>>,
    #[serde(rename = "regionRuleMode", skip_serializing_if = "Option::is_none")]
    pub region_rule_mode: Option<String>,
    #[serde(rename = "regionRules", skip_serializing_if = "Option::is_none")]
    pub region_rules: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub interval: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedAuth {
    pub api_token: String,
}

#[derive(Clone)]
pub struct ChmlFrpClient {
    http: Client,
    base_url: String,
}

impl ChmlFrpClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("chmlfrp-lite/0.1.0")
            .build()
            .context("failed to initialize HTTP client")?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    async fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
            let bearer = if tok.starts_with("Bearer ") {
                tok.to_string()
            } else {
                format!("Bearer {}", tok)
            };
            req = req.header("Authorization", bearer);
        }
        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("request failed: {}", url))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .with_context(|| format!("failed reading response body: {}", url))?;

        let env: ApiEnvelope<T> = serde_json::from_str(&text).with_context(|| {
            format!(
                "invalid JSON from {} (HTTP {}): {}",
                path,
                status,
                truncate_for_err(&text)
            )
        })?;

        let ok = env.code == 200
            || env
                .state
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("success"))
                .unwrap_or(false);
        if !ok {
            return Err(anyhow!(
                "{} failed (code={}): {}",
                path,
                env.code,
                env.msg.unwrap_or_else(|| "unknown error".to_string())
            ));
        }

        env.data
            .ok_or_else(|| anyhow!("{} returned success without data payload", path))
    }

    async fn send_void(
        &self,
        method: Method,
        path: &str,
        token: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        form: Option<&[(&str, &str)]>,
    ) -> Result<String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url);
        if !query.is_empty() {
            req = req.query(query);
        }
        let bearer = if token.trim().starts_with("Bearer ") {
            token.trim().to_string()
        } else {
            format!("Bearer {}", token.trim())
        };
        req = req.header("Authorization", bearer);
        if let Some(b) = body {
            req = req.json(b);
        }
        if let Some(f) = form {
            req = req.form(f);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("request failed: {}", url))?;
        let status = resp.status();
        let text = resp.text().await?;
        let env: ApiEnvelope<Value> = serde_json::from_str(&text).with_context(|| {
            format!(
                "invalid JSON from {} (HTTP {}): {}",
                path,
                status,
                truncate_for_err(&text)
            )
        })?;

        let ok = env.code == 200
            || env
                .state
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("success"))
                .unwrap_or(false);
        if !ok {
            return Err(anyhow!(
                "{} failed (code={}): {}",
                path,
                env.code,
                env.msg.unwrap_or_else(|| "unknown error".to_string())
            ));
        }
        Ok(env.msg.unwrap_or_else(|| "ok".to_string()))
    }

    pub async fn get_userinfo(&self, token: &str) -> Result<UserInfo> {
        self.send_json(Method::GET, "/userinfo", Some(token), &[], None)
            .await
    }

    pub async fn get_nodes(&self, token: Option<&str>) -> Result<Vec<NodeItem>> {
        self.send_json(Method::GET, "/node", token, &[], None).await
    }

    pub async fn get_node_stats(&self) -> Result<Vec<NodeStatsItem>> {
        self.send_json(Method::GET, "/node_stats", None, &[], None)
            .await
    }

    pub async fn get_node_info(&self, token: &str, node_name: &str) -> Result<NodeInfo> {
        self.send_json(
            Method::GET,
            "/nodeinfo",
            Some(token),
            &[("node", node_name)],
            None,
        )
        .await
    }

    pub async fn get_node_status_info(&self, node_name: &str) -> Result<NodeStatusInfo> {
        self.send_json(
            Method::GET,
            "/node_status_info",
            None,
            &[("nodename", node_name)],
            None,
        )
        .await
    }

    pub async fn get_node_uptime(
        &self,
        node_name: &str,
        days: u32,
    ) -> Result<Vec<NodeUptimeResponse>> {
        let days_str = days.clamp(1, 90).to_string();
        self.send_json(
            Method::GET,
            "/node_uptime",
            None,
            &[("time", &days_str), ("node", node_name)],
            None,
        )
        .await
    }

    pub async fn get_tunnels(&self, token: &str) -> Result<Vec<TunnelItem>> {
        let url = format!("{}/tunnel", self.base_url);
        let bearer = format!("Bearer {}", token.trim());
        let resp = self
            .http
            .get(&url)
            .header("Authorization", bearer)
            .send()
            .await
            .with_context(|| format!("request failed: {}", url))?;
        let status = resp.status();
        let text = resp.text().await?;
        let env: ApiEnvelope<Option<Vec<TunnelItem>>> = serde_json::from_str(&text)
            .with_context(|| {
                format!(
                    "invalid JSON from /tunnel (HTTP {}): {}",
                    status,
                    truncate_for_err(&text)
                )
            })?;
        let ok = env.code == 200
            || env
                .state
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("success"))
                .unwrap_or(false);
        if !ok {
            return Err(anyhow!(
                "/tunnel failed (code={}): {}",
                env.code,
                env.msg.unwrap_or_else(|| "unknown error".to_string())
            ));
        }
        Ok(env.data.flatten().unwrap_or_default())
    }

    pub async fn create_tunnel(&self, token: &str, req: &CreateTunnelRequest) -> Result<String> {
        let body = serde_json::to_value(req)?;
        self.send_void(Method::POST, "/create_tunnel", token, &[], Some(&body), None)
            .await
    }

    pub async fn update_tunnel(&self, token: &str, req: &UpdateTunnelRequest) -> Result<String> {
        let body = serde_json::to_value(req)?;
        self.send_void(Method::POST, "/update_tunnel", token, &[], Some(&body), None)
            .await
    }

    pub async fn delete_tunnel(&self, token: &str, tunnel_id: i64) -> Result<String> {
        let id_str = tunnel_id.to_string();
        self.send_void(
            Method::GET,
            "/delete_tunnel",
            token,
            &[("tunnelid", &id_str)],
            None,
            None,
        )
        .await
    }

    pub async fn offline_tunnel(&self, token: &str, tunnel_name: &str) -> Result<String> {
        self.send_void(
            Method::POST,
            "/offline_tunnel",
            token,
            &[],
            None,
            Some(&[("tunnel_name", tunnel_name)]),
        )
        .await
    }

    pub async fn get_tunnel_config(
        &self,
        token: &str,
        node: &str,
        tunnel_names: Option<&str>,
        protocol: &str,
        format: &str,
    ) -> Result<String> {
        let mut query = vec![("node", node), ("protocol", protocol), ("format", format)];
        if let Some(names) = tunnel_names.filter(|s| !s.trim().is_empty()) {
            query.push(("tunnel_names", names));
        }
        self.send_json(Method::GET, "/tunnel_config", Some(token), &query, None)
            .await
    }

    pub async fn start_device_authorization(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<DeviceAuthResponse> {
        let url = format!("{}/oauth2/device_authorization", issuer.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .form(&[
                ("client_id", client_id.trim()),
                ("scope", "profile email offline_access chmlfrp_api"),
            ])
            .send()
            .await
            .with_context(|| format!("OAuth2 device authorization request failed: {}", url))?;
        let status = resp.status();
        let text = resp.text().await?;
        let parsed: DeviceAuthResponse = serde_json::from_str(&text).with_context(|| {
            format!(
                "invalid OAuth2 device authorization response (HTTP {}): {}",
                status,
                truncate_for_err(&text)
            )
        })?;
        Ok(parsed)
    }

    pub async fn poll_device_token(
        &self,
        issuer: &str,
        client_id: &str,
        device_code: &str,
    ) -> Result<OAuthTokenResponse> {
        let url = format!("{}/oauth2/token", issuer.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device_code.trim()),
                ("client_id", client_id.trim()),
            ])
            .send()
            .await
            .with_context(|| format!("OAuth2 token poll failed: {}", url))?;
        let status = resp.status();
        let text = resp.text().await?;
        serde_json::from_str::<OAuthTokenResponse>(&text).with_context(|| {
            format!(
                "invalid OAuth2 token response (HTTP {}): {}",
                status,
                truncate_for_err(&text)
            )
        })
    }

    pub async fn refresh_access_token(
        &self,
        issuer: &str,
        client_id: &str,
        refresh_token: &str,
    ) -> Result<OAuthTokenResponse> {
        let url = format!("{}/oauth2/token", issuer.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token.trim()),
                ("client_id", client_id.trim()),
            ])
            .send()
            .await
            .with_context(|| format!("OAuth2 refresh request failed: {}", url))?;
        let status = resp.status();
        let text = resp.text().await?;
        serde_json::from_str::<OAuthTokenResponse>(&text).with_context(|| {
            format!(
                "invalid OAuth2 refresh response (HTTP {}): {}",
                status,
                truncate_for_err(&text)
            )
        })
    }
}

/// Resolves a valid OAuth2 API Bearer token, transparently refreshing if expired or near expiry.
pub async fn ensure_api_auth(
    config: &ConfigStore,
    logs: Option<&LogBuffer>,
) -> Result<ResolvedAuth> {
    let cfg = config.get().await;
    let now = Utc::now().timestamp();
    let access_ok = !cfg.oauth.access_token.trim().is_empty()
        && (cfg.oauth.expires_at_unix == 0 || now < cfg.oauth.expires_at_unix - 60);

    if access_ok {
        return Ok(ResolvedAuth {
            api_token: cfg.oauth.access_token.trim().to_string(),
        });
    }

    if cfg.oauth.refresh_token.trim().is_empty() {
        return Err(anyhow!(
            "尚未完成 ChmlFrp OAuth2 授权登录，请在「概览与配置」点击网页一键授权登录"
        ));
    }

    let _guard = config.refresh_lock().lock().await;
    let cfg = config.get().await;
    let now = Utc::now().timestamp();
    if !cfg.oauth.access_token.trim().is_empty()
        && (cfg.oauth.expires_at_unix == 0 || now < cfg.oauth.expires_at_unix - 60)
    {
        return Ok(ResolvedAuth {
            api_token: cfg.oauth.access_token.trim().to_string(),
        });
    }

    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)?;
    let tok_resp = client
        .refresh_access_token(&cfg.oauth.issuer, &cfg.oauth.client_id, &cfg.oauth.refresh_token)
        .await?;

    let Some(new_access) = tok_resp.access_token.filter(|s| !s.trim().is_empty()) else {
        let err_desc = tok_resp
            .error_description
            .or(tok_resp.error)
            .unwrap_or_else(|| "OAuth2 refresh token expired or revoked".to_string());
        return Err(anyhow!("OAuth2 登录态已过期，请重新网页授权: {}", err_desc));
    };

    let expires_at = tok_resp
        .expires_in
        .map(|s| Utc::now().timestamp() + s as i64)
        .unwrap_or(0);
    let new_refresh = tok_resp.refresh_token.filter(|s| !s.trim().is_empty());

    let updated = config
        .update(|c| {
            c.oauth.access_token = new_access.clone();
            if let Some(ref rf) = new_refresh {
                c.oauth.refresh_token = rf.clone();
            }
            c.oauth.expires_at_unix = expires_at;
            Ok(())
        })
        .await?;

    if let Some(l) = logs {
        l.info("auth", "Refreshed ChmlFrp OAuth2 access_token");
    }

    Ok(ResolvedAuth {
        api_token: updated.oauth.access_token,
    })
}

fn truncate_for_err(s: &str) -> String {
    const MAX: usize = 300;
    if s.len() <= MAX {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(MAX).collect::<String>())
    }
}

/// Parses ChmlFrp `rport` strings such as `"10000-65535"` or `"10000-20000,30000-40000"` or `"25565"`.
pub fn parse_port_range(rport: &str) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for part in rport.split([',', ';', ' ']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let lo = start.min(end);
                let hi = start.max(end);
                if lo > 0 {
                    ranges.push((lo, hi));
                }
            }
        } else if let Ok(single) = part.parse::<u16>() {
            if single > 0 {
                ranges.push((single, single));
            }
        }
    }
    ranges
}

pub fn port_in_ranges(port: u16, ranges: &[(u16, u16)]) -> bool {
    ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
}

/// Picks a candidate remote port from `rport`: tries `preferred` if valid and not excluded,
/// otherwise picks a random port inside `rport` avoiding `excluded`.
pub fn pick_remote_port(
    rport: &str,
    preferred: Option<u16>,
    excluded: &HashSet<u16>,
) -> Option<u16> {
    let ranges = parse_port_range(rport);
    if ranges.is_empty() {
        return preferred.filter(|p| !excluded.contains(p));
    }

    if let Some(pref) = preferred {
        if port_in_ranges(pref, &ranges) && !excluded.contains(&pref) {
            return Some(pref);
        }
    }

    let mut rng = rand::thread_rng();
    for _ in 0..64 {
        let &(lo, hi) = &ranges[rng.gen_range(0..ranges.len())];
        let candidate = rng.gen_range(lo..=hi);
        if !excluded.contains(&candidate) {
            return Some(candidate);
        }
    }

    for &(lo, hi) in &ranges {
        for p in lo..=hi {
            if !excluded.contains(&p) {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_live_node_payload() {
        let raw = r#"{
            "msg":"获取成功",
            "code":200,
            "data":[
                {"area":"英国伦敦","china":"no","fangyu":"true","id":8,"ipv6":true,"name":"英国伦敦","nodegroup":"user","notes":"test","quic":false,"state":"online","udp":"true","web":"yes"},
                {"area":"中国广东广州","china":"yes","fangyu":"false","id":11,"ipv6":false,"name":"中国广州","nodegroup":"vip","notes":null,"quic":true,"state":"online","udp":"false","web":"no"}
            ],
            "state":"success"
        }"#;
        let env: ApiEnvelope<Vec<NodeItem>> = serde_json::from_str(raw).unwrap();
        let nodes = env.data.unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(!nodes[0].china);
        assert!(nodes[0].fangyu);
        assert!(nodes[0].ipv6);
        assert!(nodes[0].udp);
        assert!(nodes[0].web);
        assert!(!nodes[0].quic);
        assert!(nodes[1].china);
        assert!(!nodes[1].fangyu);
        assert!(nodes[1].quic);
        assert!(!nodes[1].udp);
        assert!(!nodes[1].web);
    }

    #[test]
    fn deserialize_live_node_stats_payload() {
        let raw = r#"{
            "msg":"节点统计数据获取成功",
            "code":200,
            "data":[{
                "total_traffic_in":14527780545,
                "current_upload_usage_percent":0,
                "cur_counts":85,
                "latitude":-0.1276,
                "node_name":"英国伦敦",
                "coordinates":"-0.1276,51.5072",
                "nodegroup":"user",
                "tunnel_counts":518,
                "total_traffic_out":35914274982,
                "id":8,
                "state":"online",
                "bandwidth_usage_percent":0,
                "cpu_usage":2.303523,
                "client_counts":413,
                "longitude":51.5072
            },{
                "id":144,
                "node_name":"测试节点",
                "state":"offline",
                "nodegroup":"vip",
                "total_traffic_in":null,
                "total_traffic_out":null,
                "bandwidth_usage_percent":0,
                "cpu_usage":0,
                "cur_counts":0,
                "client_counts":0
            }],
            "state":"success"
        }"#;
        let env: ApiEnvelope<Vec<NodeStatsItem>> = serde_json::from_str(raw).unwrap();
        let stats = env.data.unwrap();
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].node_name, "英国伦敦");
        assert_eq!(stats[0].tunnel_counts, Some(518));
        assert!((stats[0].cpu_usage.unwrap() - 2.303523).abs() < 1e-6);
        assert_eq!(stats[1].total_traffic_in, None);
        assert_eq!(stats[1].total_traffic_out, None);
    }

    #[test]
    fn deserialize_userinfo_tunnel_count_typo_and_empty_tunnels() {
        let u_raw = r#"{
            "code":200,"state":"success","msg":"ok",
            "data":{
                "id":1,"username":"alice","usertoken":"tok","email":"a@b.c","qq":"123",
                "usergroup":"免费用户","term":"2099-01-01","realname":"已实名",
                "tunnel":4,"tunnnelCount":2,"bandwidth":8,"integral":10,
                "userimg":"https://example.com/a.png","regtime":"2024-01-01"
            }
        }"#;
        let u_env: ApiEnvelope<UserInfo> = serde_json::from_str(u_raw).unwrap();
        let u = u_env.data.unwrap();
        assert_eq!(u.tunnel, 4);
        assert_eq!(u.tunnel_count, 2);
        assert!(!u.is_vip());

        let t_raw = r#"{"code":200,"state":"success","msg":"无隧道","data":null}"#;
        let t_env: ApiEnvelope<Option<Vec<TunnelItem>>> = serde_json::from_str(t_raw).unwrap();
        assert!(t_env.data.flatten().is_none());
    }

    #[test]
    fn create_tunnel_serializes_mutually_exclusive_fields() {
        let tcp = CreateTunnelRequest {
            tunnelname: "ssh".into(),
            node: "英国伦敦".into(),
            porttype: "tcp".into(),
            localip: "127.0.0.1".into(),
            localport: 22,
            encryption: false,
            compression: false,
            extraparams: String::new(),
            remoteport: Some(22022),
            banddomain: None,
            force_https: None,
            ip_rule_mode: None,
            ip_rules: None,
            region_rule_mode: None,
            region_rules: None,
        };
        let v = serde_json::to_value(&tcp).unwrap();
        assert_eq!(v.get("remoteport").and_then(|x| x.as_u64()), Some(22022));
        assert!(v.get("banddomain").is_none());
    }

    #[test]
    fn port_range_and_pick_remote_port() {
        let ranges = parse_port_range("10000-20000, 30000-30005");
        assert_eq!(ranges, vec![(10000, 20000), (30000, 30005)]);
        assert!(port_in_ranges(15000, &ranges));
        assert!(!port_in_ranges(25000, &ranges));

        let mut excluded = HashSet::new();
        assert_eq!(
            pick_remote_port("10000-20000", Some(12345), &excluded),
            Some(12345)
        );
        excluded.insert(12345);
        let picked = pick_remote_port("10000-10002", Some(12345), &excluded).unwrap();
        assert!((10000..=10002).contains(&picked));
        assert_ne!(picked, 12345);
    }

    #[test]
    fn deserialize_node_info_with_null_fields() {
        let raw = r#"{
            "code":200,"state":"success","msg":"获取成功",
            "data":{
                "id":8,"name":"英国伦敦","area":null,"ip":"uk.frp.one","real_IP":null,
                "ipv6":null,"port":7000,"adminPort":null,"rport":"10000-65535",
                "state":"online","nodetoken":"ntok","apitoken":null,"nodegroup":"user",
                "china":"no","web":"yes","udp":"true","fangyu":"true","toowhite":false,
                "notes":null,"version":null,"load1":null,"num_cores":null,"memory_total":null
            }
        }"#;
        let env: ApiEnvelope<NodeInfo> = serde_json::from_str(raw).unwrap();
        let ni = env.data.unwrap();
        assert_eq!(ni.name, "英国伦敦");
        assert_eq!(ni.area, "");
        assert_eq!(ni.real_ip, "");
        assert_eq!(ni.apitoken, "");
        assert_eq!(ni.port, 7000);
        assert_eq!(ni.toowhite, Some(false));
    }

    #[test]
    fn deserialize_oauth_device_and_token_responses() {
        let dev_raw = r#"{
            "user_code":"KJGT-CQRJ",
            "device_code":"dev_abc",
            "verification_uri_complete":"https://account-api.qzhua.net/oauth-device-verify?user_code=KJGT-CQRJ",
            "verification_uri":"https://account-api.qzhua.net/oauth-device-verify",
            "expires_in":300
        }"#;
        let dev: DeviceAuthResponse = serde_json::from_str(dev_raw).unwrap();
        assert_eq!(dev.user_code, "KJGT-CQRJ");
        assert_eq!(dev.expires_in, Some(300));

        let pending_raw = r#"{"error":"authorization_pending","error_description":"User has not yet authorized"}"#;
        let pending: OAuthTokenResponse = serde_json::from_str(pending_raw).unwrap();
        assert_eq!(pending.error.as_deref(), Some("authorization_pending"));
        assert!(pending.access_token.is_none());

        let ok_raw = r#"{"access_token":"at_123","refresh_token":"rt_456","expires_in":3600,"token_type":"Bearer"}"#;
        let ok: OAuthTokenResponse = serde_json::from_str(ok_raw).unwrap();
        assert_eq!(ok.access_token.as_deref(), Some("at_123"));
        assert_eq!(ok.refresh_token.as_deref(), Some("rt_456"));
    }

    #[test]
    fn deserialize_userinfo_with_null_qq_and_fields() {
        let raw = r#"{
            "code":200,"state":"success","msg":"获取成功",
            "data":{
                "id":10001,"username":"demo_user","usertoken":"demo_token_1234",
                "email":null,"qq":null,"usergroup":"超级会员","term":null,
                "realname":"已实名","tunnel":16,"tunnelCount":0,"bandwidth":32,
                "integral":1988,"userimg":null,"regtime":"2026-07-03 08:00:00",
                "total_upload":null,"total_download":null,"totalCurConns":null
            }
        }"#;
        let env: ApiEnvelope<UserInfo> = serde_json::from_str(raw).unwrap();
        let u = env.data.unwrap();
        assert_eq!(u.id, 10001);
        assert_eq!(u.username, "demo_user");
        assert_eq!(u.qq, "");
        assert_eq!(u.email, "");
        assert_eq!(u.term, "");
        assert!(u.is_vip());
        assert_eq!(u.tunnel, 16);
        assert_eq!(u.total_upload, None);
    }

    #[test]
    fn deserialize_live_node_info_with_both_real_ip_keys() {
        let raw = r#"{
            "msg":"获取成功",
            "code":200,
            "data":{
                "udp":"true","real_IP":"194.147.16.88","notes":"test","auth":"abc",
                "fangyu":"true","rport":"10000-65535","nodegroup":"user","apitoken":"tok|8",
                "totalTrafficOut":37168436534,"web":"yes","ipv6":"2a06:a005::1","toowhite":false,
                "id":8,"state":"online","totalTrafficIn":14660071104,"bandwidth_usage_percent":1,
                "nodetoken":"ntok","load15":0.07,"area":"英国伦敦","realIp":"194.147.16.88",
                "ip":"uk.frp.one","coordinates":"-0.1276,51.5072","load5":0.13,
                "version":"ChmlFrp-0.70.1_261101","load1":0.12,"china":"no","port":7000,
                "name":"英国伦敦","adminPort":8233
            }
        }"#;
        let env: ApiEnvelope<NodeInfo> = serde_json::from_str(raw).unwrap();
        let ni = env.data.unwrap();
        assert_eq!(ni.ip, "uk.frp.one");
        assert_eq!(ni.real_ip, "194.147.16.88");
        assert_eq!(ni.port, 7000);
        assert_eq!(ni.total_traffic_in, Some(14660071104));
        assert_eq!(ni.total_traffic_out, Some(37168436534));
    }
}
