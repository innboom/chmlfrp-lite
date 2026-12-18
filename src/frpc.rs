use crate::config::{ConfigFormat, PortType};
use crate::frpc_proto::{NativeFrpcClient, BUILTIN_FRP_VERSION};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::path::Path;
use toml::{Table, Value};

#[derive(Debug, Clone)]
pub struct Https2HttpPluginSpec {
    pub local_addr: String,
    pub crt_path: String,
    pub key_path: String,
    pub host_header_rewrite: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FrpcConfigSpec {
    pub tunnel_name: String,
    pub user_token: String,
    pub server_addr: String,
    pub server_port: u16,
    pub node_token: String,
    pub port_type: PortType,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_port: Option<u16>,
    pub custom_domains: Option<String>,
    pub protocol: String,
    pub encryption: bool,
    pub compression: bool,
    pub force_tls: bool,
    pub https_plugin: Option<Https2HttpPluginSpec>,
    pub extra_params: String,
    pub admin_port: u16,
}

pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{}]:{}", trimmed, port)
    } else {
        format!("{}:{}", trimmed, port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrpcHealth {
    Starting,
    Healthy,
    Unhealthy(String),
    ProcessExited(String),
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FrpcBinaryInfo {
    pub found: bool,
    pub resolved_path: String,
    pub version: Option<String>,
}

pub struct FrpcProcess {
    native: NativeFrpcClient,
}

impl FrpcProcess {
    pub async fn spawn(
        _frpc_bin: &str,
        _runtime_dir: &Path,
        _rule_id: &str,
        _format: ConfigFormat,
        _gogc: u32,
        _gomemlimit: &str,
        spec: FrpcConfigSpec,
    ) -> Result<Self> {
        let native = NativeFrpcClient::spawn(spec).await?;
        Ok(Self { native })
    }

    pub fn recent_logs(&self) -> Vec<String> {
        self.native.recent_logs()
    }

    pub async fn check_health(&mut self) -> FrpcHealth {
        self.native.check_health().await
    }

    pub async fn stop(&mut self) {
        self.native.stop().await;
    }
}

#[derive(Deserialize)]
struct AdminProxyEntry {
    name: String,
    status: String,
    #[serde(default)]
    err: String,
}

#[cfg_attr(not(test), allow(dead_code))]
fn parse_frpc_admin_status(
    json_str: &str,
    port_type: PortType,
    tunnel_name: &str,
) -> Option<FrpcHealth> {
    let val: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let key = port_type.as_str();
    let entries_val = val.get(key)?;
    let entries: Vec<AdminProxyEntry> = serde_json::from_value(entries_val.clone()).ok()?;
    let target = entries.into_iter().find(|e| {
        e.name == tunnel_name || e.name.ends_with(&format!(".{}", tunnel_name))
    })?;
    let st = target.status.to_ascii_lowercase();
    if st == "running" {
        Some(FrpcHealth::Healthy)
    } else if st == "new" || st == "wait start" {
        Some(FrpcHealth::Starting)
    } else {
        let reason = if target.err.is_empty() {
            format!("proxy status={}", target.status)
        } else {
            target.err
        };
        Some(FrpcHealth::Unhealthy(reason))
    }
}

pub async fn detect_frpc(_configured: &str) -> FrpcBinaryInfo {
    FrpcBinaryInfo {
        found: true,
        resolved_path: "builtin (rust-frp)".to_string(),
        version: Some(format!("builtin-{}", BUILTIN_FRP_VERSION)),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn generate_toml_config(spec: &FrpcConfigSpec) -> Result<String> {
    let mut root = Table::new();
    root.insert("serverAddr".into(), spec.server_addr.clone().into());
    root.insert("serverPort".into(), i64::from(spec.server_port).into());
    root.insert("user".into(), spec.user_token.clone().into());

    let mut auth = Table::new();
    auth.insert("token".into(), spec.node_token.clone().into());
    root.insert("auth".into(), auth.into());

    let mut log = Table::new();
    log.insert("level".into(), "info".into());
    root.insert("log".into(), log.into());

    let mut web = Table::new();
    web.insert("addr".into(), "127.0.0.1".into());
    web.insert("port".into(), i64::from(spec.admin_port).into());
    root.insert("webServer".into(), web.into());

    let mut transport = Table::new();
    let proto = spec.protocol.trim().to_ascii_lowercase();
    if !proto.is_empty() && proto != "tcp" {
        transport.insert("protocol".into(), proto.into());
    }
    transport.insert("tcpMux".into(), true.into());
    transport.insert("poolCount".into(), 2.into());
    let mut tls = Table::new();
    tls.insert("enable".into(), spec.force_tls.into());
    transport.insert("tls".into(), tls.into());
    root.insert("transport".into(), transport.into());

    let mut proxy = Table::new();
    proxy.insert("name".into(), spec.tunnel_name.clone().into());
    proxy.insert("type".into(), spec.port_type.as_str().into());
    if spec.port_type == PortType::Https {
        if let Some(ref plugin) = spec.https_plugin {
            let mut pt = Table::new();
            pt.insert("type".into(), "https2http".into());
            pt.insert("localAddr".into(), plugin.local_addr.clone().into());
            pt.insert("crtPath".into(), plugin.crt_path.clone().into());
            pt.insert("keyPath".into(), plugin.key_path.clone().into());
            if let Some(host_rw) = plugin
                .host_header_rewrite
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                pt.insert("hostHeaderRewrite".into(), host_rw.to_string().into());
            }
            proxy.insert("plugin".into(), pt.into());
        } else {
            proxy.insert("localIP".into(), spec.local_ip.clone().into());
            proxy.insert("localPort".into(), i64::from(spec.local_port).into());
        }
    } else {
        proxy.insert("localIP".into(), spec.local_ip.clone().into());
        proxy.insert("localPort".into(), i64::from(spec.local_port).into());
    }

    match spec.port_type {
        PortType::Tcp | PortType::Udp => {
            let rp = spec
                .remote_port
                .ok_or_else(|| anyhow!("TCP/UDP tunnel missing remote_port"))?;
            proxy.insert("remotePort".into(), i64::from(rp).into());
        }
        PortType::Http | PortType::Https => {
            let raw_domains = spec
                .custom_domains
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("HTTP/HTTPS tunnel missing custom_domains"))?;
            let arr: Vec<Value> = raw_domains
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect();
            proxy.insert("customDomains".into(), Value::Array(arr));
        }
    }

    let mut p_transport = Table::new();
    p_transport.insert("useEncryption".into(), spec.encryption.into());
    p_transport.insert("useCompression".into(), spec.compression.into());
    proxy.insert("transport".into(), p_transport.into());

    if !spec.extra_params.trim().is_empty() {
        apply_extra_params(&mut proxy, &spec.extra_params)?;
    }

    root.insert("proxies".into(), Value::Array(vec![Value::Table(proxy)]));
    toml::to_string(&root).map_err(|e| anyhow!("failed to serialize TOML: {}", e))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn generate_ini_config(spec: &FrpcConfigSpec) -> String {
    let mut out = String::new();
    out.push_str("[common]\n");
    out.push_str(&format!("server_addr = {}\n", spec.server_addr));
    out.push_str(&format!("server_port = {}\n", spec.server_port));
    out.push_str(&format!("user = {}\n", spec.user_token));
    out.push_str(&format!("token = {}\n", spec.node_token));
    out.push_str(&format!("tls_enable = {}\n", spec.force_tls));
    out.push_str("admin_addr = 127.0.0.1\n");
    out.push_str(&format!("admin_port = {}\n", spec.admin_port));
    if !spec.protocol.trim().is_empty() && !spec.protocol.eq_ignore_ascii_case("tcp") {
        out.push_str(&format!("protocol = {}\n", spec.protocol.trim()));
    }
    out.push('\n');
    out.push_str(&format!("[{}]\n", spec.tunnel_name));
    out.push_str(&format!("type = {}\n", spec.port_type.as_str()));
    if spec.port_type == PortType::Https {
        if let Some(ref plugin) = spec.https_plugin {
            out.push_str("plugin = https2http\n");
            out.push_str(&format!("plugin_local_addr = {}\n", plugin.local_addr));
            out.push_str(&format!("plugin_crt_path = {}\n", plugin.crt_path));
            out.push_str(&format!("plugin_key_path = {}\n", plugin.key_path));
            if let Some(host_rw) = plugin
                .host_header_rewrite
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!("plugin_host_header_rewrite = {}\n", host_rw));
            }
        } else {
            out.push_str(&format!("local_ip = {}\n", spec.local_ip));
            out.push_str(&format!("local_port = {}\n", spec.local_port));
        }
    } else {
        out.push_str(&format!("local_ip = {}\n", spec.local_ip));
        out.push_str(&format!("local_port = {}\n", spec.local_port));
    }
    match spec.port_type {
        PortType::Tcp | PortType::Udp => {
            if let Some(rp) = spec.remote_port {
                out.push_str(&format!("remote_port = {}\n", rp));
            }
        }
        PortType::Http | PortType::Https => {
            if let Some(ref domains) = spec.custom_domains {
                out.push_str(&format!("custom_domains = {}\n", domains));
            }
        }
    }
    out.push_str(&format!("use_encryption = {}\n", spec.encryption));
    out.push_str(&format!("use_compression = {}\n", spec.compression));
    if !spec.extra_params.trim().is_empty() {
        for line in spec.extra_params.replace("\\n", "\n").lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('[') {
                out.push_str(t);
                out.push('\n');
            }
        }
    }
    out
}

fn apply_extra_params(proxy: &mut Table, raw: &str) -> Result<()> {
    let normalized = raw.replace("\\n", "\n");
    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with('[')
        {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || matches!(key, "name" | "type" | "local_ip" | "local_port" | "remote_port")
        {
            continue;
        }
        match key {
            "use_encryption" => set_path(proxy, &["transport", "useEncryption"], parse_bool(val)?),
            "use_compression" => {
                set_path(proxy, &["transport", "useCompression"], parse_bool(val)?)
            }
            "bandwidth_limit" => set_path(
                proxy,
                &["transport", "bandwidthLimit"],
                Value::String(unquote(val)),
            ),
            "bandwidth_limit_mode" => set_path(
                proxy,
                &["transport", "bandwidthLimitMode"],
                Value::String(unquote(val)),
            ),
            "proxy_protocol_version" => set_path(
                proxy,
                &["transport", "proxyProtocolVersion"],
                Value::String(unquote(val)),
            ),
            "locations" => {
                let arr: Vec<Value> = unquote(val)
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                proxy.insert("locations".into(), Value::Array(arr));
            }
            "http_user" => {
                proxy.insert("httpUser".into(), Value::String(unquote(val)));
            }
            "http_pwd" => {
                proxy.insert("httpPassword".into(), Value::String(unquote(val)));
            }
            "host_header_rewrite" => {
                proxy.insert("hostHeaderRewrite".into(), Value::String(unquote(val)));
            }
            "plugin" => set_path(proxy, &["plugin", "type"], Value::String(unquote(val))),
            "plugin_local_addr" => set_path(proxy, &["plugin", "localAddr"], Value::String(unquote(val))),
            "plugin_crt_path" => set_path(proxy, &["plugin", "crtPath"], Value::String(unquote(val))),
            "plugin_key_path" => set_path(proxy, &["plugin", "keyPath"], Value::String(unquote(val))),
            "plugin_host_header_rewrite" => set_path(
                proxy,
                &["plugin", "hostHeaderRewrite"],
                Value::String(unquote(val)),
            ),
            "plugin_user" => set_path(proxy, &["plugin", "username"], Value::String(unquote(val))),
            "plugin_passwd" => {
                set_path(proxy, &["plugin", "password"], Value::String(unquote(val)))
            }
            _ if key.starts_with("header_") => {
                let hdr = &key["header_".len()..];
                if !hdr.is_empty() {
                    set_path(
                        proxy,
                        &["requestHeaders", "set", hdr],
                        Value::String(unquote(val)),
                    );
                }
            }
            _ if key.contains('.') || key.chars().any(|c| c.is_ascii_uppercase()) => {
                let path: Vec<&str> = key.split('.').map(str::trim).collect();
                if !path.iter().any(|p| p.is_empty()) {
                    set_path(proxy, &path, parse_scalar(val));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_bool(s: &str) -> Result<Value> {
    match unquote(s).to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(Value::Boolean(true)),
        "false" | "0" | "no" => Ok(Value::Boolean(false)),
        _ => Err(anyhow!("invalid boolean value '{}'", s)),
    }
}

fn parse_scalar(s: &str) -> Value {
    let trimmed = s.trim();
    if trimmed == "true" {
        Value::Boolean(true)
    } else if trimmed == "false" {
        Value::Boolean(false)
    } else if let Ok(n) = trimmed.parse::<i64>() {
        Value::Integer(n)
    } else {
        Value::String(unquote(trimmed))
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn set_path(table: &mut Table, path: &[&str], val: Value) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        table.insert(path[0].to_string(), val);
        return;
    }
    let entry = table
        .entry(path[0].to_string())
        .or_insert_with(|| Value::Table(Table::new()));
    if let Value::Table(sub) = entry {
        set_path(sub, &path[1..], val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(port_type: PortType) -> FrpcConfigSpec {
        FrpcConfigSpec {
            tunnel_name: "demo".into(),
            user_token: "utok".into(),
            server_addr: "node.frp.one".into(),
            server_port: 7000,
            node_token: "ntok".into(),
            port_type,
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            remote_port: if port_type.is_web() { None } else { Some(12345) },
            custom_domains: if port_type.is_web() {
                Some("a.example.com,b.example.com".into())
            } else {
                None
            },
            protocol: "tcp".into(),
            encryption: true,
            compression: false,
            force_tls: false,
            https_plugin: None,
            extra_params: "bandwidth_limit = 2MB\nheader_X-Real = 1".into(),
            admin_port: 19999,
        }
    }

    #[test]
    fn generate_toml_all_four_types() {
        for pt in [PortType::Tcp, PortType::Udp, PortType::Http, PortType::Https] {
            let txt = generate_toml_config(&sample_spec(pt)).unwrap();
            let tbl: Table = toml::from_str(&txt).unwrap();
            assert_eq!(tbl["webServer"]["port"].as_integer(), Some(19999));
            let proxy = tbl["proxies"].as_array().unwrap()[0].as_table().unwrap();
            assert_eq!(proxy["type"].as_str(), Some(pt.as_str()));
            assert_eq!(
                proxy["transport"]["bandwidthLimit"].as_str(),
                Some("2MB")
            );
            assert_eq!(
                proxy["requestHeaders"]["set"]["X-Real"].as_str(),
                Some("1")
            );
            if pt.is_web() {
                assert_eq!(proxy["customDomains"].as_array().unwrap().len(), 2);
                assert!(proxy.get("remotePort").is_none());
            } else {
                assert_eq!(proxy["remotePort"].as_integer(), Some(12345));
                assert!(proxy.get("customDomains").is_none());
            }
        }
    }

    #[test]
    fn generate_ini_and_admin_status_parser() {
        let ini = generate_ini_config(&sample_spec(PortType::Tcp));
        assert!(ini.contains("admin_port = 19999"));
        assert!(ini.contains("remote_port = 12345"));

        let status_json = r#"{"tcp":[{"name":"utok.demo","status":"running","err":""}]}"#;
        assert_eq!(
            parse_frpc_admin_status(status_json, PortType::Tcp, "demo"),
            Some(FrpcHealth::Healthy)
        );
    }

    #[test]
    fn generate_toml_and_ini_with_https2http_plugin() {
        let mut spec = sample_spec(PortType::Https);
        spec.https_plugin = Some(Https2HttpPluginSpec {
            local_addr: format_host_port("127.0.0.1", 8080),
            crt_path: "/opt/chmlfrp/certs/a.example.com/fullchain.pem".into(),
            key_path: "/opt/chmlfrp/certs/a.example.com/privkey.pem".into(),
            host_header_rewrite: Some("127.0.0.1".into()),
        });

        let toml_txt = generate_toml_config(&spec).unwrap();
        let tbl: Table = toml::from_str(&toml_txt).unwrap();
        let proxy = tbl["proxies"].as_array().unwrap()[0].as_table().unwrap();
        assert_eq!(proxy["type"].as_str(), Some("https"));
        assert!(proxy.get("localIP").is_none());
        assert!(proxy.get("localPort").is_none());
        let plugin = proxy["plugin"].as_table().unwrap();
        assert_eq!(plugin["type"].as_str(), Some("https2http"));
        assert_eq!(plugin["localAddr"].as_str(), Some("127.0.0.1:8080"));
        assert_eq!(
            plugin["crtPath"].as_str(),
            Some("/opt/chmlfrp/certs/a.example.com/fullchain.pem")
        );
        assert_eq!(
            plugin["keyPath"].as_str(),
            Some("/opt/chmlfrp/certs/a.example.com/privkey.pem")
        );
        assert_eq!(plugin["hostHeaderRewrite"].as_str(), Some("127.0.0.1"));

        let ini = generate_ini_config(&spec);
        assert!(!ini.contains("local_ip ="));
        assert!(!ini.contains("local_port ="));
        assert!(ini.contains("plugin = https2http"));
        assert!(ini.contains("plugin_local_addr = 127.0.0.1:8080"));
        assert!(ini.contains("plugin_crt_path = /opt/chmlfrp/certs/a.example.com/fullchain.pem"));
        assert!(ini.contains("plugin_key_path = /opt/chmlfrp/certs/a.example.com/privkey.pem"));
        assert!(ini.contains("plugin_host_header_rewrite = 127.0.0.1"));
        assert_eq!(format_host_port("::1", 8080), "[::1]:8080");
    }
}
