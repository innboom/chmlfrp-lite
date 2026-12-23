use anyhow::{Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFormat {
    #[default]
    Toml,
    Ini,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PortType {
    #[default]
    Tcp,
    Udp,
    Http,
    Https,
}

impl PortType {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortType::Tcp => "tcp",
            PortType::Udp => "udp",
            PortType::Http => "http",
            PortType::Https => "https",
        }
    }

    pub fn is_web(&self) -> bool {
        matches!(self, PortType::Http | PortType::Https)
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, PortType::Udp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", content = "node", rename_all = "lowercase")]
pub enum SelectionMode {
    #[default]
    Auto,
    Pinned(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RegionFilter {
    #[default]
    Any,
    ChinaOnly,
    OverseasOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsRecordMode {
    #[default]
    Auto,
    Cname,
    A,
    Aaaa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderKind {
    Aliyun,
    Cloudflare,
    Tencent,
    Huawei,
    DnspodToken,
}

impl DnsProviderKind {
    pub const ALL: [DnsProviderKind; 5] = [
        DnsProviderKind::Aliyun,
        DnsProviderKind::Cloudflare,
        DnsProviderKind::Tencent,
        DnsProviderKind::Huawei,
        DnsProviderKind::DnspodToken,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            DnsProviderKind::Aliyun => "阿里云",
            DnsProviderKind::Cloudflare => "Cloudflare",
            DnsProviderKind::Tencent => "腾讯云",
            DnsProviderKind::Huawei => "华为云",
            DnsProviderKind::DnspodToken => "DNSPod Token",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AcmeEnvironment {
    #[default]
    Production,
    Staging,
}

impl AcmeEnvironment {
    pub fn directory_url(&self) -> &'static str {
        match self {
            AcmeEnvironment::Production => "https://acme-v02.api.letsencrypt.org/directory",
            AcmeEnvironment::Staging => "https://acme-staging-v02.api.letsencrypt.org/directory",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeConfig {
    pub email: String,
    pub environment: AcmeEnvironment,
    pub renew_before_days: u32,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            email: String::new(),
            environment: AcmeEnvironment::Production,
            renew_before_days: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RuleTlsConfig {
    pub auto_cert: bool,
    pub host_header_rewrite: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AliyunConfig {
    pub access_key_id: String,
    pub access_key_secret: String,
    pub default_ttl: u32,
}

impl Default for AliyunConfig {
    fn default() -> Self {
        Self {
            access_key_id: String::new(),
            access_key_secret: String::new(),
            default_ttl: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CloudflareDnsConfig {
    pub api_token: String,
    pub email: String,
    pub global_api_key: String,
}

impl CloudflareDnsConfig {
    pub fn is_configured(&self) -> bool {
        !self.api_token.trim().is_empty()
            || (!self.email.trim().is_empty() && !self.global_api_key.trim().is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TencentDnsConfig {
    pub secret_id: String,
    pub secret_key: String,
}

impl TencentDnsConfig {
    pub fn is_configured(&self) -> bool {
        !self.secret_id.trim().is_empty() && !self.secret_key.trim().is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HuaweiDnsConfig {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl HuaweiDnsConfig {
    pub fn is_configured(&self) -> bool {
        !self.access_key.trim().is_empty() && !self.secret_key.trim().is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnspodTokenConfig {
    pub token_id: String,
    pub token: String,
}

impl DnspodTokenConfig {
    pub fn is_configured(&self) -> bool {
        !self.token_id.trim().is_empty() && !self.token.trim().is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsProvidersConfig {
    pub cloudflare: CloudflareDnsConfig,
    pub tencent: TencentDnsConfig,
    pub huawei: HuaweiDnsConfig,
    pub dnspod_token: DnspodTokenConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorConfig {
    pub check_interval_ms: u64,
    pub node_refresh_secs: u64,
    pub ping_interval_secs: u64,
    pub default_fail_threshold: u32,
    pub default_cooldown_secs: u64,
    pub external_probe_interval_secs: u64,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            check_interval_ms: 1000,
            node_refresh_secs: 60,
            ping_interval_secs: 120,
            default_fail_threshold: 5,
            default_cooldown_secs: 300,
            external_probe_interval_secs: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeSelectionPolicy {
    pub mode: SelectionMode,
    pub region: RegionFilter,
    pub require_defense: bool,
    pub require_ipv6: bool,
    pub require_quic: bool,
    pub exclude_toowhite: bool,
    pub exclude_nodes: Vec<String>,
    pub weight_latency: f64,
    pub weight_bandwidth: f64,
    pub weight_cpu: f64,
}

impl Default for NodeSelectionPolicy {
    fn default() -> Self {
        Self {
            mode: SelectionMode::Auto,
            region: RegionFilter::Any,
            require_defense: false,
            require_ipv6: false,
            require_quic: false,
            exclude_toowhite: true,
            exclude_nodes: Vec::new(),
            weight_latency: 0.50,
            weight_bandwidth: 0.35,
            weight_cpu: 0.15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleDnsConfig {
    pub enabled: bool,
    pub provider: Option<DnsProviderKind>,
    pub full_domain: String,
    pub root_domain: Option<String>,
    pub record_type: DnsRecordMode,
    pub ttl: Option<u32>,
    pub srv_enabled: bool,
    pub srv_prefix: String,
    pub srv_priority: u16,
    pub srv_weight: u16,
}

impl Default for RuleDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: None,
            full_domain: String::new(),
            root_domain: None,
            record_type: DnsRecordMode::Auto,
            ttl: None,
            srv_enabled: false,
            srv_prefix: "_service._tcp".to_string(),
            srv_priority: 0,
            srv_weight: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RuleFailoverConfig {
    pub fail_threshold: Option<u32>,
    pub cooldown_secs: Option<u64>,
    pub delete_old_before_create: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub port_type: PortType,
    pub local_ip: String,
    pub local_port: u16,
    pub preferred_remote_port: Option<u16>,
    pub band_domain: Option<String>,
    pub protocol: String,
    pub encryption: bool,
    pub compression: bool,
    pub force_https: bool,
    pub force_tls: bool,
    pub extra_params: String,
    pub ip_rule_mode: Option<String>,
    pub ip_rules: Vec<String>,
    pub region_rule_mode: Option<String>,
    pub region_rules: Vec<String>,
    pub selection: NodeSelectionPolicy,
    pub dns: RuleDnsConfig,
    pub tls: RuleTlsConfig,
    pub failover: RuleFailoverConfig,
    pub active_tunnel_id: Option<i64>,
    pub active_tunnel_name: Option<String>,
    pub active_node: Option<String>,
    pub active_remote_port: Option<u16>,
}

impl Default for ManagedRule {
    fn default() -> Self {
        Self {
            id: generate_short_id(),
            name: "tunnel".to_string(),
            enabled: true,
            port_type: PortType::Tcp,
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            preferred_remote_port: None,
            band_domain: None,
            protocol: "tcp".to_string(),
            encryption: false,
            compression: false,
            force_https: false,
            force_tls: false,
            extra_params: String::new(),
            ip_rule_mode: None,
            ip_rules: Vec::new(),
            region_rule_mode: None,
            region_rules: Vec::new(),
            selection: NodeSelectionPolicy::default(),
            dns: RuleDnsConfig::default(),
            tls: RuleTlsConfig::default(),
            failover: RuleFailoverConfig::default(),
            active_tunnel_id: None,
            active_tunnel_name: None,
            active_node: None,
            active_remote_port: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthConfig {
    pub issuer: String,
    pub client_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at_unix: i64,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            issuer: "https://account-api.qzhua.net".to_string(),
            client_id: "019d4334b34972ca9fd41513e5703dfd".to_string(),
            access_token: String::new(),
            refresh_token: String::new(),
            expires_at_unix: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateConfig {
    pub github_repo: String,
    pub github_token: String,
    pub auto_update: bool,
    pub check_interval_hours: u32,
    pub include_prerelease: bool,
    pub mirror_prefix: String,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            github_repo: String::new(),
            github_token: String::new(),
            auto_update: false,
            check_interval_hours: 6,
            include_prerelease: false,
            mirror_prefix: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    pub notify_node_switch: bool,
    pub notify_offline: bool,
    pub notify_online: bool,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            notify_node_switch: true,
            notify_offline: true,
            notify_online: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub listen_addr: String,
    pub web_password: Option<String>,
    pub chmlfrp_base_url: String,
    pub chmlfrp_token: String,
    pub oauth: OAuthConfig,
    pub frpc_path: String,
    pub frpc_config_format: ConfigFormat,
    pub frpc_gogc: u32,
    pub frpc_gomemlimit: String,
    pub aliyun: AliyunConfig,
    pub dns_providers: DnsProvidersConfig,
    pub acme: AcmeConfig,
    pub monitor: MonitorConfig,
    pub update: UpdateConfig,
    pub webhook: WebhookConfig,
    pub rules: Vec<ManagedRule>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:9090".to_string(),
            web_password: None,
            chmlfrp_base_url: "https://cf-v2.uapis.cn".to_string(),
            chmlfrp_token: String::new(),
            oauth: OAuthConfig::default(),
            frpc_path: "frpc".to_string(),
            frpc_config_format: ConfigFormat::Toml,
            frpc_gogc: 20,
            frpc_gomemlimit: "12MiB".to_string(),
            aliyun: AliyunConfig::default(),
            dns_providers: DnsProvidersConfig::default(),
            acme: AcmeConfig::default(),
            monitor: MonitorConfig::default(),
            update: UpdateConfig::default(),
            webhook: WebhookConfig::default(),
            rules: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn has_api_auth(&self) -> bool {
        !self.oauth.access_token.trim().is_empty() || !self.oauth.refresh_token.trim().is_empty()
    }

    pub fn is_dns_provider_configured(&self, kind: DnsProviderKind) -> bool {
        match kind {
            DnsProviderKind::Aliyun => {
                !self.aliyun.access_key_id.trim().is_empty()
                    && !self.aliyun.access_key_secret.trim().is_empty()
            }
            DnsProviderKind::Cloudflare => self.dns_providers.cloudflare.is_configured(),
            DnsProviderKind::Tencent => self.dns_providers.tencent.is_configured(),
            DnsProviderKind::Huawei => self.dns_providers.huawei.is_configured(),
            DnsProviderKind::DnspodToken => self.dns_providers.dnspod_token.is_configured(),
        }
    }

    pub fn configured_dns_providers(&self) -> Vec<DnsProviderKind> {
        DnsProviderKind::ALL
            .into_iter()
            .filter(|&k| self.is_dns_provider_configured(k))
            .collect()
    }

    pub fn has_any_dns_provider(&self) -> bool {
        !self.configured_dns_providers().is_empty()
    }
}

pub fn generate_short_id() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 4] = rng.gen();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

pub fn mask_secret(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}****{}", head, tail)
}

/// Mask secret query parameters (`key`, `access_token`, `token`, `secret`) or trailing hook token
/// inside a webhook URL while keeping the scheme, host, and path recognizable in the Web UI.
pub fn mask_webhook_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((base, query)) = trimmed.split_once('?') {
        let mut masked_any = false;
        let parts: Vec<String> = query
            .split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=') {
                    let kl = k.to_ascii_lowercase();
                    if matches!(kl.as_str(), "key" | "access_token" | "token" | "secret")
                        && !v.is_empty()
                    {
                        masked_any = true;
                        return format!("{}={}", k, mask_secret(v));
                    }
                }
                pair.to_string()
            })
            .collect();
        if masked_any {
            return format!("{}?{}", base, parts.join("&"));
        }
    }
    if let Some((scheme_rest, host_and_path)) = trimmed.split_once("://") {
        if let Some(slash_idx) = host_and_path.rfind('/') {
            let prefix = &host_and_path[..=slash_idx];
            let last_seg = &host_and_path[slash_idx + 1..];
            if !last_seg.is_empty() && last_seg.chars().count() > 8 {
                return format!("{}://{}{}", scheme_rest, prefix, mask_secret(last_seg));
            }
        }
    }
    mask_secret(trimmed)
}

#[derive(Clone)]
pub struct ConfigStore {
    path: PathBuf,
    runtime_dir: PathBuf,
    certs_dir: PathBuf,
    inner: Arc<RwLock<AppConfig>>,
    refresh_lock: Arc<Mutex<()>>,
}

impl ConfigStore {
    pub async fn load_or_init(path: PathBuf) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        tokio::fs::create_dir_all(&parent)
            .await
            .with_context(|| format!("failed to create config directory {}", parent.display()))?;

        let runtime_dir = parent.join("runtime");
        tokio::fs::create_dir_all(&runtime_dir)
            .await
            .with_context(|| {
                format!(
                    "failed to create runtime directory {}",
                    runtime_dir.display()
                )
            })?;

        let certs_dir = parent.join("certs");
        tokio::fs::create_dir_all(&certs_dir)
            .await
            .with_context(|| {
                format!("failed to create certs directory {}", certs_dir.display())
            })?;

        let cfg = if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            let content = tokio::fs::read_to_string(&path)
                .await
                .with_context(|| format!("failed to read config {}", path.display()))?;
            serde_json::from_str::<AppConfig>(&content)
                .with_context(|| format!("failed to parse config {}", path.display()))?
        } else {
            let default_cfg = AppConfig::default();
            write_config_atomic(&path, &default_cfg).await?;
            default_cfg
        };

        Ok(Self {
            path,
            runtime_dir,
            certs_dir,
            inner: Arc::new(RwLock::new(cfg)),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn certs_dir(&self) -> &Path {
        &self.certs_dir
    }

    pub fn refresh_lock(&self) -> &Arc<Mutex<()>> {
        &self.refresh_lock
    }

    pub async fn get(&self) -> AppConfig {
        self.inner.read().await.clone()
    }

    pub async fn update<F>(&self, f: F) -> Result<AppConfig>
    where
        F: FnOnce(&mut AppConfig) -> Result<()>,
    {
        let mut guard = self.inner.write().await;
        f(&mut guard)?;
        write_config_atomic(&self.path, &guard).await?;
        Ok(guard.clone())
    }
}

async fn write_config_atomic(path: &Path, cfg: &AppConfig) -> Result<()> {
    let serialized = serde_json::to_string_pretty(cfg)?;
    let tmp_path = path.with_extension("json.tmp");
    tokio::fs::write(&tmp_path, serialized.as_bytes())
        .await
        .with_context(|| format!("failed to write temp config {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        tokio::fs::set_permissions(&tmp_path, perms).await?;
    }

    tokio::fs::rename(&tmp_path, path)
        .await
        .with_context(|| format!("failed to rename config to {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_config_backward_compat_without_oauth() {
        let old_json = r#"{"listen_addr":"127.0.0.1:9090","chmlfrp_token":"abc123"}"#;
        let cfg: AppConfig = serde_json::from_str(old_json).unwrap();
        assert_eq!(cfg.chmlfrp_token, "abc123");
        assert_eq!(cfg.oauth.issuer, "https://account-api.qzhua.net");
        assert_eq!(cfg.oauth.client_id, "019d4334b34972ca9fd41513e5703dfd");
        assert_eq!(cfg.acme.environment, AcmeEnvironment::Production);
        assert_eq!(cfg.acme.renew_before_days, 30);
        assert_eq!(cfg.update.check_interval_hours, 6);
        assert!(!cfg.update.auto_update);
        assert!(!cfg.webhook.enabled);
        assert!(cfg.webhook.url.is_empty());
        assert!(cfg.webhook.notify_node_switch);
        assert!(cfg.webhook.notify_offline);
        assert!(cfg.webhook.notify_online);
        assert!(!cfg.has_api_auth());
    }

    #[test]
    fn managed_rule_backward_compat_without_tls() {
        let old_rule = r#"{"id":"r1","name":"web","port_type":"https","local_port":8080}"#;
        let rule: ManagedRule = serde_json::from_str(old_rule).unwrap();
        assert_eq!(rule.port_type, PortType::Https);
        assert!(!rule.tls.auto_cert);
        assert!(rule.tls.host_header_rewrite.is_none());
    }

    #[test]
    fn deserialize_frontend_rule_payload_auto_and_pinned() {
        let auto_payload = r#"{
            "id":"new","name":"ssh","enabled":true,"port_type":"tcp",
            "local_ip":"127.0.0.1","local_port":22,"preferred_remote_port":22222,
            "band_domain":null,"protocol":"tcp","encryption":false,"compression":false,
            "force_https":false,"force_tls":false,"extra_params":"",
            "selection":{"mode":{"mode":"auto"},"region":"china_only","require_defense":false,"require_ipv6":false,"require_quic":false,"exclude_toowhite":true,"exclude_nodes":[]},
            "dns":{"enabled":true,"full_domain":"ssh.example.com","root_domain":null,"record_type":"auto","ttl":null,"srv_enabled":false,"srv_prefix":"_service._tcp"},
            "tls":{"auto_cert":false,"host_header_rewrite":null},
            "failover":{"delete_old_before_create":false}
        }"#;
        let r1: ManagedRule = serde_json::from_str(auto_payload).unwrap();
        assert_eq!(r1.selection.mode, SelectionMode::Auto);
        assert_eq!(r1.preferred_remote_port, Some(22222));

        let pinned_payload = r#"{
            "id":"new","name":"pin","enabled":true,"port_type":"tcp",
            "local_ip":"127.0.0.1","local_port":80,"preferred_remote_port":null,
            "selection":{"mode":{"mode":"pinned","node":"英国伦敦"},"region":"any"}
        }"#;
        let r2: ManagedRule = serde_json::from_str(pinned_payload).unwrap();
        assert_eq!(r2.selection.mode, SelectionMode::Pinned("英国伦敦".into()));
    }
}
