#![allow(clippy::too_many_arguments)]

use crate::aliyun_dns::{
    aliyun_percent_encode, format_acme_challenge_rr, format_srv_rr, format_srv_target,
    select_dns_target, split_domain, AliyunDnsClient,
};
use crate::chmlfrp::NodeInfo;
use crate::config::{
    AppConfig, CloudflareDnsConfig, DnsProviderKind, DnspodTokenConfig, HuaweiDnsConfig,
    ManagedRule, TencentDnsConfig,
};
use crate::dns_providers_ext::{
    AliyunEsaClient, BaiduDnsClient, DnslaClient, NamesiloClient, PorkbunClient, TencentEoClient,
    VercelDnsClient, VolcengineDnsClient,
};
use anyhow::{anyhow, Context, Result};
use chrono::{TimeZone, Utc};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method};
use ring::digest::{digest, SHA256};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const CLOUDFLARE_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const TENCENT_DNSPOD_HOST: &str = "dnspod.tencentcloudapi.com";
const TENCENT_DNSPOD_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com/";
const TENCENT_DNSPOD_VERSION: &str = "2021-03-23";
const HUAWEI_DEFAULT_HOST: &str = "dns.myhuaweicloud.com";
const DNSPOD_LEGACY_BASE: &str = "https://dnsapi.cn";
const USER_AGENT_STR: &str = "chmlfrp-lite/0.1.12 (https://github.com/innboom/chmlfrp-lite)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsDomainSummary {
    #[serde(rename = "DomainName")]
    pub domain_name: String,
    #[serde(rename = "DomainId", default)]
    pub domain_id: String,
    #[serde(rename = "RecordCount", default)]
    pub record_count: u64,
    pub provider: DnsProviderKind,
    pub provider_label: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordItem {
    #[serde(rename = "RecordId")]
    pub record_id: String,
    #[serde(rename = "DomainName")]
    pub domain_name: String,
    #[serde(rename = "RR")]
    pub rr: String,
    #[serde(rename = "Type")]
    pub record_type: String,
    #[serde(rename = "Value")]
    pub value: String,
    #[serde(rename = "TTL")]
    pub ttl: u32,
    #[serde(rename = "Status", default)]
    pub status: String,
    #[serde(rename = "Priority", default)]
    pub priority: Option<u16>,
    pub provider: DnsProviderKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeRecordId {
    pub provider: DnsProviderKind,
    pub scope: String,
    pub raw_id: String,
}

pub fn encode_composite_id(provider: DnsProviderKind, scope: &str, raw_id: &str) -> String {
    let prefix = match provider {
        DnsProviderKind::Aliyun => return format!("ali~{}", raw_id),
        DnsProviderKind::AliyunEsa => "esa",
        DnsProviderKind::Cloudflare => "cf",
        DnsProviderKind::Tencent => "tc",
        DnsProviderKind::TencentEo => "teo",
        DnsProviderKind::Huawei => "hw",
        DnsProviderKind::Volcengine => "volc",
        DnsProviderKind::Baidu => "bd",
        DnsProviderKind::DnspodToken => "dp",
        DnsProviderKind::Dnsla => "dla",
        DnsProviderKind::Namesilo => "nsl",
        DnsProviderKind::Porkbun => "pkb",
        DnsProviderKind::Vercel => "vcl",
    };
    format!("{}~{}~{}", prefix, scope, raw_id)
}

pub fn decode_composite_id(composite: &str) -> Result<CompositeRecordId> {
    let trimmed = composite.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty DNS record_id"));
    }
    if !trimmed.contains('~') {
        return Ok(CompositeRecordId {
            provider: DnsProviderKind::Aliyun,
            scope: String::new(),
            raw_id: trimmed.to_string(),
        });
    }
    let mut parts = trimmed.splitn(3, '~');
    let prefix = parts.next().unwrap_or_default();
    match prefix {
        "ali" => {
            let raw = parts.next().unwrap_or_default();
            if raw.is_empty() {
                return Err(anyhow!("invalid Aliyun record_id '{}'", trimmed));
            }
            Ok(CompositeRecordId {
                provider: DnsProviderKind::Aliyun,
                scope: String::new(),
                raw_id: raw.to_string(),
            })
        }
        "esa" | "cf" | "tc" | "teo" | "hw" | "volc" | "bd" | "dp" | "dla" | "nsl" | "pkb"
        | "vcl" => {
            let scope = parts.next().unwrap_or_default();
            let raw = parts.next().unwrap_or_default();
            if scope.is_empty() || raw.is_empty() {
                return Err(anyhow!("invalid composite record_id '{}'", trimmed));
            }
            let provider = match prefix {
                "esa" => DnsProviderKind::AliyunEsa,
                "cf" => DnsProviderKind::Cloudflare,
                "tc" => DnsProviderKind::Tencent,
                "teo" => DnsProviderKind::TencentEo,
                "hw" => DnsProviderKind::Huawei,
                "volc" => DnsProviderKind::Volcengine,
                "bd" => DnsProviderKind::Baidu,
                "dp" => DnsProviderKind::DnspodToken,
                "dla" => DnsProviderKind::Dnsla,
                "nsl" => DnsProviderKind::Namesilo,
                "pkb" => DnsProviderKind::Porkbun,
                "vcl" => DnsProviderKind::Vercel,
                _ => unreachable!(),
            };
            Ok(CompositeRecordId {
                provider,
                scope: scope.to_string(),
                raw_id: raw.to_string(),
            })
        }
        _ => Err(anyhow!("unknown DNS provider prefix in record_id '{}'", trimmed)),
    }
}

pub(crate) fn build_http_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(18))
        .user_agent(USER_AGENT_STR)
        .build()
        .context("failed to initialize DNS HTTP client")
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_lower(digest(&SHA256, data).as_ref())
}

pub(crate) fn hmac_sha256(key_bytes: &[u8], msg: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    hmac::sign(&key, msg).as_ref().to_vec()
}

pub fn fqdn_to_rr(fqdn: &str, root_domain: &str) -> String {
    let f = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let r = root_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if f.is_empty() || f == r {
        "@".to_string()
    } else if let Some(prefix) = f.strip_suffix(&format!(".{}", r)) {
        if prefix.is_empty() {
            "@".to_string()
        } else {
            prefix.to_string()
        }
    } else {
        f
    }
}

pub fn rr_to_fqdn(rr: &str, root_domain: &str) -> String {
    let clean_rr = rr.trim().trim_end_matches('.');
    let clean_root = root_domain.trim().trim_end_matches('.');
    if clean_rr.is_empty() || clean_rr == "@" {
        clean_root.to_string()
    } else if clean_rr.eq_ignore_ascii_case(clean_root)
        || clean_rr
            .to_ascii_lowercase()
            .ends_with(&format!(".{}", clean_root.to_ascii_lowercase()))
    {
        clean_rr.to_string()
    } else {
        format!("{}.{}", clean_rr, clean_root)
    }
}

fn normalize_record_value_for_cmp(record_type: &str, val: &str) -> String {
    let t = val.trim();
    if record_type.eq_ignore_ascii_case("TXT") {
        t.trim_matches('"').trim().to_string()
    } else if matches!(
        record_type.to_ascii_uppercase().as_str(),
        "CNAME" | "SRV" | "MX" | "NS"
    ) {
        t.trim_end_matches('.').to_ascii_lowercase()
    } else {
        t.to_string()
    }
}

pub(crate) fn parse_srv_value(
    value: &str,
    fallback_prio: Option<u16>,
) -> Result<(u16, u16, u16, String)> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() == 4 {
        let prio = parts[0]
            .parse::<u16>()
            .with_context(|| format!("invalid SRV priority in '{}'", value))?;
        let weight = parts[1]
            .parse::<u16>()
            .with_context(|| format!("invalid SRV weight in '{}'", value))?;
        let port = parts[2]
            .parse::<u16>()
            .with_context(|| format!("invalid SRV port in '{}'", value))?;
        let target = parts[3].trim_end_matches('.').to_string();
        return Ok((prio, weight, port, target));
    }
    if parts.len() == 3 {
        let prio = fallback_prio.unwrap_or(0);
        let weight = parts[0]
            .parse::<u16>()
            .with_context(|| format!("invalid SRV weight in '{}'", value))?;
        let port = parts[1]
            .parse::<u16>()
            .with_context(|| format!("invalid SRV port in '{}'", value))?;
        let target = parts[2].trim_end_matches('.').to_string();
        return Ok((prio, weight, port, target));
    }
    Err(anyhow!(
        "SRV 记录值格式应为 '优先级 权重 端口 目标域名'（例如 '0 5 25565 mc.example.com'），当前为 '{}'",
        value
    ))
}

// ============================================================================
// 1. Cloudflare DNS API v4
// ============================================================================

#[derive(Clone)]
pub struct CloudflareDnsClient {
    http: Client,
    cfg: CloudflareDnsConfig,
}

impl CloudflareDnsClient {
    pub fn new(cfg: &CloudflareDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!(
                "Cloudflare DNS 未配置 API Token（或 Email + Global API Key）"
            ));
        }
        Ok(Self {
            http: build_http_client()?,
            cfg: cfg.clone(),
        })
    }

    fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        if !self.cfg.api_token.trim().is_empty() {
            let val = format!("Bearer {}", self.cfg.api_token.trim());
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&val).context("invalid Cloudflare API Token characters")?,
            );
        } else {
            headers.insert(
                "X-Auth-Email",
                HeaderValue::from_str(self.cfg.email.trim())
                    .context("invalid Cloudflare Email")?,
            );
            headers.insert(
                "X-Auth-Key",
                HeaderValue::from_str(self.cfg.global_api_key.trim())
                    .context("invalid Cloudflare Global API Key")?,
            );
        }
        Ok(headers)
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{}", CLOUDFLARE_API_BASE, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .headers(self.auth_headers()?);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("Cloudflare DNS {} {} network error", method, path))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "Cloudflare DNS {} {} invalid JSON (HTTP {}): {}",
                method, path, status, text
            )
        })?;
        let success = json
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(status.is_success());
        if !success || !status.is_success() {
            let errs = json
                .get("errors")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|e| {
                            let code = e.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
                            let msg = e
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("unknown error");
                            format!("[{}] {}", code, msg)
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| text.clone());
            return Err(anyhow!("Cloudflare DNS {} failed: {}", path, errs));
        }
        Ok(json)
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .request_json(Method::GET, "/zones", &[("per_page", "50")], None)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("result").and_then(|v| v.as_array()) {
            for z in arr {
                let name = z
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let id = z
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if !name.is_empty() && !id.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: 0,
                        provider: DnsProviderKind::Cloudflare,
                        provider_label: DnsProviderKind::Cloudflare.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_zone_id(&self, domain_name: &str) -> Result<String> {
        let clean = domain_name.trim().trim_end_matches('.');
        let json = self
            .request_json(
                Method::GET,
                "/zones",
                &[("name", clean), ("per_page", "50")],
                None,
            )
            .await?;
        if let Some(arr) = json.get("result").and_then(|v| v.as_array()) {
            for z in arr {
                let name = z.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let id = z.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                if name.eq_ignore_ascii_case(clean) && !id.is_empty() {
                    return Ok(id.to_string());
                }
            }
        }
        Err(anyhow!(
            "Cloudflare 账户下未找到主域名 '{}'（请确认 Token 拥有该 Zone 的 DNS 编辑权限）",
            clean
        ))
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zone_id = self.resolve_zone_id(clean_domain).await?;
        let path = format!("/zones/{}/dns_records", zone_id);

        let mut query: Vec<(&str, String)> = vec![("per_page", "100".to_string())];
        if let Some(rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("name", rr_to_fqdn(rr, clean_domain)));
        }
        let query_refs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let json = self
            .request_json(Method::GET, &path, &query_refs, None)
            .await?;

        let mut out = Vec::new();
        if let Some(arr) = json.get("result").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let ttl = r.get("ttl").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
                let proxied = r.get("proxied").and_then(|v| v.as_bool()).unwrap_or(false);
                let prio = r
                    .get("priority")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                let value = if rtype == "SRV" {
                    if let Some(data) = r.get("data") {
                        let p = data.get("priority").and_then(|v| v.as_u64()).unwrap_or(0);
                        let w = data.get("weight").and_then(|v| v.as_u64()).unwrap_or(0);
                        let port = data.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                        let target = data
                            .get("target")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        format!("{} {} {} {}", p, w, port, target)
                    } else {
                        r.get("content")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string()
                    }
                } else {
                    r.get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string()
                };

                let rr = fqdn_to_rr(name, clean_domain);
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Cloudflare, &zone_id, raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status: if proxied {
                        "PROXIED".to_string()
                    } else {
                        "ENABLE".to_string()
                    },
                    priority: prio,
                    provider: DnsProviderKind::Cloudflare,
                });
            }
        }
        Ok(out)
    }

    fn build_record_payload(
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<serde_json::Value> {
        let rtype = record_type.trim().to_ascii_uppercase();
        let fqdn = rr_to_fqdn(rr, domain_name);
        let cf_ttl = if ttl <= 1 { 1 } else { ttl.clamp(60, 86400) };

        if rtype == "SRV" {
            let (prio, weight, port, target) = parse_srv_value(value, priority)?;
            return Ok(serde_json::json!({
                "type": "SRV",
                "name": fqdn,
                "ttl": cf_ttl,
                "data": {
                    "priority": prio,
                    "weight": weight,
                    "port": port,
                    "target": target,
                }
            }));
        }

        if rtype == "MX" {
            return Ok(serde_json::json!({
                "type": "MX",
                "name": fqdn,
                "content": value.trim().trim_end_matches('.'),
                "ttl": cf_ttl,
                "priority": priority.unwrap_or(10),
            }));
        }

        let content = if rtype == "CNAME" {
            value.trim().trim_end_matches('.').to_string()
        } else {
            value.trim().to_string()
        };

        let mut body = serde_json::json!({
            "type": rtype,
            "name": fqdn,
            "content": content,
            "ttl": cf_ttl,
        });
        if matches!(rtype.as_str(), "A" | "AAAA" | "CNAME") {
            body["proxied"] = serde_json::Value::Bool(false);
        }
        Ok(body)
    }

    pub async fn add_domain_record(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<String> {
        let zone_id = self.resolve_zone_id(domain_name).await?;
        let payload = Self::build_record_payload(domain_name, rr, record_type, value, ttl, priority)?;
        let path = format!("/zones/{}/dns_records", zone_id);
        let json = self
            .request_json(Method::POST, &path, &[], Some(payload))
            .await?;
        let raw_id = json
            .pointer("/result/id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        Ok(encode_composite_id(
            DnsProviderKind::Cloudflare,
            &zone_id,
            raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        zone_id: &str,
        raw_record_id: &str,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let payload = Self::build_record_payload(domain_name, rr, record_type, value, ttl, priority)?;
        let path = format!("/zones/{}/dns_records/{}", zone_id, raw_record_id);
        self.request_json(Method::PUT, &path, &[], Some(payload))
            .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, zone_id: &str, raw_record_id: &str) -> Result<()> {
        let path = format!("/zones/{}/dns_records/{}", zone_id, raw_record_id);
        self.request_json(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }
}

// ============================================================================
// 2. Tencent Cloud DNSPod API v3 (TC3-HMAC-SHA256)
// ============================================================================

pub fn sign_tencent_tc3(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    action: &str,
    timestamp: i64,
    payload: &str,
) -> Result<String> {
    let dt = Utc
        .timestamp_opt(timestamp, 0)
        .single()
        .ok_or_else(|| anyhow!("invalid timestamp {}", timestamp))?;
    let date = dt.format("%Y-%m-%d").to_string();
    let content_type = "application/json; charset=utf-8";
    let canonical_headers = format!(
        "content-type:{}\nhost:{}\nx-tc-action:{}\n",
        content_type,
        host,
        action.to_ascii_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let hashed_payload = sha256_hex(payload.as_bytes());
    let canonical_request = format!(
        "POST\n/\n\n{}\n{}\n{}",
        canonical_headers, signed_headers, hashed_payload
    );

    let credential_scope = format!("{}/{}/tc3_request", date, service);
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{}\n{}\n{}",
        timestamp,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let secret_date = hmac_sha256(format!("TC3{}", secret_key).as_bytes(), date.as_bytes());
    let secret_service = hmac_sha256(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex_lower(&hmac_sha256(&secret_signing, string_to_sign.as_bytes()));

    Ok(format!(
        "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        secret_id, credential_scope, signed_headers, signature
    ))
}

#[derive(Clone)]
pub struct TencentDnsClient {
    http: Client,
    secret_id: String,
    secret_key: String,
}

impl TencentDnsClient {
    pub fn new(cfg: &TencentDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("腾讯云 DNS SecretId / SecretKey 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            secret_id: cfg.secret_id.trim().to_string(),
            secret_key: cfg.secret_key.trim().to_string(),
        })
    }

    async fn call_action(
        &self,
        action: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let payload = serde_json::to_string(body)?;
        let timestamp = Utc::now().timestamp();
        let auth = sign_tencent_tc3(
            &self.secret_id,
            &self.secret_key,
            "dnspod",
            TENCENT_DNSPOD_HOST,
            action,
            timestamp,
            &payload,
        )?;

        let resp = self
            .http
            .post(TENCENT_DNSPOD_ENDPOINT)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .header("Host", TENCENT_DNSPOD_HOST)
            .header(AUTHORIZATION, auth)
            .header("X-TC-Action", action)
            .header("X-TC-Version", TENCENT_DNSPOD_VERSION)
            .header("X-TC-Timestamp", timestamp.to_string())
            .body(payload)
            .send()
            .await
            .with_context(|| format!("Tencent Cloud DNSPod {} network error", action))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "Tencent Cloud DNSPod {} invalid JSON (HTTP {}): {}",
                action, status, text
            )
        })?;

        let response_obj = json
            .get("Response")
            .cloned()
            .ok_or_else(|| anyhow!("Tencent Cloud DNSPod {} missing Response: {}", action, text))?;

        if let Some(err) = response_obj.get("Error") {
            let code = err.get("Code").and_then(|v| v.as_str()).unwrap_or("Unknown");
            let msg = err
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!(
                "Tencent Cloud DNSPod {} failed [{}]: {}",
                action,
                code,
                msg
            ));
        }
        Ok(response_obj)
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let res = match self
            .call_action(
                "DescribeDomainList",
                &serde_json::json!({ "Type": "ALL", "Offset": 0, "Limit": 100 }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) if e.to_string().contains("NoDataOfDomain") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        if let Some(arr) = res.get("DomainList").and_then(|v| v.as_array()) {
            for d in arr {
                let name = d
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let id = d
                    .get("DomainId")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let count = d.get("RecordCount").and_then(|v| v.as_u64()).unwrap_or(0);
                if !name.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: count,
                        provider: DnsProviderKind::Tencent,
                        provider_label: DnsProviderKind::Tencent.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let mut body = serde_json::json!({
            "Domain": clean_domain,
            "Limit": 500,
        });
        if let Some(rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
            body["Subdomain"] = serde_json::Value::String(rr.to_string());
        }

        let res = match self.call_action("DescribeRecordList", &body).await {
            Ok(v) => v,
            Err(e) if e.to_string().contains("NoDataOfRecord") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };

        let mut out = Vec::new();
        if let Some(arr) = res.get("RecordList").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r
                    .get("RecordId")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let rr = r
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("@")
                    .to_string();
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("Type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let value = r
                    .get("Value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("TTL").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let status = r
                    .get("Status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ENABLE")
                    .to_string();
                let prio = r.get("MX").and_then(|v| v.as_u64()).map(|n| n as u16);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Tencent, clean_domain, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status,
                    priority: prio,
                    provider: DnsProviderKind::Tencent,
                });
            }
        }
        Ok(out)
    }

    async fn create_or_modify(
        &self,
        action: &str,
        record_id: Option<u64>,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<serde_json::Value> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let mut try_ttl = ttl.max(1);
        let mut line = "默认";

        for attempt in 0..3 {
            let mut body = serde_json::json!({
                "Domain": clean_domain,
                "SubDomain": if rr.trim().is_empty() { "@" } else { rr.trim() },
                "RecordType": rtype,
                "RecordLine": line,
                "Value": value.trim(),
                "TTL": try_ttl,
            });
            if let Some(id) = record_id {
                body["RecordId"] = serde_json::json!(id);
            }
            if rtype == "MX" || priority.is_some() {
                body["MX"] = serde_json::json!(priority.unwrap_or(10));
            }

            match self.call_action(action, &body).await {
                Ok(res) => return Ok(res),
                Err(e) if attempt < 2 => {
                    let msg = e.to_string();
                    if (msg.contains("TTL") || msg.contains("Ttl")) && try_ttl < 600 {
                        try_ttl = 600;
                        continue;
                    }
                    if (msg.contains("Line") || msg.contains("线路")) && line == "默认" {
                        line = "Default";
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(anyhow!("Tencent Cloud DNSPod {} exhausted retries", action))
    }

    pub async fn add_domain_record(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<String> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let res = self
            .create_or_modify(
                "CreateRecord",
                None,
                clean_domain,
                rr,
                record_type,
                value,
                ttl,
                priority,
            )
            .await?;
        let raw_id = res
            .get("RecordId")
            .and_then(|v| v.as_u64())
            .map(|n| n.to_string())
            .unwrap_or_default();
        Ok(encode_composite_id(
            DnsProviderKind::Tencent,
            clean_domain,
            &raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        domain_name: &str,
        raw_record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let id_num = raw_record_id
            .parse::<u64>()
            .with_context(|| format!("invalid Tencent RecordId '{}'", raw_record_id))?;
        self.create_or_modify(
            "ModifyRecord",
            Some(id_num),
            domain_name,
            rr,
            record_type,
            value,
            ttl,
            priority,
        )
        .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let id_num = raw_record_id
            .parse::<u64>()
            .with_context(|| format!("invalid Tencent RecordId '{}'", raw_record_id))?;
        let body = serde_json::json!({
            "Domain": domain_name.trim().trim_end_matches('.'),
            "RecordId": id_num,
        });
        self.call_action("DeleteRecord", &body).await?;
        Ok(())
    }
}

// ============================================================================
// 3. Huawei Cloud DNS API v2 (SDK-HMAC-SHA256)
// ============================================================================

pub fn sign_huawei_apig(
    ak: &str,
    sk: &str,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    host: &str,
    sdk_date: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> String {
    let clean_path = if path.is_empty() { "/" } else { path };
    let encoded_segments: Vec<String> = clean_path
        .split('/')
        .map(aliyun_percent_encode)
        .collect();
    let mut canonical_uri = encoded_segments.join("/");
    if !canonical_uri.starts_with('/') {
        canonical_uri.insert(0, '/');
    }
    if !canonical_uri.ends_with('/') {
        canonical_uri.push('/');
    }

    let mut encoded_query: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (aliyun_percent_encode(k), aliyun_percent_encode(v)))
        .collect();
    encoded_query.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let canonical_query = encoded_query
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");

    let mut headers: Vec<(&str, String)> = vec![
        ("host", host.trim().to_string()),
        ("x-sdk-date", sdk_date.trim().to_string()),
    ];
    if let Some(ct) = content_type.map(str::trim).filter(|s| !s.is_empty()) {
        headers.push(("content-type", ct.to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_headers = headers
        .iter()
        .map(|(k, v)| format!("{}:{}\n", k, v))
        .collect::<String>();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

    let hashed_payload = sha256_hex(body);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        hashed_payload
    );

    let string_to_sign = format!(
        "SDK-HMAC-SHA256\n{}\n{}",
        sdk_date.trim(),
        sha256_hex(canonical_request.as_bytes())
    );
    let sig = hex_lower(&hmac_sha256(sk.as_bytes(), string_to_sign.as_bytes()));
    format!(
        "SDK-HMAC-SHA256 Access={}, SignedHeaders={}, Signature={}",
        ak.trim(),
        signed_headers,
        sig
    )
}

#[derive(Clone)]
pub struct HuaweiDnsClient {
    http: Client,
    ak: String,
    sk: String,
    host: String,
}

impl HuaweiDnsClient {
    pub fn new(cfg: &HuaweiDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("华为云 DNS Access Key (AK) / Secret Key (SK) 未配置"));
        }
        let region = cfg.region.trim();
        let host = if region.is_empty() {
            HUAWEI_DEFAULT_HOST.to_string()
        } else if region.contains('.') {
            region
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_string()
        } else {
            format!("dns.{}.myhuaweicloud.com", region)
        };
        Ok(Self {
            http: build_http_client()?,
            ak: cfg.access_key.trim().to_string(),
            sk: cfg.secret_key.trim().to_string(),
            host,
        })
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let payload_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let ct = if body.is_some() {
            Some("application/json")
        } else {
            None
        };
        let sdk_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let auth = sign_huawei_apig(
            &self.ak,
            &self.sk,
            method.as_str(),
            path,
            query,
            &self.host,
            &sdk_date,
            ct,
            &payload_bytes,
        );

        let mut url = format!("https://{}{}", self.host, path);
        if !query.is_empty() {
            let qs = query
                .iter()
                .map(|(k, v)| format!("{}={}", aliyun_percent_encode(k), aliyun_percent_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            url.push('?');
            url.push_str(&qs);
        }

        let mut req = self
            .http
            .request(method.clone(), &url)
            .header("Host", &self.host)
            .header("X-Sdk-Date", &sdk_date)
            .header(AUTHORIZATION, auth);
        if let Some(c) = ct {
            req = req.header(CONTENT_TYPE, c).body(payload_bytes);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("Huawei Cloud DNS {} {} network error", method, path))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(anyhow!(
                "Huawei Cloud DNS {} {} HTTP {}: {}",
                method,
                path,
                status,
                text
            ));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::json!({}));
        }
        serde_json::from_str(&text).with_context(|| {
            format!(
                "Huawei Cloud DNS {} {} invalid JSON: {}",
                method, path, text
            )
        })
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .request_json(
                Method::GET,
                "/v2/zones",
                &[("type", "public"), ("limit", "100")],
                None,
            )
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("zones").and_then(|v| v.as_array()) {
            for z in arr {
                let name = z
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_string();
                let id = z
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let count = z.get("record_num").and_then(|v| v.as_u64()).unwrap_or(0);
                if !name.is_empty() && !id.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: count,
                        provider: DnsProviderKind::Huawei,
                        provider_label: DnsProviderKind::Huawei.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_zone_id(&self, domain_name: &str) -> Result<String> {
        let clean = domain_name.trim().trim_end_matches('.');
        let domains = self.describe_domains().await?;
        domains
            .into_iter()
            .find(|d| d.domain_name.eq_ignore_ascii_case(clean))
            .map(|d| d.domain_id)
            .ok_or_else(|| anyhow!("华为云公网 DNS 下未找到主域名 '{}'", clean))
    }

    fn format_huawei_record_value(record_type: &str, value: &str, priority: Option<u16>) -> String {
        let rtype = record_type.trim().to_ascii_uppercase();
        let v = value.trim();
        match rtype.as_str() {
            "TXT" => {
                if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                    v.to_string()
                } else {
                    format!("\"{}\"", v.replace(['\\', '"'], ""))
                }
            }
            "MX" => {
                let first_is_num = v
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.parse::<u16>().ok())
                    .is_some();
                if first_is_num {
                    v.to_string()
                } else {
                    format!("{} {}", priority.unwrap_or(10), v)
                }
            }
            _ => v.to_string(),
        }
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zone_id = self.resolve_zone_id(clean_domain).await?;
        let path = format!("/v2/zones/{}/recordsets", zone_id);
        let json = self
            .request_json(Method::GET, &path, &[("limit", "500")], None)
            .await?;

        let mut out = Vec::new();
        if let Some(arr) = json.get("recordsets").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").and_then(|v| v.as_str()).unwrap_or_default();
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                if rtype == "SOA" {
                    continue;
                }
                let rr = fqdn_to_rr(name, clean_domain);
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let ttl = r.get("ttl").and_then(|v| v.as_u64()).unwrap_or(300) as u32;
                let raw_status = r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ACTIVE");
                let status = if raw_status.eq_ignore_ascii_case("ACTIVE") {
                    "ENABLE".to_string()
                } else {
                    raw_status.to_string()
                };
                let records_vec: Vec<String> = r
                    .get("records")
                    .and_then(|v| v.as_array())
                    .map(|list| {
                        list.iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| {
                                if rtype == "TXT" {
                                    s.trim().trim_matches('"').to_string()
                                } else {
                                    s.trim().trim_end_matches('.').to_string()
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let value = records_vec.join(", ");

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Huawei, &zone_id, raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status,
                    priority: None,
                    provider: DnsProviderKind::Huawei,
                });
            }
        }
        Ok(out)
    }

    pub async fn add_domain_record(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<String> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zone_id = self.resolve_zone_id(clean_domain).await?;
        let rtype = record_type.trim().to_ascii_uppercase();
        let fqdn_dot = format!("{}.", rr_to_fqdn(rr, clean_domain).trim_end_matches('.'));
        let formatted_val = Self::format_huawei_record_value(&rtype, value, priority);

        // Huawei groups identical (name, type) into a single Recordset; merge multi-TXT challenges cleanly.
        if rtype == "TXT" {
            let list_path = format!("/v2/zones/{}/recordsets", zone_id);
            if let Ok(existing_json) = self
                .request_json(
                    Method::GET,
                    &list_path,
                    &[("name", fqdn_dot.as_str()), ("type", "TXT")],
                    None,
                )
                .await
            {
                if let Some(existing) = existing_json
                    .get("recordsets")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter().find(|item| {
                            item.get("name")
                                .and_then(|n| n.as_str())
                                .map(|n| n.eq_ignore_ascii_case(&fqdn_dot))
                                .unwrap_or(false)
                        })
                    })
                {
                    if let Some(existing_id) = existing.get("id").and_then(|v| v.as_str()) {
                        let mut recs: Vec<String> = existing
                            .get("records")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !recs.contains(&formatted_val) {
                            recs.push(formatted_val);
                        }
                        let put_path = format!("/v2/zones/{}/recordsets/{}", zone_id, existing_id);
                        let body = serde_json::json!({
                            "name": fqdn_dot,
                            "type": "TXT",
                            "ttl": ttl.max(1),
                            "records": recs,
                        });
                        self.request_json(Method::PUT, &put_path, &[], Some(&body))
                            .await?;
                        return Ok(encode_composite_id(
                            DnsProviderKind::Huawei,
                            &zone_id,
                            existing_id,
                        ));
                    }
                }
            }
        }

        let path = format!("/v2/zones/{}/recordsets", zone_id);
        let body = serde_json::json!({
            "name": fqdn_dot,
            "type": rtype,
            "ttl": ttl.max(1),
            "records": [formatted_val],
        });
        let json = self
            .request_json(Method::POST, &path, &[], Some(&body))
            .await?;
        let raw_id = json.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        Ok(encode_composite_id(
            DnsProviderKind::Huawei,
            &zone_id,
            raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        zone_id: &str,
        raw_record_id: &str,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let fqdn_dot = format!("{}.", rr_to_fqdn(rr, clean_domain).trim_end_matches('.'));
        let formatted_val = Self::format_huawei_record_value(&rtype, value, priority);
        let path = format!("/v2/zones/{}/recordsets/{}", zone_id, raw_record_id);
        let body = serde_json::json!({
            "name": fqdn_dot,
            "type": rtype,
            "ttl": ttl.max(1),
            "records": [formatted_val],
        });
        self.request_json(Method::PUT, &path, &[], Some(&body))
            .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, zone_id: &str, raw_record_id: &str) -> Result<()> {
        let path = format!("/v2/zones/{}/recordsets/{}", zone_id, raw_record_id);
        match self.request_json(Method::DELETE, &path, &[], None).await {
            Ok(_) => Ok(()),
            Err(e) if e.to_string().contains("HTTP 404") => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ============================================================================
// 4. DNSPod Classic Token API (dnsapi.cn)
// ============================================================================

#[derive(Clone)]
pub struct DnspodTokenClient {
    http: Client,
    login_token: String,
}

impl DnspodTokenClient {
    pub fn new(cfg: &DnspodTokenConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("DNSPod Token ID / Token 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            login_token: format!("{},{}", cfg.token_id.trim(), cfg.token.trim()),
        })
    }

    async fn post_form(
        &self,
        endpoint: &str,
        extra: &[(&str, &str)],
    ) -> Result<(String, serde_json::Value)> {
        let url = format!("{}/{}", DNSPOD_LEGACY_BASE, endpoint);
        let mut params: Vec<(&str, &str)> = vec![
            ("login_token", self.login_token.as_str()),
            ("format", "json"),
            ("lang", "cn"),
            ("error_on_empty", "no"),
        ];
        params.extend_from_slice(extra);

        let resp = self
            .http
            .post(&url)
            .form(&params)
            .send()
            .await
            .with_context(|| format!("DNSPod {} network error", endpoint))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "DNSPod {} invalid JSON (HTTP {}): {}",
                endpoint, status, text
            )
        })?;
        let code = json
            .pointer("/status/code")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        Ok((code, json))
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let (code, json) = self.post_form("Domain.List", &[]).await?;
        if code == "9" || code == "10" {
            return Ok(Vec::new());
        }
        if code != "1" {
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("DNSPod Domain.List failed [{}]: {}", code, msg));
        }

        let mut out = Vec::new();
        if let Some(arr) = json.get("domains").and_then(|v| v.as_array()) {
            for d in arr {
                let name = d
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let id = match d.get("id") {
                    Some(serde_json::Value::Number(n)) => n.to_string(),
                    Some(serde_json::Value::String(s)) => s.clone(),
                    _ => String::new(),
                };
                let count = match d.get("records") {
                    Some(serde_json::Value::String(s)) => s.parse::<u64>().unwrap_or(0),
                    Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
                    _ => 0,
                };
                if !name.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: count,
                        provider: DnsProviderKind::DnspodToken,
                        provider_label: DnsProviderKind::DnspodToken.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let mut params = vec![("domain", clean_domain), ("length", "500")];
        if let Some(rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("sub_domain", rr));
        }
        let (code, json) = self.post_form("Record.List", &params).await?;
        if code == "10" {
            return Ok(Vec::new());
        }
        if code != "1" {
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("DNSPod Record.List failed [{}]: {}", code, msg));
        }

        let mut out = Vec::new();
        if let Some(arr) = json.get("records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = match r.get("id") {
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(serde_json::Value::Number(n)) => n.to_string(),
                    _ => String::new(),
                };
                let rr = r
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("@")
                    .to_string();
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let value = r
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = match r.get("ttl") {
                    Some(serde_json::Value::String(s)) => s.parse::<u32>().unwrap_or(600),
                    Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(600) as u32,
                    _ => 600,
                };
                let enabled = r.get("enabled").and_then(|v| v.as_str()).unwrap_or("1") == "1";
                let prio = r
                    .get("mx")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<u16>().ok());

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(
                        DnsProviderKind::DnspodToken,
                        clean_domain,
                        &raw_id,
                    ),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status: if enabled {
                        "ENABLE".to_string()
                    } else {
                        "DISABLE".to_string()
                    },
                    priority: prio,
                    provider: DnsProviderKind::DnspodToken,
                });
            }
        }
        Ok(out)
    }

    pub async fn add_domain_record(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<String> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let sub = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let prio_str = priority.unwrap_or(10).to_string();

        for try_ttl in [ttl.max(1), 600] {
            let ttl_str = try_ttl.to_string();
            let mut params = vec![
                ("domain", clean_domain),
                ("sub_domain", sub),
                ("record_type", rtype.as_str()),
                ("record_line", "默认"),
                ("value", value.trim()),
                ("ttl", ttl_str.as_str()),
            ];
            if rtype == "MX" || priority.is_some() {
                params.push(("mx", prio_str.as_str()));
            }
            let (code, json) = self.post_form("Record.Create", &params).await?;
            if code == "1" {
                let raw_id = match json.pointer("/record/id") {
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(serde_json::Value::Number(n)) => n.to_string(),
                    _ => String::new(),
                };
                return Ok(encode_composite_id(
                    DnsProviderKind::DnspodToken,
                    clean_domain,
                    &raw_id,
                ));
            }
            if try_ttl < 600 {
                continue;
            }
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("DNSPod Record.Create failed [{}]: {}", code, msg));
        }
        Err(anyhow!("DNSPod Record.Create failed"))
    }

    pub async fn update_domain_record(
        &self,
        domain_name: &str,
        raw_record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let sub = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let prio_str = priority.unwrap_or(10).to_string();

        for try_ttl in [ttl.max(1), 600] {
            let ttl_str = try_ttl.to_string();
            let mut params = vec![
                ("domain", clean_domain),
                ("record_id", raw_record_id),
                ("sub_domain", sub),
                ("record_type", rtype.as_str()),
                ("record_line", "默认"),
                ("value", value.trim()),
                ("ttl", ttl_str.as_str()),
            ];
            if rtype == "MX" || priority.is_some() {
                params.push(("mx", prio_str.as_str()));
            }
            let (code, json) = self.post_form("Record.Modify", &params).await?;
            if code == "1" {
                return Ok(());
            }
            if try_ttl < 600 {
                continue;
            }
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("DNSPod Record.Modify failed [{}]: {}", code, msg));
        }
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let (code, json) = self
            .post_form(
                "Record.Remove",
                &[("domain", clean_domain), ("record_id", raw_record_id)],
            )
            .await?;
        if code != "1" {
            let msg = json
                .pointer("/status/message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("DNSPod Record.Remove failed [{}]: {}", code, msg));
        }
        Ok(())
    }
}

// ============================================================================
// Unified Multi-Provider Dispatcher
// ============================================================================

pub struct DnsDispatcher {
    cfg: AppConfig,
}

impl DnsDispatcher {
    pub fn from_config(cfg: &AppConfig) -> Self {
        Self { cfg: cfg.clone() }
    }

    fn aliyun(&self) -> Result<AliyunDnsClient> {
        AliyunDnsClient::new(
            &self.cfg.aliyun.access_key_id,
            &self.cfg.aliyun.access_key_secret,
        )
    }

    fn aliyun_esa(&self) -> Result<AliyunEsaClient> {
        AliyunEsaClient::new(&self.cfg.dns_providers.aliyun_esa, &self.cfg.aliyun)
    }

    fn cloudflare(&self) -> Result<CloudflareDnsClient> {
        CloudflareDnsClient::new(&self.cfg.dns_providers.cloudflare)
    }

    fn tencent(&self) -> Result<TencentDnsClient> {
        TencentDnsClient::new(&self.cfg.dns_providers.tencent)
    }

    fn tencent_eo(&self) -> Result<TencentEoClient> {
        TencentEoClient::new(
            &self.cfg.dns_providers.tencent_eo,
            &self.cfg.dns_providers.tencent,
        )
    }

    fn huawei(&self) -> Result<HuaweiDnsClient> {
        HuaweiDnsClient::new(&self.cfg.dns_providers.huawei)
    }

    fn volcengine(&self) -> Result<VolcengineDnsClient> {
        VolcengineDnsClient::new(&self.cfg.dns_providers.volcengine)
    }

    fn baidu(&self) -> Result<BaiduDnsClient> {
        BaiduDnsClient::new(&self.cfg.dns_providers.baidu)
    }

    fn dnspod_token(&self) -> Result<DnspodTokenClient> {
        DnspodTokenClient::new(&self.cfg.dns_providers.dnspod_token)
    }

    fn dnsla(&self) -> Result<DnslaClient> {
        DnslaClient::new(&self.cfg.dns_providers.dnsla)
    }

    fn namesilo(&self) -> Result<NamesiloClient> {
        NamesiloClient::new(&self.cfg.dns_providers.namesilo)
    }

    fn porkbun(&self) -> Result<PorkbunClient> {
        PorkbunClient::new(&self.cfg.dns_providers.porkbun)
    }

    fn vercel(&self) -> Result<VercelDnsClient> {
        VercelDnsClient::new(&self.cfg.dns_providers.vercel)
    }

    pub async fn describe_domains_for_provider(
        &self,
        kind: DnsProviderKind,
    ) -> Result<Vec<DnsDomainSummary>> {
        match kind {
            DnsProviderKind::Aliyun => {
                let list = self.aliyun()?.describe_domains().await?;
                Ok(list
                    .into_iter()
                    .map(|d| DnsDomainSummary {
                        domain_name: d.domain_name,
                        domain_id: d.domain_id,
                        record_count: d.record_count,
                        provider: DnsProviderKind::Aliyun,
                        provider_label: DnsProviderKind::Aliyun.label(),
                    })
                    .collect())
            }
            DnsProviderKind::AliyunEsa => self.aliyun_esa()?.describe_domains().await,
            DnsProviderKind::Cloudflare => self.cloudflare()?.describe_domains().await,
            DnsProviderKind::Tencent => self.tencent()?.describe_domains().await,
            DnsProviderKind::TencentEo => self.tencent_eo()?.describe_domains().await,
            DnsProviderKind::Huawei => self.huawei()?.describe_domains().await,
            DnsProviderKind::Volcengine => self.volcengine()?.describe_domains().await,
            DnsProviderKind::Baidu => self.baidu()?.describe_domains().await,
            DnsProviderKind::DnspodToken => self.dnspod_token()?.describe_domains().await,
            DnsProviderKind::Dnsla => self.dnsla()?.describe_domains().await,
            DnsProviderKind::Namesilo => self.namesilo()?.describe_domains().await,
            DnsProviderKind::Porkbun => self.porkbun()?.describe_domains().await,
            DnsProviderKind::Vercel => self.vercel()?.describe_domains().await,
        }
    }

    pub async fn describe_domains(
        &self,
        provider_filter: Option<DnsProviderKind>,
    ) -> Result<Vec<DnsDomainSummary>> {
        if let Some(kind) = provider_filter {
            return self.describe_domains_for_provider(kind).await;
        }

        let configured = self.cfg.configured_dns_providers();
        if configured.is_empty() {
            return Err(anyhow!(
                "尚未配置任何 DNS 服务商凭据（支持阿里云 DNS / 阿里云 ESA / Cloudflare / 腾讯云 / EdgeOne / 华为云 / 火山引擎 / 百度智能云 / DNSPod / DNS.LA / NameSilo / Porkbun / Vercel）"
            ));
        }

        let mut merged = Vec::new();
        let mut errors = Vec::new();
        for kind in configured {
            match self.describe_domains_for_provider(kind).await {
                Ok(mut list) => merged.append(&mut list),
                Err(e) => errors.push(format!("{}: {}", kind.label(), e)),
            }
        }

        if merged.is_empty() && !errors.is_empty() {
            return Err(anyhow!("{}", errors.join(" | ")));
        }
        Ok(merged)
    }

    /// Resolves `(provider, root_domain, rr)` for a target domain (e.g. `frp.innboom.com` or `*.lite.innboom.org`).
    pub async fn resolve_provider_root_and_rr(
        &self,
        full_domain: &str,
        explicit_root: Option<&str>,
        preferred: Option<DnsProviderKind>,
    ) -> Result<(DnsProviderKind, String, String)> {
        let clean = full_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let match_target = clean.strip_prefix("*.").unwrap_or(&clean);
        if match_target.is_empty() || !match_target.contains('.') {
            return Err(anyhow!("无效的域名 '{}'", full_domain));
        }

        if let Some(kind) = preferred {
            if !self.cfg.is_dns_provider_configured(kind) {
                return Err(anyhow!("指定的 DNS 服务商 [{}] 尚未配置凭据", kind.label()));
            }
            let known_roots = if explicit_root
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some()
            {
                Vec::new()
            } else {
                self.describe_domains_for_provider(kind)
                    .await
                    .map(|list| list.into_iter().map(|d| d.domain_name).collect())
                    .unwrap_or_default()
            };
            let (root, rr) = split_domain(match_target, &known_roots, explicit_root)?;
            return Ok((kind, root, rr));
        }

        let configured = self.cfg.configured_dns_providers();
        if configured.is_empty() {
            return Err(anyhow!(
                "尚未配置任何 DNS 服务商凭据（请在系统配置中填写阿里云 DNS / 阿里云 ESA / Cloudflare / 腾讯云 / EdgeOne / 华为云 / 火山引擎 / 百度云等密钥）"
            ));
        }

        if configured.len() == 1 {
            let sole = configured[0];
            let known_roots = if explicit_root
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some()
            {
                Vec::new()
            } else {
                self.describe_domains_for_provider(sole)
                    .await
                    .map(|list| list.into_iter().map(|d| d.domain_name).collect())
                    .unwrap_or_default()
            };
            let (root, rr) = split_domain(match_target, &known_roots, explicit_root)?;
            return Ok((sole, root, rr));
        }

        // Multiple providers configured: match longest suffix across all configured providers' zones!
        let all_domains = self.describe_domains(None).await.unwrap_or_default();
        let mut best_match: Option<(DnsProviderKind, String)> = None;
        for d in &all_domains {
            let zone = d.domain_name.trim().trim_end_matches('.').to_ascii_lowercase();
            if zone.is_empty() {
                continue;
            }
            let matches = match_target == zone || match_target.ends_with(&format!(".{}", zone));
            if matches
                && best_match
                    .as_ref()
                    .map(|(_, prev)| zone.len() > prev.len())
                    .unwrap_or(true)
            {
                best_match = Some((d.provider, zone));
            }
        }

        if let Some((provider, zone)) = best_match {
            let (root, rr) = split_domain(
                match_target,
                std::slice::from_ref(&zone),
                explicit_root,
            )?;
            return Ok((provider, root, rr));
        }

        // Fallback to first configured provider
        let fallback = configured[0];
        let (root, rr) = split_domain(match_target, &[], explicit_root)?;
        Ok((fallback, root, rr))
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
        provider: Option<DnsProviderKind>,
    ) -> Result<Vec<DnsRecordItem>> {
        let kind = match provider {
            Some(p) => p,
            None => self.resolve_provider_root_and_rr(domain_name, Some(domain_name), None).await?.0,
        };
        match kind {
            DnsProviderKind::Aliyun => {
                let recs = self
                    .aliyun()?
                    .describe_domain_records(domain_name, rr_keyword, None)
                    .await?;
                Ok(recs
                    .into_iter()
                    .map(|r| DnsRecordItem {
                        record_id: encode_composite_id(DnsProviderKind::Aliyun, "", &r.record_id),
                        domain_name: r.domain_name,
                        rr: r.rr,
                        record_type: r.record_type,
                        value: r.value,
                        ttl: r.ttl,
                        status: r.status,
                        priority: r.priority,
                        provider: DnsProviderKind::Aliyun,
                    })
                    .collect())
            }
            DnsProviderKind::AliyunEsa => {
                self.aliyun_esa()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Cloudflare => {
                self.cloudflare()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Tencent => {
                self.tencent()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::TencentEo => {
                self.tencent_eo()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Huawei => {
                self.huawei()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Volcengine => {
                self.volcengine()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Baidu => {
                self.baidu()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::DnspodToken => {
                self.dnspod_token()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Dnsla => {
                self.dnsla()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Namesilo => {
                self.namesilo()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Porkbun => {
                self.porkbun()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
            DnsProviderKind::Vercel => {
                self.vercel()?
                    .describe_domain_records(domain_name, rr_keyword)
                    .await
            }
        }
    }

    pub async fn add_domain_record(
        &self,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
        provider: Option<DnsProviderKind>,
    ) -> Result<String> {
        let kind = match provider {
            Some(p) => p,
            None => self.resolve_provider_root_and_rr(domain_name, Some(domain_name), None).await?.0,
        };
        match kind {
            DnsProviderKind::Aliyun => {
                let raw = self
                    .aliyun()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await?;
                Ok(encode_composite_id(DnsProviderKind::Aliyun, "", &raw))
            }
            DnsProviderKind::AliyunEsa => {
                self.aliyun_esa()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Cloudflare => {
                self.cloudflare()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Tencent => {
                self.tencent()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::TencentEo => {
                self.tencent_eo()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Huawei => {
                self.huawei()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Volcengine => {
                self.volcengine()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Baidu => {
                self.baidu()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::DnspodToken => {
                self.dnspod_token()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Dnsla => {
                self.dnsla()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Namesilo => {
                self.namesilo()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Porkbun => {
                self.porkbun()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Vercel => {
                self.vercel()?
                    .add_domain_record(domain_name, rr, record_type, value, ttl, priority)
                    .await
            }
        }
    }

    pub async fn update_domain_record(
        &self,
        composite_id: &str,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let parsed = decode_composite_id(composite_id)?;
        match parsed.provider {
            DnsProviderKind::Aliyun => {
                self.aliyun()?
                    .update_domain_record(&parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::AliyunEsa => {
                self.aliyun_esa()?
                    .update_domain_record(&parsed.raw_id, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Cloudflare => {
                self.cloudflare()?
                    .update_domain_record(
                        &parsed.scope,
                        &parsed.raw_id,
                        domain_name,
                        rr,
                        record_type,
                        value,
                        ttl,
                        priority,
                    )
                    .await
            }
            DnsProviderKind::Tencent => {
                let dom = if parsed.scope.is_empty() {
                    domain_name
                } else {
                    &parsed.scope
                };
                self.tencent()?
                    .update_domain_record(dom, &parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::TencentEo => {
                self.tencent_eo()?
                    .update_domain_record(
                        &parsed.scope,
                        &parsed.raw_id,
                        domain_name,
                        rr,
                        record_type,
                        value,
                        ttl,
                        priority,
                    )
                    .await
            }
            DnsProviderKind::Huawei => {
                self.huawei()?
                    .update_domain_record(
                        &parsed.scope,
                        &parsed.raw_id,
                        domain_name,
                        rr,
                        record_type,
                        value,
                        ttl,
                        priority,
                    )
                    .await
            }
            DnsProviderKind::Volcengine => {
                self.volcengine()?
                    .update_domain_record(&parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Baidu => {
                let dom = if parsed.scope.is_empty() {
                    domain_name
                } else {
                    &parsed.scope
                };
                self.baidu()?
                    .update_domain_record(dom, &parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::DnspodToken => {
                let dom = if parsed.scope.is_empty() {
                    domain_name
                } else {
                    &parsed.scope
                };
                self.dnspod_token()?
                    .update_domain_record(dom, &parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Dnsla => {
                self.dnsla()?
                    .update_domain_record(&parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Namesilo => {
                let dom = if parsed.scope.is_empty() {
                    domain_name
                } else {
                    &parsed.scope
                };
                self.namesilo()?
                    .update_domain_record(dom, &parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Porkbun => {
                let dom = if parsed.scope.is_empty() {
                    domain_name
                } else {
                    &parsed.scope
                };
                self.porkbun()?
                    .update_domain_record(dom, &parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
            DnsProviderKind::Vercel => {
                self.vercel()?
                    .update_domain_record(&parsed.raw_id, rr, record_type, value, ttl, priority)
                    .await
            }
        }
    }

    pub async fn delete_domain_record(&self, composite_id: &str) -> Result<()> {
        let parsed = decode_composite_id(composite_id)?;
        match parsed.provider {
            DnsProviderKind::Aliyun => self.aliyun()?.delete_domain_record(&parsed.raw_id).await,
            DnsProviderKind::AliyunEsa => {
                self.aliyun_esa()?.delete_domain_record(&parsed.raw_id).await
            }
            DnsProviderKind::Cloudflare => {
                self.cloudflare()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Tencent => {
                self.tencent()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::TencentEo => {
                self.tencent_eo()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Huawei => {
                self.huawei()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Volcengine => {
                self.volcengine()?.delete_domain_record(&parsed.raw_id).await
            }
            DnsProviderKind::Baidu => {
                self.baidu()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::DnspodToken => {
                self.dnspod_token()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Dnsla => self.dnsla()?.delete_domain_record(&parsed.raw_id).await,
            DnsProviderKind::Namesilo => {
                self.namesilo()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Porkbun => {
                self.porkbun()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
            DnsProviderKind::Vercel => {
                self.vercel()?
                    .delete_domain_record(&parsed.scope, &parsed.raw_id)
                    .await
            }
        }
    }

    pub async fn upsert_record(
        &self,
        provider: DnsProviderKind,
        domain_name: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> Result<String> {
        let existing = self
            .describe_domain_records(domain_name, Some(rr), Some(provider))
            .await?;
        let exact_rr_records: Vec<DnsRecordItem> = existing
            .into_iter()
            .filter(|r| r.rr.eq_ignore_ascii_case(rr))
            .collect();

        let target_type = record_type.to_ascii_uppercase();

        for rec in &exact_rr_records {
            let rec_t = rec.record_type.to_ascii_uppercase();
            let conflict = (target_type == "CNAME" && rec_t != "CNAME")
                || (matches!(target_type.as_str(), "A" | "AAAA") && rec_t == "CNAME");
            if conflict {
                self.delete_domain_record(&rec.record_id).await?;
            }
        }

        if let Some(same_type) = exact_rr_records
            .iter()
            .find(|r| r.record_type.eq_ignore_ascii_case(&target_type))
        {
            let cur_norm = normalize_record_value_for_cmp(&target_type, &same_type.value);
            let want_norm = normalize_record_value_for_cmp(&target_type, value);
            if cur_norm == want_norm {
                return Ok(format!("unchanged ({})", same_type.record_id));
            }
            self.update_domain_record(
                &same_type.record_id,
                domain_name,
                rr,
                &target_type,
                value,
                ttl,
                None,
            )
            .await?;
            return Ok(format!("updated ({})", same_type.record_id));
        }

        let new_id = self
            .add_domain_record(
                domain_name,
                rr,
                &target_type,
                value,
                ttl,
                None,
                Some(provider),
            )
            .await?;
        Ok(format!("created ({})", new_id))
    }

    pub async fn sync_rule_dns(
        &self,
        rule: &ManagedRule,
        node: &NodeInfo,
        remote_port: Option<u16>,
        default_ttl: u32,
    ) -> Result<String> {
        let full_domain = rule.dns.full_domain.trim().trim_end_matches('.');
        if full_domain.is_empty() {
            return Err(anyhow!("DNS full_domain is empty"));
        }

        let (provider, root_domain, rr) = self
            .resolve_provider_root_and_rr(
                full_domain,
                rule.dns.root_domain.as_deref(),
                rule.dns.provider,
            )
            .await?;
        let ttl = rule.dns.ttl.unwrap_or(default_ttl).max(1);
        let (rec_type, rec_value) = select_dns_target(rule.dns.record_type, node)?;
        let primary_res = self
            .upsert_record(provider, &root_domain, &rr, rec_type, &rec_value, ttl)
            .await?;

        let mut summary = format!(
            "[{}] {} {}.{} -> {} ({})",
            provider.label(),
            rec_type,
            rr,
            root_domain,
            rec_value,
            primary_res
        );

        if rule.dns.srv_enabled && !rule.port_type.is_web() {
            let port = remote_port.ok_or_else(|| anyhow!("SRV enabled but remote_port missing"))?;
            let srv_rr = format_srv_rr(&rule.dns.srv_prefix, &rr);
            let srv_target = format_srv_target(full_domain);
            let srv_value = format!(
                "{} {} {} {}",
                rule.dns.srv_priority, rule.dns.srv_weight, port, srv_target
            );
            let srv_res = self
                .upsert_record(provider, &root_domain, &srv_rr, "SRV", &srv_value, ttl)
                .await?;
            summary.push_str(&format!("; SRV {} -> {} ({})", srv_rr, srv_value, srv_res));
        }

        Ok(summary)
    }

    pub async fn add_acme_txt_record(
        &self,
        domain: &str,
        explicit_root: Option<&str>,
        preferred: Option<DnsProviderKind>,
        txt_value: &str,
    ) -> Result<(String, String, DnsProviderKind)> {
        let (provider, root_domain, rr) = self
            .resolve_provider_root_and_rr(domain, explicit_root, preferred)
            .await?;
        let challenge_rr = format_acme_challenge_rr(&rr);
        let challenge_fqdn = format!("{}.{}", challenge_rr, root_domain);
        let composite_id = self
            .add_domain_record(
                &root_domain,
                &challenge_rr,
                "TXT",
                txt_value,
                600,
                None,
                Some(provider),
            )
            .await?;
        Ok((composite_id, challenge_fqdn, provider))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_record_id_roundtrip_and_legacy_fallback() {
        let cf = encode_composite_id(DnsProviderKind::Cloudflare, "zone123", "rec456");
        assert_eq!(cf, "cf~zone123~rec456");
        assert_eq!(
            decode_composite_id(&cf).unwrap(),
            CompositeRecordId {
                provider: DnsProviderKind::Cloudflare,
                scope: "zone123".to_string(),
                raw_id: "rec456".to_string(),
            }
        );

        let tc = encode_composite_id(DnsProviderKind::Tencent, "example.com", "998877");
        assert_eq!(
            decode_composite_id(&tc).unwrap(),
            CompositeRecordId {
                provider: DnsProviderKind::Tencent,
                scope: "example.com".to_string(),
                raw_id: "998877".to_string(),
            }
        );

        let hw = encode_composite_id(DnsProviderKind::Huawei, "ff808082", "rs1122");
        assert_eq!(
            decode_composite_id(&hw).unwrap(),
            CompositeRecordId {
                provider: DnsProviderKind::Huawei,
                scope: "ff808082".to_string(),
                raw_id: "rs1122".to_string(),
            }
        );

        let ali = encode_composite_id(DnsProviderKind::Aliyun, "", "1234567890");
        assert_eq!(ali, "ali~1234567890");
        assert_eq!(
            decode_composite_id(&ali).unwrap(),
            CompositeRecordId {
                provider: DnsProviderKind::Aliyun,
                scope: String::new(),
                raw_id: "1234567890".to_string(),
            }
        );

        // Legacy plain Aliyun ID without prefix
        assert_eq!(
            decode_composite_id("987654321").unwrap(),
            CompositeRecordId {
                provider: DnsProviderKind::Aliyun,
                scope: String::new(),
                raw_id: "987654321".to_string(),
            }
        );
    }

    #[test]
    fn tc3_hmac_sha256_official_cvm_vector() {
        let payload =
            r#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
        // Official Tencent Cloud API v3 doc CanonicalRequest hash check (SignedHeaders = content-type;host):
        let official_cr = format!(
            "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:cvm.tencentcloudapi.com\n\ncontent-type;host\n{}",
            sha256_hex(payload.as_bytes())
        );
        assert_eq!(
            sha256_hex(official_cr.as_bytes()),
            "5ffe6a04c0664d6b969fab9a13bdab201d63ee709638e2749d62a09ca18d7031"
        );

        let auth = sign_tencent_tc3(
            "AKIDz8krbsJ5yKBZQpn74WFkmLPx3*******",
            "Gu5t9xGARNpq86cd98joQYCN3*******",
            "cvm",
            "cvm.tencentcloudapi.com",
            "DescribeInstances",
            1551113065,
            payload,
        )
        .unwrap();
        assert_eq!(
            auth,
            "TC3-HMAC-SHA256 Credential=AKIDz8krbsJ5yKBZQpn74WFkmLPx3*******/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=be4f67d323c78ab9acb7395e43c0dbcf822a9cfac32fea2449a7bc7726b770a3"
        );
    }

    #[test]
    fn huawei_apig_signature_canonical_trailing_slash_and_query_sort() {
        // Official Huawei Cloud APIG doc HashedCanonicalRequest vector:
        // GET /v1/77b6a44cba5143ab91d13ab9a8ff44fd/vpcs/?limit=2&marker=13551d6b-755d-4757-b956-536f674975c0
        let expected_sts = "SDK-HMAC-SHA256\n20191115T033655Z\nb25362e603ee30f4f25e7858e8a7160fd36e803bb2dfe206278659d71a9bcd7a";
        let expected_sig = hex_lower(&hmac_sha256(b"test-sk", expected_sts.as_bytes()));
        let vpc_auth = sign_huawei_apig(
            "test-ak",
            "test-sk",
            "GET",
            "/v1/77b6a44cba5143ab91d13ab9a8ff44fd/vpcs",
            &[("marker", "13551d6b-755d-4757-b956-536f674975c0"), ("limit", "2")],
            "service.region.example.com",
            "20191115T033655Z",
            Some("application/json"),
            b"",
        );
        assert_eq!(
            vpc_auth,
            format!(
                "SDK-HMAC-SHA256 Access=test-ak, SignedHeaders=content-type;host;x-sdk-date, Signature={}",
                expected_sig
            )
        );

        let auth = sign_huawei_apig(
            "QTWAOYTTINDUT2QVKYUC",
            "MFyfvK41ba2giqM7**********KGpownRZlmVmHc",
            "GET",
            "/v2/zones",
            &[("limit", "100"), ("type", "public")],
            "dns.myhuaweicloud.com",
            "20261223T033000Z",
            None,
            b"",
        );
        let auth_with_slash = sign_huawei_apig(
            "QTWAOYTTINDUT2QVKYUC",
            "MFyfvK41ba2giqM7**********KGpownRZlmVmHc",
            "GET",
            "/v2/zones/",
            &[("type", "public"), ("limit", "100")],
            "dns.myhuaweicloud.com",
            "20261223T033000Z",
            None,
            b"",
        );
        assert_eq!(auth, auth_with_slash);
    }

    #[test]
    fn fqdn_rr_and_srv_helpers() {
        assert_eq!(fqdn_to_rr("example.com.", "example.com"), "@");
        assert_eq!(fqdn_to_rr("frp.example.com.", "example.com"), "frp");
        assert_eq!(
            fqdn_to_rr("_acme-challenge.web.example.com", "example.com"),
            "_acme-challenge.web"
        );
        assert_eq!(rr_to_fqdn("@", "example.com"), "example.com");
        assert_eq!(rr_to_fqdn("web", "example.com"), "web.example.com");

        let (p, w, port, target) = parse_srv_value("0 5 25565 mc.example.com.", None).unwrap();
        assert_eq!((p, w, port), (0, 5, 25565));
        assert_eq!(target, "mc.example.com");

        assert_eq!(
            HuaweiDnsClient::format_huawei_record_value("TXT", "acme-token-123", None),
            "\"acme-token-123\""
        );
    }
}
