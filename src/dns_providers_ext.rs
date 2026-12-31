#![allow(clippy::too_many_arguments)]

use crate::aliyun_dns::{aliyun_percent_encode, build_canonical_query, sign_pop_request};
use crate::config::{
    AliyunConfig, AliyunEsaConfig, BaiduDnsConfig, DnsProviderKind, DnslaConfig, NamesiloConfig,
    PorkbunConfig, TencentDnsConfig, TencentEoConfig, VercelDnsConfig, VolcengineDnsConfig,
};
use crate::dns_providers::{
    build_http_client, encode_composite_id, fqdn_to_rr, hex_lower, hmac_sha256, parse_srv_value,
    rr_to_fqdn, sha256_hex, sign_tencent_tc3, DnsDomainSummary, DnsRecordItem,
};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use rand::Rng;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

const ALIYUN_ESA_DEFAULT_HOST: &str = "esa.cn-hangzhou.aliyuncs.com";
const ALIYUN_ESA_VERSION: &str = "2024-09-10";
const TENCENT_TEO_HOST: &str = "teo.tencentcloudapi.com";
const TENCENT_TEO_INTL_HOST: &str = "teo.intl.tencentcloudapi.com";
const TENCENT_TEO_VERSION: &str = "2022-09-01";
const VOLCENGINE_DNS_HOST: &str = "open.volcengineapi.com";
const VOLCENGINE_DNS_REGION: &str = "cn-north-1";
const VOLCENGINE_DNS_SERVICE: &str = "DNS";
const VOLCENGINE_DNS_VERSION: &str = "2018-08-01";
const BAIDU_DNS_HOST: &str = "dns.baidubce.com";
const DNSLA_API_BASE: &str = "https://api.dns.la";
const NAMESILO_API_BASE: &str = "https://www.namesilo.com/api";
const PORKBUN_API_BASE: &str = "https://api.porkbun.com/api/json/v3";
const VERCEL_API_BASE: &str = "https://api.vercel.com";

pub(crate) fn json_val_to_id(v: &serde_json::Value) -> String {
    if let Some(s) = v.as_str() {
        s.trim().to_string()
    } else if let Some(u) = v.as_u64() {
        u.to_string()
    } else if let Some(i) = v.as_i64() {
        i.to_string()
    } else {
        String::new()
    }
}

fn random_nonce_hex() -> String {
    let n: u64 = rand::thread_rng().gen();
    format!("{:016x}", n)
}

// ============================================================================
// 5. Alibaba Cloud ESA (Edge Security Acceleration, API 2024-09-10)
// ============================================================================

#[derive(Clone)]
pub struct AliyunEsaClient {
    http: Client,
    access_key_id: String,
    access_key_secret: String,
    endpoint: String,
}

impl AliyunEsaClient {
    pub fn new(cfg: &AliyunEsaConfig, aliyun_fallback: &AliyunConfig) -> Result<Self> {
        let (ak, sk) = cfg.resolve_credentials(aliyun_fallback).ok_or_else(|| {
            anyhow!("阿里云 ESA 未配置 AccessKeyId / AccessKeySecret（或未开启复用阿里云 DNS 密钥）")
        })?;
        let reg = cfg.region.trim();
        let endpoint = if reg.is_empty() {
            format!("https://{}/", ALIYUN_ESA_DEFAULT_HOST)
        } else if reg.starts_with("http://") || reg.starts_with("https://") {
            format!("{}/", reg.trim_end_matches('/'))
        } else if reg.contains('.') {
            format!("https://{}/", reg.trim_end_matches('/'))
        } else {
            format!("https://esa.{}.aliyuncs.com/", reg)
        };
        Ok(Self {
            http: build_http_client()?,
            access_key_id: ak,
            access_key_secret: sk,
            endpoint,
        })
    }

    async fn call_rpc(
        &self,
        method: Method,
        action: &str,
        extra_params: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        let timestamp = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let nonce_str = random_nonce_hex();

        let mut params = BTreeMap::new();
        params.insert("Format", "JSON");
        params.insert("Version", ALIYUN_ESA_VERSION);
        params.insert("AccessKeyId", self.access_key_id.as_str());
        params.insert("SignatureMethod", "HMAC-SHA1");
        params.insert("Timestamp", timestamp.as_str());
        params.insert("SignatureVersion", "1.0");
        params.insert("SignatureNonce", nonce_str.as_str());
        params.insert("Action", action);

        for &(k, v) in extra_params {
            params.insert(k, v);
        }

        let canonical_query = build_canonical_query(&params);
        let signature = sign_pop_request(method.as_str(), &canonical_query, &self.access_key_secret)?;
        let url = format!(
            "{}?{}&Signature={}",
            self.endpoint,
            canonical_query,
            aliyun_percent_encode(&signature)
        );

        let resp = self
            .http
            .request(method.clone(), &url)
            .send()
            .await
            .with_context(|| format!("Aliyun ESA {} network error", action))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "Aliyun ESA {} invalid JSON (HTTP {}): {}",
                action, status, text
            )
        })?;

        if let Some(err_code) = json.get("Code").and_then(|v| v.as_str()) {
            let err_msg = json
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!(
                "Aliyun ESA {} failed [{}]: {}",
                action,
                err_code,
                err_msg
            ));
        }
        if !status.is_success() {
            return Err(anyhow!("Aliyun ESA {} HTTP {}: {}", action, status, text));
        }
        Ok(json)
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .call_rpc(
                Method::GET,
                "ListSites",
                &[("PageNumber", "1"), ("PageSize", "500")],
            )
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("Sites").and_then(|v| v.as_array()) {
            for s in arr {
                let site_id = s.get("SiteId").map(json_val_to_id).unwrap_or_default();
                let site_name = s
                    .get("SiteName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if !site_name.is_empty() && !site_id.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: site_name,
                        domain_id: site_id,
                        record_count: 0,
                        provider: DnsProviderKind::AliyunEsa,
                        provider_label: DnsProviderKind::AliyunEsa.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_site(&self, domain_name: &str) -> Result<(String, String)> {
        let clean = domain_name.trim().trim_end_matches('.');
        let json = self
            .call_rpc(
                Method::GET,
                "ListSites",
                &[
                    ("SiteName", clean),
                    ("PageNumber", "1"),
                    ("PageSize", "50"),
                ],
            )
            .await?;
        if let Some(arr) = json.get("Sites").and_then(|v| v.as_array()) {
            for s in arr {
                let name = s
                    .get("SiteName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let id = s.get("SiteId").map(json_val_to_id).unwrap_or_default();
                let access_type = s
                    .get("AccessType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("NS")
                    .to_string();
                if name.eq_ignore_ascii_case(clean) && !id.is_empty() {
                    return Ok((id, access_type));
                }
            }
        }
        Err(anyhow!(
            "阿里云 ESA 账户下未找到站点 '{}'（请确认站点已添加至 ESA 且 RAM 具备 AliyunESAFullAccess 权限）",
            clean
        ))
    }

    pub(crate) fn classify_esa_record_type(raw_type: &str, raw_value: &str) -> String {
        if raw_type.eq_ignore_ascii_case("A/AAAA") {
            let first = raw_value.split(',').next().unwrap_or("").trim();
            if first.parse::<Ipv6Addr>().is_ok() || first.contains(':') {
                "AAAA".to_string()
            } else {
                "A".to_string()
            }
        } else {
            raw_type.trim().to_ascii_uppercase()
        }
    }

    pub(crate) fn build_esa_record_payload(
        record_type: &str,
        value: &str,
        priority: Option<u16>,
    ) -> Result<(&'static str, String, Option<&'static str>)> {
        let rtype = record_type.trim().to_ascii_uppercase();
        match rtype.as_str() {
            "A" | "AAAA" | "A/AAAA" => Ok((
                "A/AAAA",
                serde_json::json!({ "Value": value.trim() }).to_string(),
                None,
            )),
            "CNAME" => Ok((
                "CNAME",
                serde_json::json!({ "Value": value.trim().trim_end_matches('.') }).to_string(),
                Some("Domain"),
            )),
            "TXT" => Ok((
                "TXT",
                serde_json::json!({ "Value": value.trim().trim_matches('"') }).to_string(),
                None,
            )),
            "SRV" => {
                let (p, w, port, target) = parse_srv_value(value, priority)?;
                Ok((
                    "SRV",
                    serde_json::json!({
                        "Priority": p,
                        "Weight": w,
                        "Port": port,
                        "Value": target,
                    })
                    .to_string(),
                    None,
                ))
            }
            "MX" => {
                let p = priority.unwrap_or(10);
                Ok((
                    "MX",
                    serde_json::json!({
                        "Priority": p,
                        "Value": value.trim().trim_end_matches('.'),
                    })
                    .to_string(),
                    None,
                ))
            }
            "NS" => Ok((
                "NS",
                serde_json::json!({ "Value": value.trim().trim_end_matches('.') }).to_string(),
                None,
            )),
            _ => Err(anyhow!("阿里云 ESA 暂不支持记录类型 '{}'", rtype)),
        }
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let (site_id, _) = self.resolve_site(clean_domain).await?;
        let fqdn_filter = rr_keyword
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|rr| rr_to_fqdn(rr, clean_domain));

        let mut params: Vec<(&str, &str)> = vec![
            ("SiteId", site_id.as_str()),
            ("PageNumber", "1"),
            ("PageSize", "500"),
        ];
        if let Some(ref fqdn) = fqdn_filter {
            params.push(("RecordName", fqdn.as_str()));
            params.push(("RecordMatchType", "exact"));
        }

        let json = self.call_rpc(Method::GET, "ListRecords", &params).await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("Records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("RecordId").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let rec_name = r
                    .get("RecordName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let raw_type = r
                    .get("RecordType")
                    .or_else(|| r.get("Type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let ttl = r.get("Ttl").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let proxied = r.get("Proxied").and_then(|v| v.as_bool()).unwrap_or(false);
                let data = r.get("Data");
                let raw_val = data
                    .and_then(|d| d.get("Value"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let prio = data
                    .and_then(|d| d.get("Priority"))
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                let norm_type = Self::classify_esa_record_type(raw_type, raw_val);
                let value = if norm_type == "SRV" {
                    let p = prio.unwrap_or(0);
                    let w = data
                        .and_then(|d| d.get("Weight"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let port = data
                        .and_then(|d| d.get("Port"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    format!("{} {} {} {}", p, w, port, raw_val)
                } else {
                    raw_val.to_string()
                };

                let rr = fqdn_to_rr(rec_name, clean_domain);
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::AliyunEsa, &site_id, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: norm_type,
                    value,
                    ttl,
                    status: if proxied {
                        "PROXIED".to_string()
                    } else {
                        "ENABLE".to_string()
                    },
                    priority: prio,
                    provider: DnsProviderKind::AliyunEsa,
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
        let (site_id, access_type) = self.resolve_site(clean_domain).await?;
        let fqdn = rr_to_fqdn(rr, clean_domain);
        let (wire_type, data_json, source_type) =
            Self::build_esa_record_payload(record_type, value, priority)?;
        let ttl_num = if ttl == 1 { 1 } else { ttl.clamp(30, 86400) };
        let ttl_str = ttl_num.to_string();

        let mut params: Vec<(&str, &str)> = vec![
            ("SiteId", site_id.as_str()),
            ("RecordName", fqdn.as_str()),
            ("Type", wire_type),
            ("Ttl", ttl_str.as_str()),
            ("Data", data_json.as_str()),
        ];
        if let Some(st) = source_type {
            params.push(("SourceType", st));
        }
        if matches!(wire_type, "A/AAAA" | "CNAME") {
            if access_type.eq_ignore_ascii_case("CNAME") {
                params.push(("Proxied", "true"));
                params.push(("BizName", "web"));
            } else {
                params.push(("Proxied", "false"));
            }
        }

        let json = self.call_rpc(Method::POST, "CreateRecord", &params).await?;
        let raw_id = json.get("RecordId").map(json_val_to_id).unwrap_or_default();
        if raw_id.is_empty() || raw_id == "0" {
            return Err(anyhow!("Aliyun ESA CreateRecord returned empty RecordId"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::AliyunEsa,
            &site_id,
            &raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        raw_record_id: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let (wire_type, data_json, source_type) =
            Self::build_esa_record_payload(record_type, value, priority)?;
        let ttl_num = if ttl == 1 { 1 } else { ttl.clamp(30, 86400) };
        let ttl_str = ttl_num.to_string();

        let mut params: Vec<(&str, &str)> = vec![
            ("RecordId", raw_record_id),
            ("Type", wire_type),
            ("Ttl", ttl_str.as_str()),
            ("Data", data_json.as_str()),
        ];
        if let Some(st) = source_type {
            params.push(("SourceType", st));
        }
        self.call_rpc(Method::POST, "UpdateRecord", &params).await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, raw_record_id: &str) -> Result<()> {
        self.call_rpc(
            Method::POST,
            "DeleteRecord",
            &[("RecordId", raw_record_id)],
        )
        .await?;
        Ok(())
    }
}

// ============================================================================
// 6. Tencent Cloud EdgeOne / TEO (API 2022-09-01, TC3-HMAC-SHA256)
// ============================================================================

#[derive(Clone)]
pub struct TencentEoClient {
    http: Client,
    secret_id: String,
    secret_key: String,
    host: &'static str,
    endpoint: String,
}

impl TencentEoClient {
    pub fn new(cfg: &TencentEoConfig, tencent_fallback: &TencentDnsConfig) -> Result<Self> {
        let (sid, skey) = cfg.resolve_credentials(tencent_fallback).ok_or_else(|| {
            anyhow!("腾讯云 EdgeOne 未配置 SecretId / SecretKey（或未开启复用腾讯云 DNS 密钥）")
        })?;
        let host = if cfg.intl {
            TENCENT_TEO_INTL_HOST
        } else {
            TENCENT_TEO_HOST
        };
        Ok(Self {
            http: build_http_client()?,
            secret_id: sid,
            secret_key: skey,
            host,
            endpoint: format!("https://{}/", host),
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
            "teo",
            self.host,
            action,
            timestamp,
            &payload,
        )?;

        let resp = self
            .http
            .post(&self.endpoint)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .header("Host", self.host)
            .header(AUTHORIZATION, auth)
            .header("X-TC-Action", action)
            .header("X-TC-Version", TENCENT_TEO_VERSION)
            .header("X-TC-Timestamp", timestamp.to_string())
            .body(payload)
            .send()
            .await
            .with_context(|| format!("Tencent EdgeOne {} network error", action))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "Tencent EdgeOne {} invalid JSON (HTTP {}): {}",
                action, status, text
            )
        })?;

        let response_obj = json
            .get("Response")
            .cloned()
            .ok_or_else(|| anyhow!("Tencent EdgeOne {} missing Response: {}", action, text))?;

        if let Some(err) = response_obj.get("Error") {
            let code = err.get("Code").and_then(|v| v.as_str()).unwrap_or("Unknown");
            if !code.is_empty() {
                let msg = err
                    .get("Message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                return Err(anyhow!(
                    "Tencent EdgeOne {} failed [{}]: {}",
                    action,
                    code,
                    msg
                ));
            }
        }
        Ok(response_obj)
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let res = self
            .call_action(
                "DescribeZones",
                &serde_json::json!({ "Offset": 0, "Limit": 100 }),
            )
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("Zones").and_then(|v| v.as_array()) {
            for z in arr {
                let zone_id = z
                    .get("ZoneId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let zone_name = z
                    .get("ZoneName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if !zone_name.is_empty() && !zone_id.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: zone_name,
                        domain_id: zone_id,
                        record_count: 0,
                        provider: DnsProviderKind::TencentEo,
                        provider_label: DnsProviderKind::TencentEo.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_zone_id(&self, domain_name: &str) -> Result<String> {
        let clean = domain_name.trim().trim_end_matches('.');
        let res = self
            .call_action(
                "DescribeZones",
                &serde_json::json!({
                    "Filters": [{ "Name": "zone-name", "Values": [clean] }]
                }),
            )
            .await?;
        if let Some(arr) = res.get("Zones").and_then(|v| v.as_array()) {
            for z in arr {
                let name = z
                    .get("ZoneName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let id = z
                    .get("ZoneId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if name.eq_ignore_ascii_case(clean) && !id.is_empty() {
                    return Ok(id.to_string());
                }
            }
        }
        Err(anyhow!(
            "腾讯云 EdgeOne 账户下未找到站点 '{}'（请确认该域名已作为 NS 接入站点添加至 EdgeOne）",
            clean
        ))
    }

    fn format_teo_content(
        record_type: &str,
        value: &str,
        priority: Option<u16>,
    ) -> Result<(String, Option<u16>)> {
        let rtype = record_type.trim().to_ascii_uppercase();
        match rtype.as_str() {
            "SRV" => {
                let (p, w, port, target) = parse_srv_value(value, priority)?;
                Ok((format!("{} {} {} {}", p, w, port, target), None))
            }
            "TXT" => Ok((value.trim().trim_matches('"').to_string(), None)),
            "CNAME" | "NS" => Ok((value.trim().trim_end_matches('.').to_string(), None)),
            "MX" => Ok((
                value.trim().trim_end_matches('.').to_string(),
                Some(priority.unwrap_or(10)),
            )),
            _ => Ok((value.trim().to_string(), None)),
        }
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zone_id = self.resolve_zone_id(clean_domain).await?;

        let mut body = serde_json::json!({
            "ZoneId": zone_id,
            "Offset": 0,
            "Limit": 500,
        });
        if let Some(rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
            let fqdn = rr_to_fqdn(rr, clean_domain);
            body["Filters"] = serde_json::json!([
                { "Name": "name", "Values": [fqdn] }
            ]);
        }

        let res = self.call_action("DescribeDnsRecords", &body).await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("DnsRecords").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r
                    .get("RecordId")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let rec_name = r
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let rr = fqdn_to_rr(rec_name, clean_domain);
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("Type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let content = r
                    .get("Content")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("TTL").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let status_raw = r
                    .get("Status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("enable");
                let prio = r
                    .get("Priority")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::TencentEo, &zone_id, raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value: content,
                    ttl,
                    status: if status_raw.eq_ignore_ascii_case("enable") {
                        "ENABLE".to_string()
                    } else {
                        status_raw.to_ascii_uppercase()
                    },
                    priority: prio,
                    provider: DnsProviderKind::TencentEo,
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
        let fqdn = rr_to_fqdn(rr, clean_domain);
        let rtype = record_type.trim().to_ascii_uppercase();
        let (content, mx_prio) = Self::format_teo_content(&rtype, value, priority)?;

        let mut body = serde_json::json!({
            "ZoneId": zone_id,
            "Name": fqdn,
            "Type": rtype,
            "Content": content,
            "TTL": ttl.clamp(60, 86400),
        });
        if let Some(p) = mx_prio {
            body["Priority"] = serde_json::json!(p);
        }

        let res = self.call_action("CreateDnsRecord", &body).await?;
        let raw_id = res
            .get("RecordId")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("Tencent EdgeOne CreateDnsRecord missing RecordId"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::TencentEo,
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
        let resolved_zone = if !zone_id.is_empty() {
            zone_id.to_string()
        } else {
            self.resolve_zone_id(clean_domain).await?
        };
        let fqdn = rr_to_fqdn(rr, clean_domain);
        let rtype = record_type.trim().to_ascii_uppercase();
        let (content, mx_prio) = Self::format_teo_content(&rtype, value, priority)?;

        let mut rec = serde_json::json!({
            "RecordId": raw_record_id,
            "Name": fqdn,
            "Type": rtype,
            "Content": content,
            "TTL": ttl.clamp(60, 86400),
        });
        if let Some(p) = mx_prio {
            rec["Priority"] = serde_json::json!(p);
        }

        let body = serde_json::json!({
            "ZoneId": resolved_zone,
            "DnsRecords": [rec],
        });
        self.call_action("ModifyDnsRecords", &body).await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, zone_id: &str, raw_record_id: &str) -> Result<()> {
        let body = serde_json::json!({
            "ZoneId": zone_id,
            "RecordIds": [raw_record_id],
        });
        self.call_action("DeleteDnsRecords", &body).await?;
        Ok(())
    }
}

// ============================================================================
// 7. Volcengine Cloud DNS / TrafficRoute (API 2018-08-01, HMAC-SHA256 V4)
// ============================================================================

pub fn sign_volcengine_v4(
    ak: &str,
    sk: &str,
    method: &str,
    host: &str,
    region: &str,
    service: &str,
    canonical_query: &str,
    x_date: &str,
    body: &[u8],
) -> Result<(String, String)> {
    if x_date.len() < 8 {
        return Err(anyhow!("invalid Volcengine X-Date '{}'", x_date));
    }
    let short_date = &x_date[..8];
    let body_hash = sha256_hex(body);
    let content_type = "application/json";
    let signed_headers = "content-type;host;x-content-sha256;x-date";
    let canonical_headers = format!(
        "content-type:{}\nhost:{}\nx-content-sha256:{}\nx-date:{}\n",
        content_type, host, body_hash, x_date
    );
    let canonical_request = format!(
        "{}\n/\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_query,
        canonical_headers,
        signed_headers,
        body_hash
    );
    let credential_scope = format!("{}/{}/{}/request", short_date, region, service);
    let string_to_sign = format!(
        "HMAC-SHA256\n{}\n{}\n{}",
        x_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(sk.as_bytes(), short_date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        ak.trim(),
        credential_scope,
        signed_headers,
        signature
    );
    Ok((auth, body_hash))
}

#[derive(Clone)]
pub struct VolcengineDnsClient {
    http: Client,
    ak: String,
    sk: String,
}

impl VolcengineDnsClient {
    pub fn new(cfg: &VolcengineDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("火山引擎 DNS AccessKeyId / SecretAccessKey 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            ak: cfg.access_key_id.trim().to_string(),
            sk: cfg.secret_access_key.trim().to_string(),
        })
    }

    async fn call_api(
        &self,
        method: Method,
        action: &str,
        extra_query: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let mut qmap = BTreeMap::new();
        qmap.insert("Action", action);
        qmap.insert("Version", VOLCENGINE_DNS_VERSION);
        for &(k, v) in extra_query {
            qmap.insert(k, v);
        }
        let canonical_query = build_canonical_query(&qmap);
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let x_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let (auth, body_hash) = sign_volcengine_v4(
            &self.ak,
            &self.sk,
            method.as_str(),
            VOLCENGINE_DNS_HOST,
            VOLCENGINE_DNS_REGION,
            VOLCENGINE_DNS_SERVICE,
            &canonical_query,
            &x_date,
            &body_bytes,
        )?;

        let url = format!("https://{}/?{}", VOLCENGINE_DNS_HOST, canonical_query);
        let resp = self
            .http
            .request(method.clone(), &url)
            .header("Host", VOLCENGINE_DNS_HOST)
            .header(CONTENT_TYPE, "application/json")
            .header("X-Date", &x_date)
            .header("X-Content-Sha256", &body_hash)
            .header(AUTHORIZATION, auth)
            .body(body_bytes)
            .send()
            .await
            .with_context(|| format!("Volcengine DNS {} network error", action))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "Volcengine DNS {} invalid JSON (HTTP {}): {}",
                action, status, text
            )
        })?;

        if let Some(err) = json.pointer("/ResponseMetadata/Error") {
            let code = err.get("Code").and_then(|v| v.as_str()).unwrap_or_default();
            if !code.is_empty() {
                let msg = err
                    .get("Message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                return Err(anyhow!(
                    "Volcengine DNS {} failed [{}]: {}",
                    action,
                    code,
                    msg
                ));
            }
        }
        if !status.is_success() {
            return Err(anyhow!(
                "Volcengine DNS {} HTTP {}: {}",
                action,
                status,
                text
            ));
        }
        Ok(json
            .get("Result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let res = self
            .call_api(
                Method::GET,
                "ListZones",
                &[("PageNumber", "1"), ("PageSize", "500")],
                None,
            )
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("Zones").and_then(|v| v.as_array()) {
            for z in arr {
                let zid = z.get("ZID").map(json_val_to_id).unwrap_or_default();
                let name = z
                    .get("ZoneName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let cnt = z.get("RecordCount").and_then(|v| v.as_u64()).unwrap_or(0);
                if !name.is_empty() && !zid.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: zid,
                        record_count: cnt,
                        provider: DnsProviderKind::Volcengine,
                        provider_label: DnsProviderKind::Volcengine.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_zid(&self, domain_name: &str) -> Result<i64> {
        let clean = domain_name.trim().trim_end_matches('.');
        let res = self
            .call_api(
                Method::GET,
                "ListZones",
                &[("Key", clean), ("PageNumber", "1"), ("PageSize", "100")],
                None,
            )
            .await?;
        if let Some(arr) = res.get("Zones").and_then(|v| v.as_array()) {
            for z in arr {
                let name = z
                    .get("ZoneName")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if name.eq_ignore_ascii_case(clean) {
                    if let Some(zid) = z.get("ZID").and_then(|v| v.as_i64()) {
                        return Ok(zid);
                    }
                }
            }
        }
        Err(anyhow!("火山引擎 DNS 账户下未找到主域名 '{}'", clean))
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zid = self.resolve_zid(clean_domain).await?;
        let zid_str = zid.to_string();

        let mut query: Vec<(&str, &str)> = vec![
            ("ZID", zid_str.as_str()),
            ("PageNumber", "1"),
            ("PageSize", "500"),
        ];
        let rr_clean = rr_keyword.map(str::trim).filter(|s| !s.is_empty());
        if let Some(rr) = rr_clean {
            query.push(("Host", rr));
            query.push(("SearchMode", "exact"));
        }

        let res = self
            .call_api(Method::GET, "ListRecords", &query, None)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("Records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("RecordID").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let host = r
                    .get("Host")
                    .and_then(|v| v.as_str())
                    .unwrap_or("@")
                    .to_string();
                if let Some(filter_rr) = rr_clean {
                    if !host.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("Type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let value = r
                    .get("Value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("TTL").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let enable = r.get("Enable").and_then(|v| v.as_bool()).unwrap_or(true);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(
                        DnsProviderKind::Volcengine,
                        &zid_str,
                        &raw_id,
                    ),
                    domain_name: clean_domain.to_string(),
                    rr: host,
                    record_type: rtype,
                    value,
                    ttl,
                    status: if enable {
                        "ENABLE".to_string()
                    } else {
                        "DISABLE".to_string()
                    },
                    priority: None,
                    provider: DnsProviderKind::Volcengine,
                });
            }
        }
        Ok(out)
    }

    fn format_volc_value(
        record_type: &str,
        value: &str,
        priority: Option<u16>,
    ) -> Result<String> {
        let rtype = record_type.trim().to_ascii_uppercase();
        match rtype.as_str() {
            "SRV" => {
                let (p, w, port, target) = parse_srv_value(value, priority)?;
                Ok(format!("{} {} {} {}", p, w, port, target))
            }
            "TXT" => Ok(value.trim().trim_matches('"').to_string()),
            "CNAME" | "NS" | "MX" => Ok(value.trim().trim_end_matches('.').to_string()),
            _ => Ok(value.trim().to_string()),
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
    ) -> Result<String> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let zid = self.resolve_zid(clean_domain).await?;
        let rtype = record_type.trim().to_ascii_uppercase();
        let val = Self::format_volc_value(&rtype, value, priority)?;
        let host = if rr.trim().is_empty() { "@" } else { rr.trim() };

        let mut body = serde_json::json!({
            "ZID": zid,
            "Host": host,
            "Type": rtype,
            "Value": val,
            "TTL": ttl.clamp(60, 86400),
            "Line": "default",
        });
        if rtype == "MX" {
            body["PQDN"] = serde_json::json!(priority.unwrap_or(10));
        }

        let res = self
            .call_api(Method::POST, "CreateRecord", &[], Some(&body))
            .await?;
        let raw_id = res.get("RecordID").map(json_val_to_id).unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("Volcengine CreateRecord missing RecordID"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::Volcengine,
            &zid.to_string(),
            &raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        raw_record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let rtype = record_type.trim().to_ascii_uppercase();
        let val = Self::format_volc_value(&rtype, value, priority)?;
        let host = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let body = serde_json::json!({
            "RecordID": raw_record_id,
            "Host": host,
            "Type": rtype,
            "Value": val,
            "TTL": ttl.clamp(60, 86400),
            "Line": "default",
        });
        self.call_api(Method::POST, "UpdateRecord", &[], Some(&body))
            .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, raw_record_id: &str) -> Result<()> {
        let body = serde_json::json!({
            "RecordID": raw_record_id,
        });
        self.call_api(Method::POST, "DeleteRecord", &[], Some(&body))
            .await?;
        Ok(())
    }
}

// ============================================================================
// 8. Baidu AI Cloud DNS (dns.baidubce.com, bce-auth-v1)
// ============================================================================

pub fn sign_baidu_bce_v1(
    ak: &str,
    sk: &str,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    host: &str,
    iso_date: &str,
) -> String {
    let auth_prefix = format!("bce-auth-v1/{}/{}/1800", ak.trim(), iso_date.trim());
    let signing_key_hex = hex_lower(&hmac_sha256(sk.as_bytes(), auth_prefix.as_bytes()));

    let clean_path = if path.is_empty() { "/" } else { path };
    let encoded_path = clean_path
        .split('/')
        .map(aliyun_percent_encode)
        .collect::<Vec<_>>()
        .join("/");
    let canonical_uri = if encoded_path.starts_with('/') {
        encoded_path
    } else {
        format!("/{}", encoded_path)
    };

    let mut qitems: Vec<String> = query
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
        .map(|(k, v)| format!("{}={}", aliyun_percent_encode(k), aliyun_percent_encode(v)))
        .collect();
    qitems.sort();
    let canonical_query = qitems.join("&");

    let canonical_headers = format!(
        "host:{}\nx-bce-date:{}",
        aliyun_percent_encode(host.trim()),
        aliyun_percent_encode(iso_date.trim())
    );
    let signed_headers = "host;x-bce-date";
    let canonical_req = format!(
        "{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers
    );
    let signature = hex_lower(&hmac_sha256(
        signing_key_hex.as_bytes(),
        canonical_req.as_bytes(),
    ));
    format!("{}/{}/{}", auth_prefix, signed_headers, signature)
}

#[derive(Clone)]
pub struct BaiduDnsClient {
    http: Client,
    ak: String,
    sk: String,
}

impl BaiduDnsClient {
    pub fn new(cfg: &BaiduDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("百度智能云 DNS Access Key / Secret Key 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            ak: cfg.access_key.trim().to_string(),
            sk: cfg.secret_key.trim().to_string(),
        })
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let iso_date = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let auth = sign_baidu_bce_v1(
            &self.ak,
            &self.sk,
            method.as_str(),
            path,
            query,
            BAIDU_DNS_HOST,
            &iso_date,
        );

        let mut url = format!("https://{}{}", BAIDU_DNS_HOST, path);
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
            .header("Host", BAIDU_DNS_HOST)
            .header("x-bce-date", &iso_date)
            .header(AUTHORIZATION, auth);
        if let Some(b) = body {
            req = req
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(serde_json::to_vec(&b)?);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("Baidu DNS {} {} network error", method, path))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(anyhow!(
                "Baidu DNS {} {} failed (HTTP {}): {}",
                method,
                path,
                status,
                text
            ));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text).with_context(|| {
            format!(
                "Baidu DNS {} {} invalid JSON (HTTP {}): {}",
                method, path, status, text
            )
        })
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .request_json(Method::GET, "/v1/dns/zone", &[("maxKeys", "500")], None)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("zones").and_then(|v| v.as_array()) {
            for z in arr {
                let id = z.get("id").map(json_val_to_id).unwrap_or_default();
                let name = z
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_string();
                if !name.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: 0,
                        provider: DnsProviderKind::Baidu,
                        provider_label: DnsProviderKind::Baidu.label(),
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
        let path = format!("/v1/dns/zone/{}/record", clean_domain);
        let mut query = vec![("maxKeys", "500")];
        let rr_clean = rr_keyword.map(str::trim).filter(|s| !s.is_empty());
        if let Some(rr) = rr_clean {
            query.push(("rr", rr));
        }

        let json = self.request_json(Method::GET, &path, &query, None).await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let rr = r
                    .get("rr")
                    .and_then(|v| v.as_str())
                    .unwrap_or("@")
                    .to_string();
                if let Some(filter_rr) = rr_clean {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let value = r
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("ttl").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let status_raw = r
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("running");
                let prio = r
                    .get("priority")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Baidu, clean_domain, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status: if status_raw.eq_ignore_ascii_case("running")
                        || status_raw.eq_ignore_ascii_case("enable")
                    {
                        "ENABLE".to_string()
                    } else {
                        status_raw.to_ascii_uppercase()
                    },
                    priority: prio,
                    provider: DnsProviderKind::Baidu,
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
        let clean_rr = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let formatted_val = match rtype.as_str() {
            "SRV" => {
                let (p, w, port, target) = parse_srv_value(value, priority)?;
                format!("{} {} {} {}", p, w, port, target)
            }
            "TXT" => value.trim().trim_matches('"').to_string(),
            "CNAME" | "NS" | "MX" => value.trim().trim_end_matches('.').to_string(),
            _ => value.trim().to_string(),
        };

        let mut payload = serde_json::json!({
            "rr": clean_rr,
            "type": rtype,
            "value": formatted_val,
            "ttl": ttl.clamp(60, 86400),
            "line": "default",
        });
        if rtype == "MX" {
            payload["priority"] = serde_json::json!(priority.unwrap_or(10));
        }

        let path = format!("/v1/dns/zone/{}/record", clean_domain);
        let tok = random_nonce_hex();
        let res = self
            .request_json(
                Method::POST,
                &path,
                &[("clientToken", tok.as_str())],
                Some(payload),
            )
            .await?;

        let mut raw_id = res.get("id").map(json_val_to_id).unwrap_or_default();
        if raw_id.is_empty() {
            let list = self
                .describe_domain_records(clean_domain, Some(clean_rr))
                .await
                .unwrap_or_default();
            if let Some(found) = list.into_iter().find(|item| {
                item.record_type.eq_ignore_ascii_case(&rtype)
                    && item
                        .value
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(formatted_val.trim_end_matches('.'))
            }) {
                return Ok(found.record_id);
            }
            raw_id = "created".to_string();
        }
        Ok(encode_composite_id(
            DnsProviderKind::Baidu,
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
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let clean_rr = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let formatted_val = match rtype.as_str() {
            "SRV" => {
                let (p, w, port, target) = parse_srv_value(value, priority)?;
                format!("{} {} {} {}", p, w, port, target)
            }
            "TXT" => value.trim().trim_matches('"').to_string(),
            "CNAME" | "NS" | "MX" => value.trim().trim_end_matches('.').to_string(),
            _ => value.trim().to_string(),
        };

        let mut payload = serde_json::json!({
            "rr": clean_rr,
            "type": rtype,
            "value": formatted_val,
            "ttl": ttl.clamp(60, 86400),
        });
        if rtype == "MX" {
            payload["priority"] = serde_json::json!(priority.unwrap_or(10));
        }

        let path = format!("/v1/dns/zone/{}/record/{}", clean_domain, raw_record_id);
        let tok = random_nonce_hex();
        self.request_json(
            Method::PUT,
            &path,
            &[("clientToken", tok.as_str())],
            Some(payload),
        )
        .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let path = format!("/v1/dns/zone/{}/record/{}", clean_domain, raw_record_id);
        let tok = random_nonce_hex();
        self.request_json(
            Method::DELETE,
            &path,
            &[("clientToken", tok.as_str())],
            None,
        )
        .await?;
        Ok(())
    }
}

// ============================================================================
// 9. DNS.LA REST API (HTTP Basic Auth)
// ============================================================================

pub fn dnsla_type_to_code(record_type: &str) -> Result<u16> {
    match record_type.trim().to_ascii_uppercase().as_str() {
        "A" => Ok(1),
        "NS" => Ok(2),
        "CNAME" => Ok(5),
        "MX" => Ok(15),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        "SRV" => Ok(33),
        "CAA" => Ok(257),
        other => Err(anyhow!("DNS.LA 不支持记录类型 '{}'", other)),
    }
}

pub fn dnsla_code_to_type(code: u64) -> String {
    match code {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        256 => "URL".to_string(),
        257 => "CAA".to_string(),
        other => format!("TYPE{}", other),
    }
}

#[derive(Clone)]
pub struct DnslaClient {
    http: Client,
    basic_auth: String,
}

impl DnslaClient {
    pub fn new(cfg: &DnslaConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("DNS.LA APIID / APISecret 未配置"));
        }
        let raw = format!("{}:{}", cfg.api_id.trim(), cfg.api_secret.trim());
        Ok(Self {
            http: build_http_client()?,
            basic_auth: format!("Basic {}", BASE64.encode(raw.as_bytes())),
        })
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{}", DNSLA_API_BASE, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(AUTHORIZATION, &self.basic_auth);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("DNS.LA {} {} network error", method, path))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "DNS.LA {} {} invalid JSON (HTTP {}): {}",
                method, path, status, text
            )
        })?;
        let code = json.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
        if code != 200 || !status.is_success() {
            let msg = json
                .get("msg")
                .and_then(|v| v.as_str())
                .unwrap_or(text.as_str());
            return Err(anyhow!("DNS.LA {} failed [{}]: {}", path, code, msg));
        }
        Ok(json
            .get("data")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let data = self
            .request_json(
                Method::GET,
                "/api/domainList",
                &[("pageIndex", "1"), ("pageSize", "200")],
                None,
            )
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = data.get("results").and_then(|v| v.as_array()) {
            for d in arr {
                let id = d.get("id").map(json_val_to_id).unwrap_or_default();
                let name = d
                    .get("displayDomain")
                    .or_else(|| d.get("domain"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_string();
                if !name.is_empty() && !id.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: 0,
                        provider: DnsProviderKind::Dnsla,
                        provider_label: DnsProviderKind::Dnsla.label(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn resolve_domain_id(&self, domain_name: &str) -> Result<String> {
        let clean = domain_name.trim().trim_end_matches('.');
        for d in self.describe_domains().await? {
            if d.domain_name.eq_ignore_ascii_case(clean) {
                return Ok(d.domain_id);
            }
        }
        Err(anyhow!("DNS.LA 账户下未找到主域名 '{}'", clean))
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let domain_id = self.resolve_domain_id(clean_domain).await?;
        let mut query = vec![
            ("domainId", domain_id.as_str()),
            ("pageIndex", "1"),
            ("pageSize", "500"),
        ];
        let rr_clean = rr_keyword.map(str::trim).filter(|s| !s.is_empty());
        if let Some(rr) = rr_clean {
            query.push(("host", rr));
        }

        let data = self
            .request_json(Method::GET, "/api/recordList", &query, None)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = data.get("results").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let host = r
                    .get("host")
                    .and_then(|v| v.as_str())
                    .unwrap_or("@")
                    .to_string();
                if let Some(filter_rr) = rr_clean {
                    if !host.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let type_code = r.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
                let rtype = dnsla_code_to_type(type_code);
                let val = r
                    .get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("ttl").and_then(|v| v.as_u64()).unwrap_or(600) as u32;
                let disabled = r
                    .get("disable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let prio = r
                    .get("preference")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Dnsla, &domain_id, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr: host,
                    record_type: rtype,
                    value: val,
                    ttl,
                    status: if disabled {
                        "DISABLE".to_string()
                    } else {
                        "ENABLE".to_string()
                    },
                    priority: prio,
                    provider: DnsProviderKind::Dnsla,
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
        let domain_id = self.resolve_domain_id(clean_domain).await?;
        let type_code = dnsla_type_to_code(record_type)?;
        let host = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let formatted_val = if record_type.eq_ignore_ascii_case("SRV") {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            format!("{} {} {} {}", p, w, port, target)
        } else if record_type.eq_ignore_ascii_case("TXT") {
            value.trim().trim_matches('"').to_string()
        } else {
            value.trim().trim_end_matches('.').to_string()
        };

        let mut payload = serde_json::json!({
            "domainId": domain_id,
            "type": type_code,
            "host": host,
            "data": formatted_val,
            "ttl": ttl.clamp(60, 86400),
        });
        if type_code == 15 {
            payload["preference"] = serde_json::json!(priority.unwrap_or(10));
        }

        let data = self
            .request_json(Method::POST, "/api/record", &[], Some(payload))
            .await?;
        let raw_id = data.get("id").map(json_val_to_id).unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("DNS.LA create record returned empty id"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::Dnsla,
            &domain_id,
            &raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        raw_record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let type_code = dnsla_type_to_code(record_type)?;
        let host = if rr.trim().is_empty() { "@" } else { rr.trim() };
        let formatted_val = if record_type.eq_ignore_ascii_case("SRV") {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            format!("{} {} {} {}", p, w, port, target)
        } else if record_type.eq_ignore_ascii_case("TXT") {
            value.trim().trim_matches('"').to_string()
        } else {
            value.trim().trim_end_matches('.').to_string()
        };

        let mut payload = serde_json::json!({
            "id": raw_record_id,
            "type": type_code,
            "host": host,
            "data": formatted_val,
            "ttl": ttl.clamp(60, 86400),
        });
        if type_code == 15 {
            payload["preference"] = serde_json::json!(priority.unwrap_or(10));
        }

        self.request_json(Method::PUT, "/api/record", &[], Some(payload))
            .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, raw_record_id: &str) -> Result<()> {
        self.request_json(
            Method::DELETE,
            "/api/record",
            &[("id", raw_record_id)],
            None,
        )
        .await?;
        Ok(())
    }
}

// ============================================================================
// 10. NameSilo JSON API v1
// ============================================================================

#[derive(Clone)]
pub struct NamesiloClient {
    http: Client,
    api_key: String,
}

impl NamesiloClient {
    pub fn new(cfg: &NamesiloConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("NameSilo API Key 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            api_key: cfg.api_key.trim().to_string(),
        })
    }

    async fn call_op(&self, op: &str, extra_query: &[(&str, &str)]) -> Result<serde_json::Value> {
        let url = format!("{}/{}", NAMESILO_API_BASE, op);
        let mut query = vec![
            ("version", "1"),
            ("type", "json"),
            ("key", self.api_key.as_str()),
        ];
        query.extend_from_slice(extra_query);

        let resp = self
            .http
            .get(&url)
            .query(&query)
            .send()
            .await
            .with_context(|| format!("NameSilo {} network error", op))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "NameSilo {} invalid JSON (HTTP {}): {}",
                op, status, text
            )
        })?;
        let reply = json
            .get("reply")
            .cloned()
            .ok_or_else(|| anyhow!("NameSilo {} missing reply: {}", op, text))?;
        let code = reply
            .get("code")
            .map(json_val_to_id)
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if code != 300 {
            let detail = reply
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!("NameSilo {} failed [{}]: {}", op, code, detail));
        }
        Ok(reply)
    }

    pub(crate) fn extract_namesilo_domains(reply: &serde_json::Value) -> Vec<String> {
        let mut names = Vec::new();
        let Some(doms) = reply.get("domains") else {
            return names;
        };
        let push_entry = |v: &serde_json::Value, acc: &mut Vec<String>| {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    acc.push(t.to_string());
                }
            } else if let Some(s) = v.get("domain").and_then(|d| d.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    acc.push(t.to_string());
                }
            }
        };
        if let Some(arr) = doms.as_array() {
            for item in arr {
                push_entry(item, &mut names);
            }
        } else if let Some(inner) = doms.get("domain") {
            if let Some(arr) = inner.as_array() {
                for item in arr {
                    push_entry(item, &mut names);
                }
            } else {
                push_entry(inner, &mut names);
            }
        } else {
            push_entry(doms, &mut names);
        }
        names
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let reply = self.call_op("listDomains", &[]).await?;
        Ok(Self::extract_namesilo_domains(&reply)
            .into_iter()
            .map(|name| DnsDomainSummary {
                domain_id: name.clone(),
                domain_name: name,
                record_count: 0,
                provider: DnsProviderKind::Namesilo,
                provider_label: DnsProviderKind::Namesilo.label(),
            })
            .collect())
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
    ) -> Result<Vec<DnsRecordItem>> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let reply = self
            .call_op("dnsListRecords", &[("domain", clean_domain)])
            .await?;

        let raw_records: Vec<&serde_json::Value> = match reply.get("resource_record") {
            Some(serde_json::Value::Array(arr)) => arr.iter().collect(),
            Some(obj @ serde_json::Value::Object(_)) => vec![obj],
            _ => Vec::new(),
        };

        let mut out = Vec::new();
        for r in raw_records {
            let raw_id = r.get("record_id").map(json_val_to_id).unwrap_or_default();
            if raw_id.is_empty() {
                continue;
            }
            let host = r.get("host").and_then(|v| v.as_str()).unwrap_or_default();
            let rr = fqdn_to_rr(host, clean_domain);
            if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                if !rr.eq_ignore_ascii_case(filter_rr) {
                    continue;
                }
            }
            let rtype = r
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_uppercase();
            let raw_val = r
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let ttl = r
                .get("ttl")
                .map(json_val_to_id)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(3600);
            let dist = r
                .get("distance")
                .map(json_val_to_id)
                .and_then(|s| s.parse::<u16>().ok());

            let value = if rtype == "SRV" && raw_val.split_whitespace().count() == 3 {
                format!("{} {}", dist.unwrap_or(0), raw_val)
            } else {
                raw_val.to_string()
            };

            out.push(DnsRecordItem {
                record_id: encode_composite_id(DnsProviderKind::Namesilo, clean_domain, &raw_id),
                domain_name: clean_domain.to_string(),
                rr,
                record_type: rtype,
                value,
                ttl,
                status: "ENABLE".to_string(),
                priority: dist,
                provider: DnsProviderKind::Namesilo,
            });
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
        let rrhost = if rr.trim().is_empty() || rr.trim() == "@" {
            ""
        } else {
            rr.trim()
        };
        let ttl_str = ttl.clamp(3600, 2592000).to_string();

        let (rrvalue, dist_opt) = if rtype == "SRV" {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            (format!("{} {} {}", w, port, target), Some(p))
        } else if rtype == "MX" {
            (
                value.trim().trim_end_matches('.').to_string(),
                Some(priority.unwrap_or(10)),
            )
        } else if rtype == "TXT" {
            (value.trim().trim_matches('"').to_string(), None)
        } else {
            (value.trim().trim_end_matches('.').to_string(), None)
        };

        let dist_str = dist_opt.unwrap_or(0).to_string();
        let mut query = vec![
            ("domain", clean_domain),
            ("rrtype", rtype.as_str()),
            ("rrhost", rrhost),
            ("rrvalue", rrvalue.as_str()),
            ("rrttl", ttl_str.as_str()),
        ];
        if dist_opt.is_some() {
            query.push(("rrdistance", dist_str.as_str()));
        }

        let reply = self.call_op("dnsAddRecord", &query).await?;
        let raw_id = reply
            .get("record_id")
            .map(json_val_to_id)
            .unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("NameSilo dnsAddRecord missing record_id"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::Namesilo,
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
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let rtype = record_type.trim().to_ascii_uppercase();
        let rrhost = if rr.trim().is_empty() || rr.trim() == "@" {
            ""
        } else {
            rr.trim()
        };
        let ttl_str = ttl.clamp(3600, 2592000).to_string();

        let (rrvalue, dist_opt) = if rtype == "SRV" {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            (format!("{} {} {}", w, port, target), Some(p))
        } else if rtype == "MX" {
            (
                value.trim().trim_end_matches('.').to_string(),
                Some(priority.unwrap_or(10)),
            )
        } else if rtype == "TXT" {
            (value.trim().trim_matches('"').to_string(), None)
        } else {
            (value.trim().trim_end_matches('.').to_string(), None)
        };

        let dist_str = dist_opt.unwrap_or(0).to_string();
        let mut query = vec![
            ("domain", clean_domain),
            ("rrid", raw_record_id),
            ("rrhost", rrhost),
            ("rrvalue", rrvalue.as_str()),
            ("rrttl", ttl_str.as_str()),
        ];
        if dist_opt.is_some() {
            query.push(("rrdistance", dist_str.as_str()));
        }
        self.call_op("dnsUpdateRecord", &query).await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        self.call_op(
            "dnsDeleteRecord",
            &[("domain", clean_domain), ("rrid", raw_record_id)],
        )
        .await?;
        Ok(())
    }
}

// ============================================================================
// 11. Porkbun DNS API v3
// ============================================================================

#[derive(Clone)]
pub struct PorkbunClient {
    http: Client,
    api_key: String,
    secret_api_key: String,
}

impl PorkbunClient {
    pub fn new(cfg: &PorkbunConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("Porkbun API Key / Secret API Key 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            api_key: cfg.api_key.trim().to_string(),
            secret_api_key: cfg.secret_api_key.trim().to_string(),
        })
    }

    async fn post_json(&self, path: &str, mut payload: serde_json::Value) -> Result<serde_json::Value> {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "apikey".to_string(),
                serde_json::Value::String(self.api_key.clone()),
            );
            obj.insert(
                "secretapikey".to_string(),
                serde_json::Value::String(self.secret_api_key.clone()),
            );
        }
        let url = format!("{}{}", PORKBUN_API_BASE, path);
        let resp = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .with_context(|| format!("Porkbun {} network error", path))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text).with_context(|| {
            format!("Porkbun {} invalid JSON (HTTP {}): {}", path, status, text)
        })?;
        let st = json
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !st.eq_ignore_ascii_case("SUCCESS") || !status.is_success() {
            let msg = json
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or(text.as_str());
            return Err(anyhow!("Porkbun {} failed: {}", path, msg));
        }
        Ok(json)
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .post_json("/domain/listAll", serde_json::json!({}))
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("domains").and_then(|v| v.as_array()) {
            for d in arr {
                let name = d
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if !name.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_id: name.clone(),
                        domain_name: name,
                        record_count: 0,
                        provider: DnsProviderKind::Porkbun,
                        provider_label: DnsProviderKind::Porkbun.label(),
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
        let path = format!("/dns/retrieve/{}", clean_domain);
        let json = self.post_json(&path, serde_json::json!({})).await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let rr = fqdn_to_rr(name, clean_domain);
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let content = r
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let ttl = r
                    .get("ttl")
                    .map(json_val_to_id)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(600);
                let prio = r
                    .get("prio")
                    .map(json_val_to_id)
                    .and_then(|s| s.parse::<u16>().ok());

                let value = if rtype == "SRV" && content.split_whitespace().count() == 3 {
                    format!("{} {}", prio.unwrap_or(0), content)
                } else {
                    content.to_string()
                };

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Porkbun, clean_domain, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status: "ENABLE".to_string(),
                    priority: prio,
                    provider: DnsProviderKind::Porkbun,
                });
            }
        }
        Ok(out)
    }

    fn build_porkbun_payload(
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<serde_json::Value> {
        let rtype = record_type.trim().to_ascii_uppercase();
        let name = if rr.trim().is_empty() || rr.trim() == "@" {
            ""
        } else {
            rr.trim()
        };
        let ttl_str = ttl.max(600).to_string();

        let mut payload = serde_json::json!({
            "name": name,
            "type": rtype,
            "ttl": ttl_str,
        });

        if rtype == "SRV" {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            payload["prio"] = serde_json::json!(p.to_string());
            payload["content"] = serde_json::json!(format!("{} {} {}", w, port, target));
        } else if rtype == "MX" {
            payload["prio"] = serde_json::json!(priority.unwrap_or(10).to_string());
            payload["content"] = serde_json::json!(value.trim().trim_end_matches('.'));
        } else if rtype == "TXT" {
            payload["content"] = serde_json::json!(value.trim().trim_matches('"'));
        } else {
            payload["content"] = serde_json::json!(value.trim().trim_end_matches('.'));
        }
        Ok(payload)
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
        let payload = Self::build_porkbun_payload(rr, record_type, value, ttl, priority)?;
        let path = format!("/dns/create/{}", clean_domain);
        let json = self.post_json(&path, payload).await?;
        let raw_id = json.get("id").map(json_val_to_id).unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("Porkbun create record missing id"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::Porkbun,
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
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let payload = Self::build_porkbun_payload(rr, record_type, value, ttl, priority)?;
        let path = format!("/dns/edit/{}/{}", clean_domain, raw_record_id);
        self.post_json(&path, payload).await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let path = format!("/dns/delete/{}/{}", clean_domain, raw_record_id);
        self.post_json(&path, serde_json::json!({})).await?;
        Ok(())
    }
}

// ============================================================================
// 12. Vercel DNS REST API
// ============================================================================

#[derive(Clone)]
pub struct VercelDnsClient {
    http: Client,
    api_token: String,
    team_id: String,
}

impl VercelDnsClient {
    pub fn new(cfg: &VercelDnsConfig) -> Result<Self> {
        if !cfg.is_configured() {
            return Err(anyhow!("Vercel DNS API Token 未配置"));
        }
        Ok(Self {
            http: build_http_client()?,
            api_token: cfg.api_token.trim().to_string(),
            team_id: cfg.team_id.trim().to_string(),
        })
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        extra_query: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let url = format!("{}{}", VERCEL_API_BASE, path);
        let mut query: Vec<(&str, &str)> = extra_query.to_vec();
        if !self.team_id.is_empty() {
            query.push(("teamId", self.team_id.as_str()));
        }

        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(AUTHORIZATION, format!("Bearer {}", self.api_token));
        if !query.is_empty() {
            req = req.query(&query);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("Vercel DNS {} {} network error", method, path))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            let msg = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|j| {
                    j.pointer("/error/message")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or(text);
            return Err(anyhow!(
                "Vercel DNS {} {} failed (HTTP {}): {}",
                method,
                path,
                status,
                msg
            ));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text).with_context(|| {
            format!(
                "Vercel DNS {} {} invalid JSON (HTTP {}): {}",
                method, path, status, text
            )
        })
    }

    pub async fn describe_domains(&self) -> Result<Vec<DnsDomainSummary>> {
        let json = self
            .request_json(Method::GET, "/v5/domains", &[("limit", "100")], None)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = json.get("domains").and_then(|v| v.as_array()) {
            for d in arr {
                let name = d
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let id = d.get("id").map(json_val_to_id).unwrap_or_default();
                if !name.is_empty() {
                    out.push(DnsDomainSummary {
                        domain_name: name,
                        domain_id: id,
                        record_count: 0,
                        provider: DnsProviderKind::Vercel,
                        provider_label: DnsProviderKind::Vercel.label(),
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
        let path = format!("/v4/domains/{}/records", clean_domain);
        let json = self
            .request_json(Method::GET, &path, &[("limit", "200")], None)
            .await?;

        let mut out = Vec::new();
        if let Some(arr) = json.get("records").and_then(|v| v.as_array()) {
            for r in arr {
                let raw_id = r.get("id").map(json_val_to_id).unwrap_or_default();
                if raw_id.is_empty() {
                    continue;
                }
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                let rr = if name.is_empty() || name == "@" {
                    "@".to_string()
                } else {
                    fqdn_to_rr(name, clean_domain)
                };
                if let Some(filter_rr) = rr_keyword.map(str::trim).filter(|s| !s.is_empty()) {
                    if !rr.eq_ignore_ascii_case(filter_rr) {
                        continue;
                    }
                }
                let rtype = r
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let value = r
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let ttl = r.get("ttl").and_then(|v| v.as_u64()).unwrap_or(60) as u32;
                let prio = r
                    .get("mxPriority")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16);

                out.push(DnsRecordItem {
                    record_id: encode_composite_id(DnsProviderKind::Vercel, clean_domain, &raw_id),
                    domain_name: clean_domain.to_string(),
                    rr,
                    record_type: rtype,
                    value,
                    ttl,
                    status: "ENABLE".to_string(),
                    priority: prio,
                    provider: DnsProviderKind::Vercel,
                });
            }
        }
        Ok(out)
    }

    fn build_vercel_payload(
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<serde_json::Value> {
        let rtype = record_type.trim().to_ascii_uppercase();
        let name = if rr.trim().is_empty() || rr.trim() == "@" {
            ""
        } else {
            rr.trim()
        };
        let ttl_val = ttl.clamp(60, 86400);

        if rtype == "SRV" {
            let (p, w, port, target) = parse_srv_value(value, priority)?;
            return Ok(serde_json::json!({
                "name": name,
                "type": "SRV",
                "ttl": ttl_val,
                "srv": {
                    "priority": p,
                    "weight": w,
                    "port": port,
                    "target": target,
                }
            }));
        }

        let clean_val = if rtype == "TXT" {
            value.trim().trim_matches('"').to_string()
        } else {
            value.trim().trim_end_matches('.').to_string()
        };
        let mut payload = serde_json::json!({
            "name": name,
            "type": rtype,
            "value": clean_val,
            "ttl": ttl_val,
        });
        if rtype == "MX" {
            payload["mxPriority"] = serde_json::json!(priority.unwrap_or(10));
        }
        Ok(payload)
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
        let payload = Self::build_vercel_payload(rr, record_type, value, ttl, priority)?;
        let path = format!("/v2/domains/{}/records", clean_domain);
        let json = self
            .request_json(Method::POST, &path, &[], Some(payload))
            .await?;
        let raw_id = json
            .get("uid")
            .or_else(|| json.get("id"))
            .map(json_val_to_id)
            .unwrap_or_default();
        if raw_id.is_empty() {
            return Err(anyhow!("Vercel create record missing uid"));
        }
        Ok(encode_composite_id(
            DnsProviderKind::Vercel,
            clean_domain,
            &raw_id,
        ))
    }

    pub async fn update_domain_record(
        &self,
        raw_record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let payload = Self::build_vercel_payload(rr, record_type, value, ttl, priority)?;
        let path = format!("/v1/domains/records/{}", raw_record_id);
        self.request_json(Method::PATCH, &path, &[], Some(payload))
            .await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, domain_name: &str, raw_record_id: &str) -> Result<()> {
        let clean_domain = domain_name.trim().trim_end_matches('.');
        let path = format!("/v2/domains/{}/records/{}", clean_domain, raw_record_id);
        self.request_json(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_providers::{decode_composite_id, CompositeRecordId};

    #[test]
    fn all_13_providers_composite_id_roundtrip() {
        for kind in DnsProviderKind::ALL {
            let scope = if kind == DnsProviderKind::Aliyun {
                ""
            } else {
                "scope.example.com"
            };
            let encoded = encode_composite_id(kind, scope, "rec_9876543210");
            let decoded = decode_composite_id(&encoded).unwrap();
            assert_eq!(
                decoded,
                CompositeRecordId {
                    provider: kind,
                    scope: scope.to_string(),
                    raw_id: "rec_9876543210".to_string(),
                }
            );
        }
    }

    #[test]
    fn aliyun_esa_type_mapping_srv_payload_and_ak_reuse() {
        assert_eq!(
            AliyunEsaClient::classify_esa_record_type("A/AAAA", "100.93.179.102"),
            "A"
        );
        assert_eq!(
            AliyunEsaClient::classify_esa_record_type("A/AAAA", "2408:8207::1"),
            "AAAA"
        );
        assert_eq!(
            AliyunEsaClient::classify_esa_record_type("cname", "vip.gz.frp.one"),
            "CNAME"
        );

        let (wt_a, data_a, st_a) =
            AliyunEsaClient::build_esa_record_payload("A", "1.2.3.4", None).unwrap();
        assert_eq!(wt_a, "A/AAAA");
        assert_eq!(data_a, r#"{"Value":"1.2.3.4"}"#);
        assert_eq!(st_a, None);

        let (wt_cname, data_cname, st_cname) =
            AliyunEsaClient::build_esa_record_payload("CNAME", "vip.gz.frp.one.", None).unwrap();
        assert_eq!(wt_cname, "CNAME");
        assert_eq!(data_cname, r#"{"Value":"vip.gz.frp.one"}"#);
        assert_eq!(st_cname, Some("Domain"));

        let (wt_srv, data_srv, _) =
            AliyunEsaClient::build_esa_record_payload("SRV", "0 5 25565 mc.example.com.", None)
                .unwrap();
        assert_eq!(wt_srv, "SRV");
        let parsed_srv: serde_json::Value = serde_json::from_str(&data_srv).unwrap();
        assert_eq!(parsed_srv["Priority"], 0);
        assert_eq!(parsed_srv["Weight"], 5);
        assert_eq!(parsed_srv["Port"], 25565);
        assert_eq!(parsed_srv["Value"], "mc.example.com");

        // Credential reuse logic
        let ali = AliyunConfig {
            access_key_id: "LTAI_ALI".into(),
            access_key_secret: "SEC_ALI".into(),
            default_ttl: 600,
        };
        let mut esa = AliyunEsaConfig::default();
        assert!(!esa.is_configured_with(&ali));
        esa.reuse_aliyun_ak = true;
        assert_eq!(
            esa.resolve_credentials(&ali),
            Some(("LTAI_ALI".into(), "SEC_ALI".into()))
        );
        esa.access_key_id = "LTAI_ESA".into();
        esa.access_key_secret = "SEC_ESA".into();
        assert_eq!(
            esa.resolve_credentials(&ali),
            Some(("LTAI_ESA".into(), "SEC_ESA".into()))
        );

        // POP POST vs GET signature difference check
        let sig_get = sign_pop_request("GET", "Action=ListSites&Version=2024-09-10", "sk").unwrap();
        let sig_post =
            sign_pop_request("POST", "Action=CreateRecord&Version=2024-09-10", "sk").unwrap();
        assert_ne!(sig_get, sig_post);
    }

    #[test]
    fn volcengine_v4_and_baidu_bce_v1_signatures() {
        let body = br#"{"ZID":123,"Host":"frp","Type":"A","Value":"1.2.3.4","TTL":600,"Line":"default"}"#;
        let (volc_auth, body_hash) = sign_volcengine_v4(
            "AKLTtest123",
            "SKtest456",
            "POST",
            "open.volcengineapi.com",
            "cn-north-1",
            "DNS",
            "Action=CreateRecord&Version=2018-08-01",
            "20261231T063000Z",
            body,
        )
        .unwrap();
        assert_eq!(body_hash, sha256_hex(body));
        assert!(volc_auth.starts_with(
            "HMAC-SHA256 Credential=AKLTtest123/20261231/cn-north-1/DNS/request, SignedHeaders=content-type;host;x-content-sha256;x-date, Signature="
        ));

        // Verify Baidu BCE v1 two-stage hex signingKey algorithm matches official reference
        let bd_auth = sign_baidu_bce_v1(
            "ak_baidu",
            "sk_baidu",
            "GET",
            "/v1/dns/zone/example.com/record",
            &[("maxKeys", "500"), ("rr", "frp")],
            "dns.baidubce.com",
            "2026-12-31T06:30:00Z",
        );
        let expected_prefix = "bce-auth-v1/ak_baidu/2026-12-31T06:30:00Z/1800";
        let sk_hex = hex_lower(&hmac_sha256(b"sk_baidu", expected_prefix.as_bytes()));
        let expected_creq = "GET\n/v1/dns/zone/example.com/record\nmaxKeys=500&rr=frp\nhost:dns.baidubce.com\nx-bce-date:2026-12-31T06%3A30%3A00Z";
        let expected_sig = hex_lower(&hmac_sha256(sk_hex.as_bytes(), expected_creq.as_bytes()));
        assert_eq!(
            bd_auth,
            format!("{}/host;x-bce-date/{}", expected_prefix, expected_sig)
        );
    }

    #[test]
    fn dnsla_type_codes_and_namesilo_domain_shapes() {
        for (t, code) in [
            ("A", 1u16),
            ("NS", 2),
            ("CNAME", 5),
            ("MX", 15),
            ("TXT", 16),
            ("AAAA", 28),
            ("SRV", 33),
            ("CAA", 257),
        ] {
            assert_eq!(dnsla_type_to_code(t).unwrap(), code);
            assert_eq!(dnsla_code_to_type(code as u64), t);
        }

        let shape_a = serde_json::json!({ "domains": ["a.com", "b.org"] });
        assert_eq!(
            NamesiloClient::extract_namesilo_domains(&shape_a),
            vec!["a.com", "b.org"]
        );
        let shape_b = serde_json::json!({ "domains": { "domain": [{ "domain": "c.net" }] } });
        assert_eq!(
            NamesiloClient::extract_namesilo_domains(&shape_b),
            vec!["c.net"]
        );
        let shape_c = serde_json::json!({ "domains": { "domain": "solo.io" } });
        assert_eq!(
            NamesiloClient::extract_namesilo_domains(&shape_c),
            vec!["solo.io"]
        );
    }
}
