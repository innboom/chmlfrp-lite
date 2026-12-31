use crate::chmlfrp::NodeInfo;
use crate::config::DnsRecordMode;
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::Rng;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

const ALIYUN_DNS_ENDPOINT: &str = "https://alidns.aliyuncs.com/";

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliyunDomainSummary {
    #[serde(rename = "DomainName")]
    pub domain_name: String,
    #[serde(rename = "DomainId", default)]
    pub domain_id: String,
    #[serde(rename = "RecordCount", default)]
    pub record_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliyunDnsRecord {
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
}

#[derive(Clone)]
pub struct AliyunDnsClient {
    http: Client,
    access_key_id: String,
    access_key_secret: String,
}

impl AliyunDnsClient {
    pub fn new(access_key_id: &str, access_key_secret: &str) -> Result<Self> {
        if access_key_id.trim().is_empty() || access_key_secret.trim().is_empty() {
            return Err(anyhow!("Aliyun AccessKeyId / AccessKeySecret is empty"));
        }
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("chmlfrp-lite/0.1.0")
            .build()
            .context("failed to initialize Aliyun HTTP client")?;
        Ok(Self {
            http,
            access_key_id: access_key_id.trim().to_string(),
            access_key_secret: access_key_secret.trim().to_string(),
        })
    }

    async fn call_rpc(&self, action: &str, extra_params: &[(&str, &str)]) -> Result<serde_json::Value> {
        let timestamp = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let nonce: u64 = rand::thread_rng().gen();
        let nonce_str = format!("{:016x}", nonce);

        let mut params = BTreeMap::new();
        params.insert("Format", "JSON");
        params.insert("Version", "2015-01-09");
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
        let signature = sign_pop_get(&canonical_query, &self.access_key_secret)?;
        let url = format!(
            "{}?{}&Signature={}",
            ALIYUN_DNS_ENDPOINT,
            canonical_query,
            aliyun_percent_encode(&signature)
        );

        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("Aliyun DNS {} network error", action))?;
        let status = resp.status();
        let text = resp.text().await?;
        let json: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("Aliyun DNS {} invalid JSON (HTTP {}): {}", action, status, text))?;

        if let Some(err_code) = json.get("Code").and_then(|v| v.as_str()) {
            let err_msg = json
                .get("Message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(anyhow!(
                "Aliyun DNS {} failed [{}]: {}",
                action,
                err_code,
                err_msg
            ));
        }

        if !status.is_success() {
            return Err(anyhow!("Aliyun DNS {} HTTP {}: {}", action, status, text));
        }

        Ok(json)
    }

    pub async fn describe_domains(&self) -> Result<Vec<AliyunDomainSummary>> {
        let json = self
            .call_rpc("DescribeDomains", &[("PageSize", "100")])
            .await?;
        let arr = json
            .pointer("/Domains/Domain")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        let domains: Vec<AliyunDomainSummary> = serde_json::from_value(arr)?;
        Ok(domains)
    }

    pub async fn describe_domain_records(
        &self,
        domain_name: &str,
        rr_keyword: Option<&str>,
        type_keyword: Option<&str>,
    ) -> Result<Vec<AliyunDnsRecord>> {
        let mut params = vec![("DomainName", domain_name), ("PageSize", "500")];
        if let Some(rr) = rr_keyword.filter(|s| !s.is_empty()) {
            params.push(("RRKeyWord", rr));
        }
        if let Some(tp) = type_keyword.filter(|s| !s.is_empty()) {
            params.push(("TypeKeyWord", tp));
        }
        let json = self.call_rpc("DescribeDomainRecords", &params).await?;
        let arr = json
            .pointer("/DomainRecords/Record")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        let records: Vec<AliyunDnsRecord> = serde_json::from_value(arr)?;
        Ok(records)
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
        let ttl_str = ttl.to_string();
        let prio_str = priority.unwrap_or(1).to_string();
        let mut params = vec![
            ("DomainName", domain_name),
            ("RR", rr),
            ("Type", record_type),
            ("Value", value),
            ("TTL", ttl_str.as_str()),
        ];
        if priority.is_some() || record_type.eq_ignore_ascii_case("MX") {
            params.push(("Priority", prio_str.as_str()));
        }
        let json = self.call_rpc("AddDomainRecord", &params).await?;
        Ok(json
            .get("RecordId")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string())
    }

    pub async fn update_domain_record(
        &self,
        record_id: &str,
        rr: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
        priority: Option<u16>,
    ) -> Result<()> {
        let ttl_str = ttl.to_string();
        let prio_str = priority.unwrap_or(1).to_string();
        let mut params = vec![
            ("RecordId", record_id),
            ("RR", rr),
            ("Type", record_type),
            ("Value", value),
            ("TTL", ttl_str.as_str()),
        ];
        if priority.is_some() || record_type.eq_ignore_ascii_case("MX") {
            params.push(("Priority", prio_str.as_str()));
        }
        self.call_rpc("UpdateDomainRecord", &params).await?;
        Ok(())
    }

    pub async fn delete_domain_record(&self, record_id: &str) -> Result<()> {
        self.call_rpc("DeleteDomainRecord", &[("RecordId", record_id)])
            .await?;
        Ok(())
    }
}

pub fn format_acme_challenge_rr(rr: &str) -> String {
    let clean = rr.trim().trim_end_matches('.');
    let stripped = clean.strip_prefix("*.").unwrap_or(clean);
    if stripped.is_empty() || stripped == "@" || stripped == "*" {
        "_acme-challenge".to_string()
    } else {
        format!("_acme-challenge.{}", stripped)
    }
}

pub fn select_dns_target(mode: DnsRecordMode, node: &NodeInfo) -> Result<(&'static str, String)> {
    let ip_domain = node.ip.trim();
    let real_ip = node.real_ip.trim();

    match mode {
        DnsRecordMode::A => {
            if real_ip.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) {
                Ok(("A", real_ip.to_string()))
            } else if ip_domain.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) {
                Ok(("A", ip_domain.to_string()))
            } else {
                Err(anyhow!("node {} has no IPv4 address for A record", node.name))
            }
        }
        DnsRecordMode::Aaaa => {
            if let Some(v6) = node.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Ok(("AAAA", v6.to_string()))
            } else {
                Err(anyhow!("node {} has no IPv6 address for AAAA record", node.name))
            }
        }
        DnsRecordMode::Cname => {
            if !ip_domain.is_empty() && ip_domain.parse::<IpAddr>().is_err() {
                Ok(("CNAME", ip_domain.to_string()))
            } else {
                Err(anyhow!(
                    "node {} has no domain target for CNAME record (ip={})",
                    node.name,
                    ip_domain
                ))
            }
        }
        DnsRecordMode::Auto => {
            if !ip_domain.is_empty() && ip_domain.parse::<IpAddr>().is_err() {
                Ok(("CNAME", ip_domain.to_string()))
            } else if real_ip.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) {
                Ok(("A", real_ip.to_string()))
            } else if ip_domain.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) {
                Ok(("A", ip_domain.to_string()))
            } else if let Some(v6) = node.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Ok(("AAAA", v6.to_string()))
            } else {
                Err(anyhow!("node {} has no usable IP or domain for DNS", node.name))
            }
        }
    }
}

pub fn format_srv_rr(srv_prefix: &str, rr: &str) -> String {
    let prefix = srv_prefix.trim().trim_end_matches('.');
    let prefix = if prefix.is_empty() {
        "_service._tcp"
    } else {
        prefix
    };
    if rr == "@" || rr.is_empty() {
        prefix.to_string()
    } else {
        format!("{}.{}", prefix, rr)
    }
}

pub fn format_srv_target(full_domain: &str) -> String {
    let clean = full_domain.trim().trim_end_matches('.');
    format!("{}.", clean)
}

/// Splits a full hostname like `mc.sub.example.com` into `(DomainName, RR)`.
/// Uses `explicit_root` if given, otherwise matches the longest suffix in `known_roots`,
/// and finally falls back to the last two labels.
pub fn split_domain(
    full_domain: &str,
    known_roots: &[String],
    explicit_root: Option<&str>,
) -> Result<(String, String)> {
    let full = full_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if full.is_empty() || !full.contains('.') {
        return Err(anyhow!("invalid domain '{}'", full_domain));
    }

    if let Some(root) = explicit_root
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if full == root {
            return Ok((root, "@".to_string()));
        }
        let suffix = format!(".{}", root);
        if let Some(prefix) = full.strip_suffix(&suffix) {
            return Ok((root, prefix.to_string()));
        }
        return Err(anyhow!(
            "full domain '{}' does not belong to root domain '{}'",
            full,
            root
        ));
    }

    let mut best_root: Option<String> = None;
    for candidate in known_roots {
        let root = candidate.trim().trim_end_matches('.').to_ascii_lowercase();
        if root.is_empty() {
            continue;
        }
        let matches = full == root || full.ends_with(&format!(".{}", root));
        if matches
            && best_root
                .as_ref()
                .map(|b| root.len() > b.len())
                .unwrap_or(true)
        {
            best_root = Some(root);
        }
    }

    if let Some(root) = best_root {
        if full == root {
            return Ok((root, "@".to_string()));
        }
        let prefix = full
            .strip_suffix(&format!(".{}", root))
            .unwrap_or("@")
            .to_string();
        return Ok((root, prefix));
    }

    let labels: Vec<&str> = full.split('.').collect();
    if labels.len() < 2 {
        return Err(anyhow!("invalid domain '{}'", full_domain));
    }
    let root = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let rr = if labels.len() == 2 {
        "@".to_string()
    } else {
        labels[..labels.len() - 2].join(".")
    };
    Ok((root, rr))
}

/// Aliyun POP RFC 3986 percent encoding: `A-Za-z0-9-_.~` are unencoded; space -> `%20`, `*` -> `%2A`, `~` unencoded.
pub fn aliyun_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{:02X}", b));
            }
        }
    }
    out
}

pub fn build_canonical_query(params: &BTreeMap<&str, &str>) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", aliyun_percent_encode(k), aliyun_percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn sign_pop_request(
    http_method: &str,
    canonical_query: &str,
    access_key_secret: &str,
) -> Result<String> {
    let method = http_method.trim().to_ascii_uppercase();
    let string_to_sign = format!("{}&%2F&{}", method, aliyun_percent_encode(canonical_query));
    let hmac_key = format!("{}&", access_key_secret);
    let mut mac = HmacSha1::new_from_slice(hmac_key.as_bytes())
        .map_err(|e| anyhow!("HMAC key error: {}", e))?;
    mac.update(string_to_sign.as_bytes());
    let result = mac.finalize().into_bytes();
    Ok(BASE64.encode(result))
}

pub fn sign_pop_get(canonical_query: &str, access_key_secret: &str) -> Result<String> {
    sign_pop_request("GET", canonical_query, access_key_secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_rules() {
        assert_eq!(aliyun_percent_encode("a b*c~d"), "a%20b%2Ac~d");
        assert_eq!(
            aliyun_percent_encode("2015-01-09T12:00:00Z"),
            "2015-01-09T12%3A00%3A00Z"
        );
    }

    #[test]
    fn aliyun_pop_signature_vector() {
        let mut params = BTreeMap::new();
        params.insert("Action", "DescribeDomains");
        params.insert("AccessKeyId", "testid");
        params.insert("Format", "JSON");
        params.insert("SignatureMethod", "HMAC-SHA1");
        params.insert("SignatureNonce", "nonce123");
        params.insert("SignatureVersion", "1.0");
        params.insert("Timestamp", "2024-01-01T00:00:00Z");
        params.insert("Version", "2015-01-09");
        let cq = build_canonical_query(&params);
        let sig = sign_pop_get(&cq, "testsecret").unwrap();
        // Verify deterministic canonicalization + Base64 HMAC-SHA1 output
        assert_eq!(sig.len(), 28);
        assert!(sig.ends_with('='));
        assert_eq!(sign_pop_get(&cq, "testsecret").unwrap(), sig);
    }

    #[test]
    fn domain_splitting_and_srv() {
        let roots = vec!["example.com.cn".to_string(), "test.org".to_string()];
        assert_eq!(
            split_domain("app.example.com.cn", &roots, None).unwrap(),
            ("example.com.cn".into(), "app".into())
        );
        assert_eq!(
            split_domain("a.b.test.org", &roots, None).unwrap(),
            ("test.org".into(), "a.b".into())
        );
        assert_eq!(
            split_domain("test.org", &roots, None).unwrap(),
            ("test.org".into(), "@".into())
        );
        assert_eq!(
            split_domain("mc.custom.io", &[], Some("custom.io")).unwrap(),
            ("custom.io".into(), "mc".into())
        );
        assert_eq!(
            format_srv_rr("_minecraft._tcp", "play"),
            "_minecraft._tcp.play"
        );
        assert_eq!(format_srv_rr("_minecraft._tcp", "@"), "_minecraft._tcp");
    }

    #[test]
    fn acme_challenge_rr_formatting() {
        assert_eq!(format_acme_challenge_rr("@"), "_acme-challenge");
        assert_eq!(format_acme_challenge_rr("*"), "_acme-challenge");
        assert_eq!(format_acme_challenge_rr("app"), "_acme-challenge.app");
        assert_eq!(format_acme_challenge_rr("a.b"), "_acme-challenge.a.b");
        assert_eq!(
            format_acme_challenge_rr("*.sub"),
            "_acme-challenge.sub"
        );
    }
}
