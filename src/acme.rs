use crate::config::{AcmeEnvironment, AppConfig, DnsProviderKind};
use crate::dns_providers::DnsDispatcher;
use crate::logging::LogBuffer;
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::Client;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as RingKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;

const REPLAY_NONCE_HEADER: &str = "replay-nonce";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub cert_key: String,
    pub domains: Vec<String>,
    pub issuer: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub days_remaining: i64,
    pub is_staging: bool,
    pub crt_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone)]
pub struct CertPaths {
    pub crt_path: String,
    pub key_path: String,
    pub info: CertificateInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAccount {
    directory_url: String,
    account_url: String,
    pkcs8_b64: String,
    email: String,
}

#[derive(Debug, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<AcmeProblem>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthorization {
    identifier: AcmeIdentifier,
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    challenge_type: String,
    url: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    error: Option<AcmeProblem>,
}

#[derive(Debug, Deserialize)]
struct AcmeProblem {
    #[serde(rename = "type", default)]
    problem_type: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    status: Option<u16>,
}

impl std::fmt::Display for AcmeProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.detail.is_empty() {
            write!(f, "{} ({})", self.detail, self.problem_type)
        } else {
            write!(f, "{}", self.problem_type)
        }
    }
}

pub struct CertManager {
    certs_dir: PathBuf,
    logs: LogBuffer,
    issue_lock: Arc<Mutex<()>>,
}

impl CertManager {
    pub fn new(certs_dir: PathBuf, logs: LogBuffer) -> Self {
        Self {
            certs_dir,
            logs,
            issue_lock: Arc::new(Mutex::new(())),
        }
    }

    pub async fn inspect_domains(&self, raw_domains: &[String]) -> Option<CertificateInfo> {
        let domains = normalize_domains(raw_domains).ok()?;
        let cert_key = cert_key_for_domains(&domains);
        self.inspect_cert_dir(&cert_key).await.ok()
    }

    async fn inspect_cert_dir(&self, cert_key: &str) -> Result<CertificateInfo> {
        let dir = self.certs_dir.join(cert_key);
        let crt_file = dir.join("fullchain.pem");
        let key_file = dir.join("privkey.pem");
        if !tokio::fs::try_exists(&crt_file).await.unwrap_or(false)
            || !tokio::fs::try_exists(&key_file).await.unwrap_or(false)
        {
            return Err(anyhow!("certificate files missing for {}", cert_key));
        }
        let pem_bytes = tokio::fs::read(&crt_file).await?;
        parse_certificate_pem(cert_key, &crt_file, &key_file, &pem_bytes)
    }

    pub async fn list_all_certs(&self) -> Vec<CertificateInfo> {
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(&self.certs_dir).await {
            Ok(r) => r,
            Err(_) => return out,
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            if entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                let key = entry.file_name().to_string_lossy().to_string();
                if let Ok(info) = self.inspect_cert_dir(&key).await {
                    out.push(info);
                }
            }
        }
        out.sort_by(|a, b| a.cert_key.cmp(&b.cert_key));
        out
    }

    pub async fn ensure_cert_for_domains(
        &self,
        cfg: &AppConfig,
        raw_domains: &[String],
        explicit_root: Option<&str>,
        preferred_provider: Option<DnsProviderKind>,
        force_renew: bool,
    ) -> Result<CertPaths> {
        let domains = normalize_domains(raw_domains)?;
        let want_staging = cfg.acme.environment == AcmeEnvironment::Staging;
        let renew_before = i64::from(cfg.acme.renew_before_days.max(1));

        if !force_renew {
            if let Some(info) = self.inspect_domains(&domains).await {
                if cert_is_reusable(&info, &domains, want_staging, renew_before) {
                    return Ok(CertPaths {
                        crt_path: info.crt_path.clone(),
                        key_path: info.key_path.clone(),
                        info,
                    });
                }
            }
        }

        let _guard = self.issue_lock.lock().await;
        if !force_renew {
            if let Some(info) = self.inspect_domains(&domains).await {
                if cert_is_reusable(&info, &domains, want_staging, renew_before) {
                    return Ok(CertPaths {
                        crt_path: info.crt_path.clone(),
                        key_path: info.key_path.clone(),
                        info,
                    });
                }
            }
        }

        self.issue_dns01(cfg, &domains, explicit_root, preferred_provider)
            .await
    }

    async fn issue_dns01(
        &self,
        cfg: &AppConfig,
        domains: &[String],
        explicit_root: Option<&str>,
        preferred_provider: Option<DnsProviderKind>,
    ) -> Result<CertPaths> {
        if !cfg.has_any_dns_provider() {
            return Err(anyhow!(
                "自动申请 SSL 证书需要先在「系统配置」中配置至少一家 DNS 服务商凭据（阿里云 / Cloudflare / 腾讯云 / 华为云 / DNSPod，用于 DNS-01 验证）"
            ));
        }

        let dns = DnsDispatcher::from_config(cfg);
        let directory_url = cfg.acme.environment.directory_url();
        let env_label = match cfg.acme.environment {
            AcmeEnvironment::Production => "Let's Encrypt 正式环境",
            AcmeEnvironment::Staging => "Let's Encrypt 测试环境(Staging)",
        };
        self.logs.info(
            "acme",
            format!("Starting DNS-01 certificate issuance ({}) for {:?}", env_label, domains),
        );

        let mut client = AcmeSession::new(
            &self.certs_dir,
            directory_url,
            cfg.acme.environment,
            &cfg.acme.email,
        )
        .await?;
        let thumbprint = client.jwk_thumbprint();

        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let order_payload = serde_json::json!({ "identifiers": identifiers }).to_string();
        let (order_url, mut order) = client.create_order(&order_payload).await?;

        struct PendingChallenge {
            domain: String,
            authz_url: String,
            challenge_url: String,
            fqdn: String,
            txt_value: String,
        }

        let mut pending_challenges: Vec<PendingChallenge> = Vec::new();
        let mut created_record_ids: Vec<String> = Vec::new();

        let flow_result: Result<(String, String)> = async {
            for authz_url in &order.authorizations {
                let authz: AcmeAuthorization = client.post_as_get_json(authz_url).await?;
                if authz.status.eq_ignore_ascii_case("valid") {
                    continue;
                }
                let dns_chal = authz
                    .challenges
                    .iter()
                    .find(|c| c.challenge_type == "dns-01")
                    .ok_or_else(|| {
                        anyhow!(
                            "ACME authorization for {} does not offer dns-01 challenge",
                            authz.identifier.value
                        )
                    })?;
                if dns_chal.token.trim().is_empty() {
                    return Err(anyhow!(
                        "empty dns-01 token for {}",
                        authz.identifier.value
                    ));
                }

                let txt_value = dns01_txt_value(&dns_chal.token, &thumbprint);
                let (record_id, fqdn, provider_kind) = dns
                    .add_acme_txt_record(
                        &authz.identifier.value,
                        explicit_root,
                        preferred_provider,
                        &txt_value,
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "failed adding _acme-challenge TXT for {}",
                            authz.identifier.value
                        )
                    })?;
                self.logs.info(
                    "acme",
                    format!(
                        "Added [{}] TXT {} -> {} (id={})",
                        provider_kind.label(),
                        fqdn,
                        txt_value,
                        record_id
                    ),
                );
                created_record_ids.push(record_id);
                pending_challenges.push(PendingChallenge {
                    domain: authz.identifier.value,
                    authz_url: authz_url.clone(),
                    challenge_url: dns_chal.url.clone(),
                    fqdn,
                    txt_value,
                });
            }

            if !pending_challenges.is_empty() {
                let targets: Vec<(String, String)> = pending_challenges
                    .iter()
                    .map(|p| (p.fqdn.clone(), p.txt_value.clone()))
                    .collect();
                wait_for_txt_propagation(&client.http, &targets, &self.logs).await;

                for ch in &pending_challenges {
                    let _: serde_json::Value = client.post_json(&ch.challenge_url, "{}").await?;
                }

                for ch in &pending_challenges {
                    wait_authz_valid(&mut client, &ch.authz_url, &ch.domain).await?;
                }
            }

            // Clean up temporary TXT records immediately after authorizations pass
            cleanup_txt_records(&dns, &mut created_record_ids, &self.logs).await;

            // Ensure order reaches ready/valid state
            if !order.status.eq_ignore_ascii_case("ready")
                && !order.status.eq_ignore_ascii_case("valid")
            {
                order = wait_order_status(&mut client, &order_url, &["ready", "valid"], 30).await?;
            }

            // Generate ECDSA P-256 leaf key and CSR (clear rcgen's default CN)
            let (csr_der, privkey_pem) = build_acme_csr(domains)?;
            let csr_b64 = URL_SAFE_NO_PAD.encode(&csr_der);

            if !order.status.eq_ignore_ascii_case("valid") {
                if order.finalize.trim().is_empty() {
                    return Err(anyhow!("ACME order missing finalize URL"));
                }
                let fin_payload = serde_json::json!({ "csr": csr_b64 }).to_string();
                let finalized: AcmeOrder = client.post_json(&order.finalize, &fin_payload).await?;
                order = finalized;
                if !order.status.eq_ignore_ascii_case("valid") || order.certificate.is_none() {
                    order = wait_order_status(&mut client, &order_url, &["valid"], 60).await?;
                }
            }

            let cert_url = order
                .certificate
                .as_deref()
                .ok_or_else(|| anyhow!("ACME order valid but missing certificate URL"))?;
            let fullchain_pem = client.post_as_get_pem(cert_url).await?;
            Ok((fullchain_pem, privkey_pem))
        }
        .await;

        // Always clean up any remaining Aliyun TXT records on failure or cancellation
        if !created_record_ids.is_empty() {
            cleanup_txt_records(&dns, &mut created_record_ids, &self.logs).await;
        }

        let (fullchain_pem, privkey_pem) = flow_result?;

        let cert_key = cert_key_for_domains(domains);
        let dir = self.certs_dir.join(&cert_key);
        tokio::fs::create_dir_all(&dir).await?;
        let crt_file = dir.join("fullchain.pem");
        let key_file = dir.join("privkey.pem");

        write_file_atomic(&crt_file, fullchain_pem.as_bytes(), false).await?;
        write_file_atomic(&key_file, privkey_pem.as_bytes(), true).await?;

        let info = parse_certificate_pem(&cert_key, &crt_file, &key_file, fullchain_pem.as_bytes())?;
        self.logs.info(
            "acme",
            format!(
                "Issued SSL certificate for {:?} (valid {} days, issuer='{}')",
                info.domains, info.days_remaining, info.issuer
            ),
        );

        Ok(CertPaths {
            crt_path: info.crt_path.clone(),
            key_path: info.key_path.clone(),
            info,
        })
    }
}

async fn cleanup_txt_records(
    dns: &DnsDispatcher,
    record_ids: &mut Vec<String>,
    logs: &LogBuffer,
) {
    for id in record_ids.drain(..) {
        match dns.delete_domain_record(&id).await {
            Ok(_) => logs.info("acme", format!("Cleaned up temporary TXT record {}", id)),
            Err(e) => logs.warn("acme", format!("Failed deleting TXT record {}: {}", id, e)),
        }
    }
}

async fn wait_for_txt_propagation(http: &Client, targets: &[(String, String)], logs: &LogBuffer) {
    let started = Instant::now();
    tokio::time::sleep(Duration::from_secs(10)).await;

    for attempt in 0..8 {
        let mut all_ok = true;
        for (fqdn, expected) in targets {
            match query_alidns_txt(http, fqdn).await {
                Ok(values) => {
                    if !values.iter().any(|v| v == expected) {
                        all_ok = false;
                        break;
                    }
                }
                Err(_) => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            logs.info(
                "acme",
                format!(
                    "DNS-01 TXT propagation confirmed via AliDNS DoH ({}s)",
                    started.elapsed().as_secs()
                ),
            );
            return;
        }
        if attempt < 7 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    logs.warn(
        "acme",
        "DNS-01 TXT not yet visible in DoH after 45s, proceeding with ACME verification anyway",
    );
}

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(default)]
    data: String,
}

async fn query_alidns_txt(http: &Client, fqdn: &str) -> Result<Vec<String>> {
    let resp = http
        .get("https://dns.alidns.com/resolve")
        .query(&[("name", fqdn), ("type", "16")])
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(anyhow!("DoH HTTP {}", resp.status()));
    }
    let body: DohResponse = resp.json().await?;
    let vals = body
        .answer
        .into_iter()
        .map(|a| a.data.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(vals)
}

async fn wait_authz_valid(
    client: &mut AcmeSession,
    authz_url: &str,
    domain: &str,
) -> Result<()> {
    for _ in 0..40 {
        let authz: AcmeAuthorization = client.post_as_get_json(authz_url).await?;
        match authz.status.to_ascii_lowercase().as_str() {
            "valid" => return Ok(()),
            "invalid" | "deactivated" | "expired" | "revoked" => {
                let err_detail = authz
                    .challenges
                    .into_iter()
                    .find(|c| c.challenge_type == "dns-01")
                    .and_then(|c| c.error)
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| format!("status={}", authz.status));
                return Err(anyhow!(
                    "ACME DNS-01 verification failed for {}: {}",
                    domain,
                    err_detail
                ));
            }
            _ => tokio::time::sleep(Duration::from_secs(3)).await,
        }
    }
    Err(anyhow!(
        "timed out waiting for ACME authorization for {}",
        domain
    ))
}

async fn wait_order_status(
    client: &mut AcmeSession,
    order_url: &str,
    desired: &[&str],
    max_secs: u64,
) -> Result<AcmeOrder> {
    let deadline = Instant::now() + Duration::from_secs(max_secs);
    loop {
        let order: AcmeOrder = client.post_as_get_json(order_url).await?;
        let st = order.status.to_ascii_lowercase();
        if desired.iter().any(|d| d.eq_ignore_ascii_case(&st)) {
            return Ok(order);
        }
        if st == "invalid" {
            let err_msg = order
                .error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "order invalid".to_string());
            return Err(anyhow!("ACME order failed: {}", err_msg));
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out waiting for ACME order (current status={})",
                order.status
            ));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

struct AcmeSession {
    http: Client,
    rng: SystemRandom,
    directory: AcmeDirectory,
    key_pair: EcdsaKeyPair,
    jwk_x: String,
    jwk_y: String,
    account_url: String,
    nonce: Option<String>,
}

impl AcmeSession {
    async fn new(
        certs_dir: &Path,
        directory_url: &str,
        env: AcmeEnvironment,
        email: &str,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(25))
            .user_agent("chmlfrp-lite/0.1.0")
            .build()
            .context("failed creating ACME HTTP client")?;
        let rng = SystemRandom::new();

        let dir_resp = http
            .get(directory_url)
            .send()
            .await
            .with_context(|| format!("failed fetching ACME directory {}", directory_url))?;
        if !dir_resp.status().is_success() {
            return Err(anyhow!(
                "ACME directory HTTP {}: {}",
                dir_resp.status(),
                dir_resp.text().await.unwrap_or_default()
            ));
        }
        let directory: AcmeDirectory = dir_resp
            .json()
            .await
            .context("failed parsing ACME directory JSON")?;

        let account_filename = match env {
            AcmeEnvironment::Production => "acme_account_prod.json",
            AcmeEnvironment::Staging => "acme_account_staging.json",
        };
        let account_path = certs_dir.join(account_filename);

        let mut session = if tokio::fs::try_exists(&account_path).await.unwrap_or(false) {
            let txt = tokio::fs::read_to_string(&account_path).await?;
            let saved: PersistedAccount = serde_json::from_str(&txt)?;
            if saved.directory_url == directory_url && !saved.account_url.is_empty() {
                let pkcs8 = BASE64
                    .decode(saved.pkcs8_b64.trim())
                    .context("invalid saved ACME account key")?;
                let key_pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                        .map_err(|_| anyhow!("failed parsing persisted ECDSA P-256 account key"))?;
                let (jwk_x, jwk_y) = extract_p256_jwk_coords(&key_pair)?;
                Self {
                    http,
                    rng,
                    directory,
                    key_pair,
                    jwk_x,
                    jwk_y,
                    account_url: saved.account_url,
                    nonce: None,
                }
            } else {
                Self::create_new_account(
                    http,
                    rng,
                    directory,
                    directory_url,
                    email,
                    &account_path,
                )
                .await?
            }
        } else {
            Self::create_new_account(
                http,
                rng,
                directory,
                directory_url,
                email,
                &account_path,
            )
            .await?
        };

        // Always confirm account URL exists and cache fresh nonce
        session.ensure_nonce().await?;
        Ok(session)
    }

    async fn create_new_account(
        http: Client,
        rng: SystemRandom,
        directory: AcmeDirectory,
        directory_url: &str,
        email: &str,
        account_path: &Path,
    ) -> Result<Self> {
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| anyhow!("failed generating ACME ECDSA P-256 key"))?;
        let key_pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8_doc.as_ref(),
            &rng,
        )
        .map_err(|_| anyhow!("failed loading generated ACME key"))?;
        let (jwk_x, jwk_y) = extract_p256_jwk_coords(&key_pair)?;

        let mut sess = Self {
            http,
            rng,
            directory,
            key_pair,
            jwk_x,
            jwk_y,
            account_url: String::new(),
            nonce: None,
        };

        let trimmed_email = email.trim();
        let payload = if trimmed_email.is_empty() {
            serde_json::json!({ "termsOfServiceAgreed": true })
        } else {
            serde_json::json!({
                "termsOfServiceAgreed": true,
                "contact": [format!("mailto:{}", trimmed_email)],
            })
        };

        let new_account_url = sess.directory.new_account.clone();
        let (headers, _body) = sess
            .signed_post_raw(&new_account_url, Some(&payload.to_string()), true)
            .await?;
        let location = headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("ACME newAccount response missing Location header"))?
            .to_string();
        sess.account_url = location.clone();

        let saved = PersistedAccount {
            directory_url: directory_url.to_string(),
            account_url: location,
            pkcs8_b64: BASE64.encode(pkcs8_doc.as_ref()),
            email: trimmed_email.to_string(),
        };
        let serialized = serde_json::to_string_pretty(&saved)?;
        write_file_atomic(account_path, serialized.as_bytes(), true).await?;
        Ok(sess)
    }

    fn jwk_thumbprint(&self) -> String {
        compute_jwk_thumbprint(&self.jwk_x, &self.jwk_y)
    }

    async fn ensure_nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = self
            .http
            .head(&self.directory.new_nonce)
            .send()
            .await
            .context("failed fetching ACME newNonce")?;
        extract_replay_nonce(resp.headers())
            .ok_or_else(|| anyhow!("ACME newNonce response missing Replay-Nonce header"))
    }

    async fn signed_post_raw(
        &mut self,
        url: &str,
        payload: Option<&str>,
        use_jwk: bool,
    ) -> Result<(reqwest::header::HeaderMap, String)> {
        for attempt in 0..3 {
            let nonce = self.ensure_nonce().await?;
            let jws_body = sign_acme_jws(
                &self.key_pair,
                &self.rng,
                url,
                &nonce,
                if use_jwk {
                    JwsKeyRef::Jwk {
                        x: &self.jwk_x,
                        y: &self.jwk_y,
                    }
                } else {
                    JwsKeyRef::Kid(&self.account_url)
                },
                payload,
            )?;

            let resp = self
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
                .header(reqwest::header::ACCEPT, "application/json, application/pem-certificate-chain")
                .body(jws_body)
                .send()
                .await
                .with_context(|| format!("ACME POST {} network error", url))?;

            if let Some(next_nonce) = extract_replay_nonce(resp.headers()) {
                self.nonce = Some(next_nonce);
            }

            let status = resp.status();
            let headers = resp.headers().clone();
            let text = resp.text().await?;

            if status.is_success() {
                return Ok((headers, text));
            }

            if let Ok(problem) = serde_json::from_str::<AcmeProblem>(&text) {
                if problem.problem_type.ends_with("badNonce") && attempt < 2 {
                    continue;
                }
                return Err(anyhow!(
                    "ACME {} failed (HTTP {}): {}",
                    url,
                    problem.status.unwrap_or(status.as_u16()),
                    problem
                ));
            }

            return Err(anyhow!("ACME {} failed (HTTP {}): {}", url, status, text));
        }

        Err(anyhow!("ACME {} failed after badNonce retries", url))
    }

    async fn create_order(&mut self, payload: &str) -> Result<(String, AcmeOrder)> {
        let url = self.directory.new_order.clone();
        let (headers, body) = self.signed_post_raw(&url, Some(payload), false).await?;
        let order_url = headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .ok_or_else(|| anyhow!("ACME newOrder response missing Location header"))?;
        let order: AcmeOrder =
            serde_json::from_str(&body).context("failed parsing ACME order JSON")?;
        Ok((order_url, order))
    }

    async fn post_json<T: serde::de::DeserializeOwned>(
        &mut self,
        url: &str,
        payload: &str,
    ) -> Result<T> {
        let (_h, body) = self.signed_post_raw(url, Some(payload), false).await?;
        serde_json::from_str(&body)
            .with_context(|| format!("failed parsing ACME JSON from {}: {}", url, body))
    }

    async fn post_as_get_json<T: serde::de::DeserializeOwned>(&mut self, url: &str) -> Result<T> {
        let (_h, body) = self.signed_post_raw(url, None, false).await?;
        serde_json::from_str(&body)
            .with_context(|| format!("failed parsing ACME POST-as-GET JSON from {}: {}", url, body))
    }

    async fn post_as_get_pem(&mut self, url: &str) -> Result<String> {
        let (_h, body) = self.signed_post_raw(url, None, false).await?;
        if !body.contains("BEGIN CERTIFICATE") {
            return Err(anyhow!("ACME certificate endpoint returned unexpected data"));
        }
        Ok(body)
    }
}

fn extract_replay_nonce(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(REPLAY_NONCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

enum JwsKeyRef<'a> {
    Kid(&'a str),
    Jwk { x: &'a str, y: &'a str },
}

fn extract_p256_jwk_coords(key_pair: &EcdsaKeyPair) -> Result<(String, String)> {
    let pub_bytes = key_pair.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(anyhow!(
            "unexpected ECDSA P-256 public key format (len={})",
            pub_bytes.len()
        ));
    }
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    Ok((x, y))
}

/// RFC 7638 canonical JSON JWK thumbprint (keys in lexicographical order: crv, kty, x, y).
pub fn compute_jwk_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, x, y);
    let hash = digest(&SHA256, canonical.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

/// RFC 8555 Section 8.4 DNS-01 TXT value: base64url(sha256("<token>.<thumbprint>")).
pub fn dns01_txt_value(token: &str, thumbprint: &str) -> String {
    let key_auth = format!("{}.{}", token, thumbprint);
    let hash = digest(&SHA256, key_auth.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn sign_acme_jws(
    key_pair: &EcdsaKeyPair,
    rng: &SystemRandom,
    url: &str,
    nonce: &str,
    key_ref: JwsKeyRef<'_>,
    payload: Option<&str>,
) -> Result<String> {
    let protected_json = match key_ref {
        JwsKeyRef::Kid(kid) => serde_json::json!({
            "alg": "ES256",
            "nonce": nonce,
            "url": url,
            "kid": kid,
        }),
        JwsKeyRef::Jwk { x, y } => serde_json::json!({
            "alg": "ES256",
            "nonce": nonce,
            "url": url,
            "jwk": {
                "crv": "P-256",
                "kty": "EC",
                "x": x,
                "y": y,
            }
        }),
    };
    let protected_b64 = URL_SAFE_NO_PAD.encode(protected_json.to_string().as_bytes());
    let payload_b64 = match payload {
        Some(p) => URL_SAFE_NO_PAD.encode(p.as_bytes()),
        None => String::new(),
    };
    let signing_input = format!("{}.{}", protected_b64, payload_b64);
    let sig = key_pair
        .sign(rng, signing_input.as_bytes())
        .map_err(|_| anyhow!("ECDSA JWS signing failed"))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    })
    .to_string())
}

pub fn normalize_domains(raw: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let mut s = part.trim().replace('。', ".").to_ascii_lowercase();
            if let Some(rest) = s.strip_prefix("https://") {
                s = rest.to_string();
            } else if let Some(rest) = s.strip_prefix("http://") {
                s = rest.to_string();
            }
            if let Some((host, _)) = s.split_once('/') {
                s = host.to_string();
            }
            let d = s.trim().trim_end_matches('.').to_string();
            if d.is_empty() {
                continue;
            }
            if !d.contains('.')
                || d.starts_with('.')
                || d.chars().any(|c| c.is_whitespace() || c == ':')
            {
                return Err(anyhow!(
                    "无效域名 '{}'（请填写纯域名，例如 app.example.com，勿带 http:// 或端口）",
                    part.trim()
                ));
            }
            if seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    if out.is_empty() {
        return Err(anyhow!("at least one domain is required for SSL certificate"));
    }
    Ok(out)
}

pub fn cert_key_for_domains(domains: &[String]) -> String {
    let sanitize = |d: &str| -> String {
        d.replace("*.", "_wildcard_.")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };

    if domains.len() == 1 {
        return sanitize(&domains[0]);
    }
    let joined = domains.join(",");
    let h = digest(&SHA256, joined.as_bytes());
    let mut hex = String::with_capacity(8);
    for b in &h.as_ref()[..4] {
        hex.push_str(&format!("{:02x}", b));
    }
    format!("{}_{}", sanitize(&domains[0]), hex)
}

pub fn resolve_absolute_path(path: &Path) -> String {
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    abs.to_string_lossy().to_string()
}

pub fn build_acme_csr(domains: &[String]) -> Result<(Vec<u8>, String)> {
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("failed generating leaf ECDSA P-256 key")?;
    let mut params =
        CertificateParams::new(domains.to_vec()).context("failed building CSR parameters")?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params
        .serialize_request(&leaf_key)
        .context("failed signing CSR")?;
    let privkey_pem = der_to_pem("PRIVATE KEY", &leaf_key.serialize_der());
    Ok((csr.der().to_vec(), privkey_pem))
}

pub fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

pub fn parse_certificate_pem(
    cert_key: &str,
    crt_path: &Path,
    key_path: &Path,
    pem_bytes: &[u8],
) -> Result<CertificateInfo> {
    let (_, pem) = parse_x509_pem(pem_bytes)
        .map_err(|e| anyhow!("failed parsing certificate PEM: {:?}", e))?;
    let cert = pem
        .parse_x509()
        .map_err(|e| anyhow!("failed parsing X.509 certificate: {:?}", e))?;

    let not_before_unix = cert.validity().not_before.timestamp();
    let not_after_unix = cert.validity().not_after.timestamp();
    let now = Utc::now().timestamp();
    let days_remaining = (not_after_unix - now) / 86_400;
    let issuer = cert.issuer().to_string();
    let issuer_lower = issuer.to_ascii_lowercase();
    let is_staging = issuer_lower.contains("staging")
        || issuer_lower.contains("fake")
        || issuer_lower.contains("pretend");

    let mut domains = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(dns) = gn {
                domains.push(dns.to_ascii_lowercase());
            }
        }
    }

    Ok(CertificateInfo {
        cert_key: cert_key.to_string(),
        domains,
        issuer,
        not_before_unix,
        not_after_unix,
        days_remaining,
        is_staging,
        crt_path: resolve_absolute_path(crt_path),
        key_path: resolve_absolute_path(key_path),
    })
}

pub fn cert_covers_domains(cert_domains: &[String], requested: &[String]) -> bool {
    requested.iter().all(|req| {
        let req_l = req.to_ascii_lowercase();
        cert_domains.iter().any(|cd| {
            let cd_l = cd.to_ascii_lowercase();
            if cd_l == req_l {
                return true;
            }
            if let Some(suffix) = cd_l.strip_prefix("*.") {
                if let Some(head) = req_l.strip_suffix(&format!(".{}", suffix)) {
                    return !head.is_empty() && !head.contains('.');
                }
            }
            false
        })
    })
}

fn cert_is_reusable(
    info: &CertificateInfo,
    requested_domains: &[String],
    want_staging: bool,
    renew_before_days: i64,
) -> bool {
    info.is_staging == want_staging
        && info.days_remaining > renew_before_days
        && cert_covers_domains(&info.domains, requested_domains)
}

async fn write_file_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, bytes)
        .await
        .with_context(|| format!("failed writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if secret { 0o600 } else { 0o644 };
        let _ = tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).await;
    }
    #[cfg(not(unix))]
    let _ = secret;

    tokio::fs::rename(&tmp, path)
        .await
        .with_context(|| format!("failed renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7638_jwk_thumbprint_and_dns01_vector() {
        let tp1 = compute_jwk_thumbprint(
            "WbbXS_2H0s7Z7Y5mQ5f3r4t5y6u7i8o9p0a1s2d3f4g",
            "h5j6k7l8z9x0c1v2b3n4m5q6w7e8r9t0y1u2i3o4p5a",
        );
        let tp2 = compute_jwk_thumbprint(
            "WbbXS_2H0s7Z7Y5mQ5f3r4t5y6u7i8o9p0a1s2d3f4g",
            "h5j6k7l8z9x0c1v2b3n4m5q6w7e8r9t0y1u2i3o4p5a",
        );
        assert_eq!(tp1, tp2);
        assert_eq!(tp1.len(), 43);

        let txt = dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", &tp1);
        assert_eq!(txt.len(), 43);
        assert!(!txt.contains('='));
    }

    #[test]
    fn cert_key_naming_and_domain_coverage() {
        assert_eq!(
            cert_key_for_domains(&["app.example.com".into()]),
            "app.example.com"
        );
        assert_eq!(
            cert_key_for_domains(&["*.example.com".into()]),
            "_wildcard_.example.com"
        );
        let multi = cert_key_for_domains(&["a.example.com".into(), "b.example.com".into()]);
        assert!(multi.starts_with("a.example.com_"));

        assert!(cert_covers_domains(
            &["*.example.com".into()],
            &["web.example.com".into()]
        ));
        assert!(!cert_covers_domains(
            &["*.example.com".into()],
            &["a.b.example.com".into()]
        ));
        assert!(!cert_covers_domains(
            &["a.example.com".into()],
            &["b.example.com".into()]
        ));
    }

    #[test]
    fn x509_pem_parse_roundtrip() {
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(vec![
            "app.example.com".to_string(),
            "*.sub.example.com".to_string(),
        ])
        .unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let pem = der_to_pem("CERTIFICATE", cert.der().as_ref());
        let info = parse_certificate_pem(
            "app.example.com",
            Path::new("certs/app.example.com/fullchain.pem"),
            Path::new("certs/app.example.com/privkey.pem"),
            pem.as_bytes(),
        )
        .unwrap();
        assert_eq!(info.cert_key, "app.example.com");
        assert!(info.days_remaining > 0);
        assert!(!info.is_staging);
        assert!(cert_covers_domains(
            &info.domains,
            &["app.example.com".into(), "api.sub.example.com".into()]
        ));
    }

    #[test]
    fn domain_normalization_handles_urls_and_invalid_inputs() {
        assert_eq!(
            normalize_domains(&["https://frp.example.com/".into()]).unwrap(),
            vec!["frp.example.com".to_string()]
        );
        assert_eq!(
            normalize_domains(&["HTTP://APP.EXAMPLE.COM".into()]).unwrap(),
            vec!["app.example.com".to_string()]
        );
        assert!(normalize_domains(&["frp".into()]).is_err());
        assert!(normalize_domains(&["frp.example.com:9090".into()]).is_err());
    }

    #[test]
    fn csr_omits_default_rcgen_cn() {
        let (csr_der, privkey_pem) = build_acme_csr(&["frp.example.com".into()]).unwrap();
        assert!(privkey_pem.contains("BEGIN PRIVATE KEY"));
        assert!(csr_der
            .windows(b"frp.example.com".len())
            .any(|w| w == b"frp.example.com"));
        assert!(!csr_der
            .windows(b"rcgen self signed cert".len())
            .any(|w| w == b"rcgen self signed cert"));
    }
}
