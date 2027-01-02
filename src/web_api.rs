use crate::acme::CertManager;
use crate::chmlfrp::{ensure_api_auth, ChmlFrpClient, CreateTunnelRequest, UpdateTunnelRequest};
use crate::config::{
    generate_short_id, mask_secret, mask_webhook_url, AcmeConfig, AliyunConfig, ConfigFormat,
    ConfigStore, DnsProviderKind, ManagedRule, MonitorConfig, PortType,
};
use crate::dns_providers::DnsDispatcher;
use crate::frpc::detect_frpc;
use crate::logging::LogBuffer;
use crate::node_monitor::NodeMonitor;
use crate::notifier::WebhookNotifier;
use crate::supervisor::{resolve_rule_domains, Supervisor};
use crate::updater::{SelfUpdater, APP_VERSION};
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

const INDEX_HTML: &str = include_str!("../web/index.html");
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><defs><linearGradient id="frpArrow" x1="8" y1="20" x2="56" y2="44" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#F6821F"/><stop offset="100%" stop-color="#EA580C"/></linearGradient></defs><path d="M32 8.5V20.5M32 43.5V55.5" stroke="#FDBA74" stroke-width="6.4" stroke-linecap="round"/><circle cx="12.5" cy="32" r="6.2" fill="#F6821F"/><path d="M19.5 32H53.5M41.5 20L53.5 32L41.5 44" stroke="url(#frpArrow)" stroke-width="6.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
static DEVICE_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize)]
pub struct DeviceAuthSession {
    pub session_id: u64,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub status: String,
    pub message: String,
    pub expires_at_unix: i64,
}

#[derive(Clone)]
pub struct AppState {
    pub config: ConfigStore,
    pub monitor: Arc<NodeMonitor>,
    pub supervisor: Arc<Supervisor>,
    pub certs: Arc<CertManager>,
    pub updater: Arc<SelfUpdater>,
    pub notifier: Arc<WebhookNotifier>,
    pub logs: LogBuffer,
    pub started_at: Instant,
    pub device_auth: Arc<RwLock<Option<DeviceAuthSession>>>,
    pub fnos_mode: bool,
}

pub fn build_router(state: AppState) -> Router {
    let api_routes = Router::new()
        .route("/health", get(get_health))
        .route("/config", get(get_config).put(put_config))
        .route("/auth/device/start", post(post_device_start))
        .route("/auth/device/status", get(get_device_status))
        .route("/auth/device/cancel", post(post_device_cancel))
        .route("/auth/logout", post(post_oauth_logout))
        .route("/userinfo", get(get_userinfo))
        .route("/nodes", get(get_nodes))
        .route("/nodes/refresh", post(post_nodes_refresh))
        .route("/nodes/{name}/detail", get(get_node_detail))
        .route("/rules", get(get_rules).post(create_rule))
        .route("/rules/{id}", put(update_rule).delete(delete_rule))
        .route("/rules/{id}/start", post(start_rule))
        .route("/rules/{id}/stop", post(stop_rule))
        .route("/rules/{id}/switch", post(switch_rule))
        .route("/rules/{id}/cert/renew", post(post_renew_rule_cert))
        .route("/certs", get(get_certs))
        .route("/update/status", get(get_update_status))
        .route("/update/check", post(post_update_check))
        .route("/update/apply", post(post_update_apply))
        .route("/webhook/test", post(post_webhook_test))
        .route("/tunnels", get(get_tunnels).post(create_remote_tunnel))
        .route("/tunnels/config", get(get_remote_tunnel_config))
        .route(
            "/tunnels/{id}",
            put(update_remote_tunnel).delete(delete_remote_tunnel),
        )
        .route("/tunnels/{name}/offline", post(offline_remote_tunnel))
        .route("/dns/domains", get(get_dns_domains))
        .route("/dns/records", get(get_dns_records).post(create_dns_record))
        .route(
            "/dns/records/{record_id}",
            put(update_dns_record).delete(delete_dns_record),
        )
        .route("/logs", get(get_logs))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    let sub_routes = Router::new()
        .route("/favicon.svg", get(serve_favicon))
        .route("/favicon.ico", get(serve_favicon))
        .nest("/api", api_routes);

    Router::new()
        .route("/__fnos_ready", get(get_fnos_ready))
        .route("/", get(serve_index))
        .merge(sub_routes.clone())
        .route("/app/chmlfrp-lite", get(serve_index))
        .route("/app/chmlfrp-lite/", get(serve_index))
        .nest("/app/chmlfrp-lite", sub_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            fnos_gateway_guard,
        ))
        .with_state(state)
}

async fn get_fnos_ready() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "ready": true }))
}

async fn fnos_gateway_guard(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !state.fnos_mode || req.uri().path() == "/__fnos_ready" {
        return next.run(req).await;
    }

    let is_admin = headers
        .get("x-trim-isadmin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if !is_admin {
        if req.uri().path().contains("/api/") {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "仅限飞牛 fnOS 系统管理员访问 ChmlFrp Lite 控制面板"
                })),
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Html(
                "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><title>无访问权限</title></head>\
                 <body style='font-family:system-ui,sans-serif;padding:48px 20px;text-align:center;color:#344054'>\
                 <h3 style='margin:0 0 8px'>403 · 无访问权限</h3>\
                 <p style='margin:0;color:#667085'>ChmlFrp Lite 涉及内网端口映射管理，仅限飞牛 fnOS 管理员账户打开。</p>\
                 </body></html>",
            ),
        )
            .into_response();
    }

    next.run(req).await
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_favicon() -> impl IntoResponse {
    (
        [
            ("content-type", "image/svg+xml; charset=utf-8"),
            ("cache-control", "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
}

async fn auth_middleware(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request<Body>,
    next: Next,
) -> Response {
    let cfg = state.config.get().await;
    if let Some(ref pwd) = cfg.web_password {
        let expected = pwd.trim();
        if !expected.is_empty() {
            let hdr_tok = headers
                .get("x-auth-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim);
            let query_tok = req
                .uri()
                .query()
                .and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("auth="))
                });
            let ok = hdr_tok == Some(expected) || query_tok == Some(expected);
            if !ok {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "ok": false,
                        "auth_required": true,
                        "error": "Unauthorized: invalid X-Auth-Token"
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

type ApiResult = std::result::Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)>;

fn ok_json<T: Serialize>(data: T) -> ApiResult {
    Ok(Json(serde_json::json!({ "ok": true, "data": data })))
}

fn err_json(code: StatusCode, msg: impl std::fmt::Display) -> (StatusCode, Json<serde_json::Value>) {
    (
        code,
        Json(serde_json::json!({ "ok": false, "error": msg.to_string() })),
    )
}

async fn get_health(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let frpc_info = detect_frpc(&cfg.frpc_path).await;
    let rss_kb = read_process_rss_kb();
    let cert_count = state.certs.list_all_certs().await.len();
    let update = state.updater.status().await;
    let now = chrono::Utc::now().timestamp();
    let oauth_expires_in_secs = if cfg.oauth.expires_at_unix > 0 {
        Some((cfg.oauth.expires_at_unix - now).max(0))
    } else {
        None
    };
    let dns_providers_configured: Vec<&'static str> = cfg
        .configured_dns_providers()
        .into_iter()
        .map(|k| k.label())
        .collect();
    ok_json(serde_json::json!({
        "status": "ok",
        "version": APP_VERSION,
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "rss_kb": rss_kb,
        "frpc": frpc_info,
        "has_api_auth": cfg.has_api_auth(),
        "has_chmlfrp_token": !cfg.chmlfrp_token.trim().is_empty(),
        "oauth_expires_in_secs": oauth_expires_in_secs,
        "has_aliyun_key": !cfg.aliyun.access_key_id.trim().is_empty() && !cfg.aliyun.access_key_secret.trim().is_empty(),
        "has_dns_provider": !dns_providers_configured.is_empty(),
        "dns_providers_configured": dns_providers_configured,
        "has_webhook": cfg.webhook.enabled && !cfg.webhook.url.trim().is_empty(),
        "has_web_password": cfg.web_password.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
        "fnos_mode": state.fnos_mode,
        "cert_count": cert_count,
        "update": update,
        "last_node_refresh_age_secs": state.monitor.last_refresh_age_secs().await,
        "last_ping_age_secs": state.monitor.last_ping_age_secs().await,
    }))
}

#[derive(Serialize)]
struct ConfigView {
    listen_addr: String,
    web_password_set: bool,
    chmlfrp_base_url: String,
    chmlfrp_token_masked: String,
    frpc_path: String,
    frpc_config_format: ConfigFormat,
    frpc_gogc: u32,
    frpc_gomemlimit: String,
    aliyun_access_key_id_masked: String,
    aliyun_access_key_secret_set: bool,
    aliyun_default_ttl: u32,
    dns_providers: DnsProvidersView,
    acme: AcmeConfig,
    update: UpdateConfigView,
    webhook: WebhookConfigView,
    monitor: MonitorConfig,
}

#[derive(Serialize)]
struct DnsProvidersView {
    aliyun_esa: AliyunEsaView,
    cloudflare: CloudflareDnsView,
    tencent: TencentDnsView,
    tencent_eo: TencentEoView,
    huawei: HuaweiDnsView,
    volcengine: VolcengineDnsView,
    baidu: BaiduDnsView,
    dnspod_token: DnspodTokenView,
    dnsla: DnslaView,
    namesilo: NamesiloView,
    porkbun: PorkbunView,
    vercel: VercelDnsView,
}

#[derive(Serialize)]
struct AliyunEsaView {
    configured: bool,
    access_key_id_masked: String,
    access_key_secret_set: bool,
    region: String,
    reuse_aliyun_ak: bool,
}

#[derive(Serialize)]
struct CloudflareDnsView {
    configured: bool,
    api_token_masked: String,
    email: String,
    global_api_key_set: bool,
}

#[derive(Serialize)]
struct TencentDnsView {
    configured: bool,
    secret_id_masked: String,
    secret_key_set: bool,
}

#[derive(Serialize)]
struct TencentEoView {
    configured: bool,
    secret_id_masked: String,
    secret_key_set: bool,
    intl: bool,
    reuse_tencent_cred: bool,
}

#[derive(Serialize)]
struct HuaweiDnsView {
    configured: bool,
    access_key_masked: String,
    secret_key_set: bool,
    region: String,
}

#[derive(Serialize)]
struct VolcengineDnsView {
    configured: bool,
    access_key_id_masked: String,
    secret_access_key_set: bool,
}

#[derive(Serialize)]
struct BaiduDnsView {
    configured: bool,
    access_key_masked: String,
    secret_key_set: bool,
}

#[derive(Serialize)]
struct DnspodTokenView {
    configured: bool,
    token_id_masked: String,
    token_set: bool,
}

#[derive(Serialize)]
struct DnslaView {
    configured: bool,
    api_id_masked: String,
    api_secret_set: bool,
}

#[derive(Serialize)]
struct NamesiloView {
    configured: bool,
    api_key_masked: String,
}

#[derive(Serialize)]
struct PorkbunView {
    configured: bool,
    api_key_masked: String,
    secret_api_key_set: bool,
}

#[derive(Serialize)]
struct VercelDnsView {
    configured: bool,
    api_token_masked: String,
    team_id: String,
}

#[derive(Serialize)]
struct WebhookConfigView {
    enabled: bool,
    url_masked: String,
    notify_node_switch: bool,
    notify_offline: bool,
    notify_online: bool,
}

#[derive(Serialize)]
struct UpdateConfigView {
    github_repo: String,
    github_token_set: bool,
    auto_update: bool,
    check_interval_hours: u32,
    include_prerelease: bool,
    mirror_prefix: String,
}

async fn get_config(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    ok_json(ConfigView {
        listen_addr: cfg.listen_addr,
        web_password_set: cfg
            .web_password
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false),
        chmlfrp_base_url: cfg.chmlfrp_base_url,
        chmlfrp_token_masked: mask_secret(&cfg.chmlfrp_token),
        frpc_path: cfg.frpc_path,
        frpc_config_format: cfg.frpc_config_format,
        frpc_gogc: cfg.frpc_gogc,
        frpc_gomemlimit: cfg.frpc_gomemlimit,
        aliyun_access_key_id_masked: mask_secret(&cfg.aliyun.access_key_id),
        aliyun_access_key_secret_set: !cfg.aliyun.access_key_secret.trim().is_empty(),
        aliyun_default_ttl: cfg.aliyun.default_ttl,
        dns_providers: DnsProvidersView {
            aliyun_esa: AliyunEsaView {
                configured: cfg
                    .dns_providers
                    .aliyun_esa
                    .is_configured_with(&cfg.aliyun),
                access_key_id_masked: mask_secret(&cfg.dns_providers.aliyun_esa.access_key_id),
                access_key_secret_set: !cfg
                    .dns_providers
                    .aliyun_esa
                    .access_key_secret
                    .trim()
                    .is_empty(),
                region: cfg.dns_providers.aliyun_esa.region.clone(),
                reuse_aliyun_ak: cfg.dns_providers.aliyun_esa.reuse_aliyun_ak,
            },
            cloudflare: CloudflareDnsView {
                configured: cfg.dns_providers.cloudflare.is_configured(),
                api_token_masked: mask_secret(&cfg.dns_providers.cloudflare.api_token),
                email: cfg.dns_providers.cloudflare.email.clone(),
                global_api_key_set: !cfg.dns_providers.cloudflare.global_api_key.trim().is_empty(),
            },
            tencent: TencentDnsView {
                configured: cfg.dns_providers.tencent.is_configured(),
                secret_id_masked: mask_secret(&cfg.dns_providers.tencent.secret_id),
                secret_key_set: !cfg.dns_providers.tencent.secret_key.trim().is_empty(),
            },
            tencent_eo: TencentEoView {
                configured: cfg
                    .dns_providers
                    .tencent_eo
                    .is_configured_with(&cfg.dns_providers.tencent),
                secret_id_masked: mask_secret(&cfg.dns_providers.tencent_eo.secret_id),
                secret_key_set: !cfg.dns_providers.tencent_eo.secret_key.trim().is_empty(),
                intl: cfg.dns_providers.tencent_eo.intl,
                reuse_tencent_cred: cfg.dns_providers.tencent_eo.reuse_tencent_cred,
            },
            huawei: HuaweiDnsView {
                configured: cfg.dns_providers.huawei.is_configured(),
                access_key_masked: mask_secret(&cfg.dns_providers.huawei.access_key),
                secret_key_set: !cfg.dns_providers.huawei.secret_key.trim().is_empty(),
                region: cfg.dns_providers.huawei.region.clone(),
            },
            volcengine: VolcengineDnsView {
                configured: cfg.dns_providers.volcengine.is_configured(),
                access_key_id_masked: mask_secret(&cfg.dns_providers.volcengine.access_key_id),
                secret_access_key_set: !cfg
                    .dns_providers
                    .volcengine
                    .secret_access_key
                    .trim()
                    .is_empty(),
            },
            baidu: BaiduDnsView {
                configured: cfg.dns_providers.baidu.is_configured(),
                access_key_masked: mask_secret(&cfg.dns_providers.baidu.access_key),
                secret_key_set: !cfg.dns_providers.baidu.secret_key.trim().is_empty(),
            },
            dnspod_token: DnspodTokenView {
                configured: cfg.dns_providers.dnspod_token.is_configured(),
                token_id_masked: mask_secret(&cfg.dns_providers.dnspod_token.token_id),
                token_set: !cfg.dns_providers.dnspod_token.token.trim().is_empty(),
            },
            dnsla: DnslaView {
                configured: cfg.dns_providers.dnsla.is_configured(),
                api_id_masked: mask_secret(&cfg.dns_providers.dnsla.api_id),
                api_secret_set: !cfg.dns_providers.dnsla.api_secret.trim().is_empty(),
            },
            namesilo: NamesiloView {
                configured: cfg.dns_providers.namesilo.is_configured(),
                api_key_masked: mask_secret(&cfg.dns_providers.namesilo.api_key),
            },
            porkbun: PorkbunView {
                configured: cfg.dns_providers.porkbun.is_configured(),
                api_key_masked: mask_secret(&cfg.dns_providers.porkbun.api_key),
                secret_api_key_set: !cfg
                    .dns_providers
                    .porkbun
                    .secret_api_key
                    .trim()
                    .is_empty(),
            },
            vercel: VercelDnsView {
                configured: cfg.dns_providers.vercel.is_configured(),
                api_token_masked: mask_secret(&cfg.dns_providers.vercel.api_token),
                team_id: cfg.dns_providers.vercel.team_id.clone(),
            },
        },
        acme: cfg.acme,
        update: UpdateConfigView {
            github_repo: cfg.update.github_repo,
            github_token_set: !cfg.update.github_token.trim().is_empty(),
            auto_update: cfg.update.auto_update,
            check_interval_hours: cfg.update.check_interval_hours,
            include_prerelease: cfg.update.include_prerelease,
            mirror_prefix: cfg.update.mirror_prefix,
        },
        webhook: WebhookConfigView {
            enabled: cfg.webhook.enabled,
            url_masked: mask_webhook_url(&cfg.webhook.url),
            notify_node_switch: cfg.webhook.notify_node_switch,
            notify_offline: cfg.webhook.notify_offline,
            notify_online: cfg.webhook.notify_online,
        },
        monitor: cfg.monitor,
    })
}

#[derive(Deserialize)]
struct UpdateConfigInput {
    listen_addr: Option<String>,
    web_password: Option<String>,
    chmlfrp_base_url: Option<String>,
    chmlfrp_token: Option<String>,
    frpc_path: Option<String>,
    frpc_config_format: Option<ConfigFormat>,
    frpc_gogc: Option<u32>,
    frpc_gomemlimit: Option<String>,
    aliyun: Option<AliyunPatch>,
    dns_providers: Option<DnsProvidersPatch>,
    acme: Option<AcmeConfig>,
    update: Option<UpdatePatch>,
    webhook: Option<WebhookPatch>,
    monitor: Option<MonitorConfig>,
}

#[derive(Deserialize)]
struct WebhookPatch {
    enabled: Option<bool>,
    url: Option<String>,
    notify_node_switch: Option<bool>,
    notify_offline: Option<bool>,
    notify_online: Option<bool>,
}

#[derive(Deserialize)]
struct UpdatePatch {
    github_repo: Option<String>,
    github_token: Option<String>,
    auto_update: Option<bool>,
    check_interval_hours: Option<u32>,
    include_prerelease: Option<bool>,
    mirror_prefix: Option<String>,
}

#[derive(Deserialize)]
struct AliyunPatch {
    access_key_id: Option<String>,
    access_key_secret: Option<String>,
    default_ttl: Option<u32>,
}

#[derive(Deserialize)]
struct DnsProvidersPatch {
    aliyun_esa: Option<AliyunEsaPatch>,
    cloudflare: Option<CloudflareDnsPatch>,
    tencent: Option<TencentDnsPatch>,
    tencent_eo: Option<TencentEoPatch>,
    huawei: Option<HuaweiDnsPatch>,
    volcengine: Option<VolcengineDnsPatch>,
    baidu: Option<BaiduDnsPatch>,
    dnspod_token: Option<DnspodTokenPatch>,
    dnsla: Option<DnslaPatch>,
    namesilo: Option<NamesiloPatch>,
    porkbun: Option<PorkbunPatch>,
    vercel: Option<VercelDnsPatch>,
}

#[derive(Deserialize)]
struct AliyunEsaPatch {
    access_key_id: Option<String>,
    access_key_secret: Option<String>,
    region: Option<String>,
    reuse_aliyun_ak: Option<bool>,
}

#[derive(Deserialize)]
struct CloudflareDnsPatch {
    api_token: Option<String>,
    email: Option<String>,
    global_api_key: Option<String>,
}

#[derive(Deserialize)]
struct TencentDnsPatch {
    secret_id: Option<String>,
    secret_key: Option<String>,
}

#[derive(Deserialize)]
struct TencentEoPatch {
    secret_id: Option<String>,
    secret_key: Option<String>,
    intl: Option<bool>,
    reuse_tencent_cred: Option<bool>,
}

#[derive(Deserialize)]
struct HuaweiDnsPatch {
    access_key: Option<String>,
    secret_key: Option<String>,
    region: Option<String>,
}

#[derive(Deserialize)]
struct VolcengineDnsPatch {
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
}

#[derive(Deserialize)]
struct BaiduDnsPatch {
    access_key: Option<String>,
    secret_key: Option<String>,
}

#[derive(Deserialize)]
struct DnspodTokenPatch {
    token_id: Option<String>,
    token: Option<String>,
}

#[derive(Deserialize)]
struct DnslaPatch {
    api_id: Option<String>,
    api_secret: Option<String>,
}

#[derive(Deserialize)]
struct NamesiloPatch {
    api_key: Option<String>,
}

#[derive(Deserialize)]
struct PorkbunPatch {
    api_key: Option<String>,
    secret_api_key: Option<String>,
}

#[derive(Deserialize)]
struct VercelDnsPatch {
    api_token: Option<String>,
    team_id: Option<String>,
}

async fn put_config(
    State(state): State<AppState>,
    Json(input): Json<UpdateConfigInput>,
) -> ApiResult {
    let mut token_changed = false;
    state
        .config
        .update(|cfg| {
            if let Some(v) = input.listen_addr {
                if !v.trim().is_empty() {
                    cfg.listen_addr = v.trim().to_string();
                }
            }
            if let Some(v) = input.web_password {
                let t = v.trim();
                if t != "****" {
                    cfg.web_password = if t.is_empty() { None } else { Some(t.to_string()) };
                }
            }
            if let Some(v) = input.chmlfrp_base_url {
                if !v.trim().is_empty() {
                    cfg.chmlfrp_base_url = v.trim().trim_end_matches('/').to_string();
                }
            }
            if let Some(v) = input.chmlfrp_token {
                let t = v.trim();
                if !t.is_empty() && !t.contains("****") && cfg.chmlfrp_token != t {
                    cfg.chmlfrp_token = t.to_string();
                    token_changed = true;
                }
            }
            if let Some(v) = input.frpc_path {
                if !v.trim().is_empty() {
                    cfg.frpc_path = v.trim().to_string();
                }
            }
            if let Some(v) = input.frpc_config_format {
                cfg.frpc_config_format = v;
            }
            if let Some(v) = input.frpc_gogc {
                cfg.frpc_gogc = v.clamp(5, 200);
            }
            if let Some(v) = input.frpc_gomemlimit {
                cfg.frpc_gomemlimit = v.trim().to_string();
            }
            if let Some(a) = input.aliyun {
                let mut next = AliyunConfig {
                    access_key_id: cfg.aliyun.access_key_id.clone(),
                    access_key_secret: cfg.aliyun.access_key_secret.clone(),
                    default_ttl: a.default_ttl.unwrap_or(cfg.aliyun.default_ttl).max(1),
                };
                if let Some(id) = a.access_key_id {
                    let t = id.trim();
                    if !t.contains("****") {
                        next.access_key_id = t.to_string();
                    }
                }
                if let Some(sec) = a.access_key_secret {
                    let t = sec.trim();
                    if t != "****" && (!t.is_empty() || next.access_key_id.is_empty()) {
                        next.access_key_secret = t.to_string();
                    }
                }
                cfg.aliyun = next;
            }
            if let Some(dp) = input.dns_providers {
                if let Some(esa) = dp.aliyun_esa {
                    if let Some(id) = esa.access_key_id {
                        let t = id.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.aliyun_esa.access_key_id = t.to_string();
                        }
                    }
                    if let Some(sec) = esa.access_key_secret {
                        let t = sec.trim();
                        if t != "****"
                            && (!t.is_empty()
                                || cfg.dns_providers.aliyun_esa.access_key_id.is_empty())
                        {
                            cfg.dns_providers.aliyun_esa.access_key_secret = t.to_string();
                        }
                    }
                    if let Some(reg) = esa.region {
                        cfg.dns_providers.aliyun_esa.region = reg.trim().to_string();
                    }
                    if let Some(reuse) = esa.reuse_aliyun_ak {
                        cfg.dns_providers.aliyun_esa.reuse_aliyun_ak = reuse;
                    }
                }
                if let Some(cf) = dp.cloudflare {
                    if let Some(tok) = cf.api_token {
                        let t = tok.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.cloudflare.api_token = t.to_string();
                        }
                    }
                    if let Some(em) = cf.email {
                        cfg.dns_providers.cloudflare.email = em.trim().to_string();
                    }
                    if let Some(key) = cf.global_api_key {
                        let t = key.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.cloudflare.email.is_empty())
                        {
                            cfg.dns_providers.cloudflare.global_api_key = t.to_string();
                        }
                    }
                }
                if let Some(tc) = dp.tencent {
                    if let Some(id) = tc.secret_id {
                        let t = id.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.tencent.secret_id = t.to_string();
                        }
                    }
                    if let Some(sec) = tc.secret_key {
                        let t = sec.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.tencent.secret_id.is_empty())
                        {
                            cfg.dns_providers.tencent.secret_key = t.to_string();
                        }
                    }
                }
                if let Some(teo) = dp.tencent_eo {
                    if let Some(id) = teo.secret_id {
                        let t = id.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.tencent_eo.secret_id = t.to_string();
                        }
                    }
                    if let Some(sec) = teo.secret_key {
                        let t = sec.trim();
                        if t != "****"
                            && (!t.is_empty()
                                || cfg.dns_providers.tencent_eo.secret_id.is_empty())
                        {
                            cfg.dns_providers.tencent_eo.secret_key = t.to_string();
                        }
                    }
                    if let Some(intl) = teo.intl {
                        cfg.dns_providers.tencent_eo.intl = intl;
                    }
                    if let Some(reuse) = teo.reuse_tencent_cred {
                        cfg.dns_providers.tencent_eo.reuse_tencent_cred = reuse;
                    }
                }
                if let Some(hw) = dp.huawei {
                    if let Some(ak) = hw.access_key {
                        let t = ak.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.huawei.access_key = t.to_string();
                        }
                    }
                    if let Some(sk) = hw.secret_key {
                        let t = sk.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.huawei.access_key.is_empty())
                        {
                            cfg.dns_providers.huawei.secret_key = t.to_string();
                        }
                    }
                    if let Some(reg) = hw.region {
                        cfg.dns_providers.huawei.region = reg.trim().to_string();
                    }
                }
                if let Some(volc) = dp.volcengine {
                    if let Some(ak) = volc.access_key_id {
                        let t = ak.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.volcengine.access_key_id = t.to_string();
                        }
                    }
                    if let Some(sk) = volc.secret_access_key {
                        let t = sk.trim();
                        if t != "****"
                            && (!t.is_empty()
                                || cfg.dns_providers.volcengine.access_key_id.is_empty())
                        {
                            cfg.dns_providers.volcengine.secret_access_key = t.to_string();
                        }
                    }
                }
                if let Some(bd) = dp.baidu {
                    if let Some(ak) = bd.access_key {
                        let t = ak.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.baidu.access_key = t.to_string();
                        }
                    }
                    if let Some(sk) = bd.secret_key {
                        let t = sk.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.baidu.access_key.is_empty())
                        {
                            cfg.dns_providers.baidu.secret_key = t.to_string();
                        }
                    }
                }
                if let Some(dt) = dp.dnspod_token {
                    if let Some(id) = dt.token_id {
                        let t = id.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.dnspod_token.token_id = t.to_string();
                        }
                    }
                    if let Some(tok) = dt.token {
                        let t = tok.trim();
                        if t != "****"
                            && (!t.is_empty()
                                || cfg.dns_providers.dnspod_token.token_id.is_empty())
                        {
                            cfg.dns_providers.dnspod_token.token = t.to_string();
                        }
                    }
                }
                if let Some(dla) = dp.dnsla {
                    if let Some(id) = dla.api_id {
                        let t = id.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.dnsla.api_id = t.to_string();
                        }
                    }
                    if let Some(sec) = dla.api_secret {
                        let t = sec.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.dnsla.api_id.is_empty())
                        {
                            cfg.dns_providers.dnsla.api_secret = t.to_string();
                        }
                    }
                }
                if let Some(nsl) = dp.namesilo {
                    if let Some(key) = nsl.api_key {
                        let t = key.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.namesilo.api_key = t.to_string();
                        }
                    }
                }
                if let Some(pkb) = dp.porkbun {
                    if let Some(ak) = pkb.api_key {
                        let t = ak.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.porkbun.api_key = t.to_string();
                        }
                    }
                    if let Some(sk) = pkb.secret_api_key {
                        let t = sk.trim();
                        if t != "****"
                            && (!t.is_empty() || cfg.dns_providers.porkbun.api_key.is_empty())
                        {
                            cfg.dns_providers.porkbun.secret_api_key = t.to_string();
                        }
                    }
                }
                if let Some(vcl) = dp.vercel {
                    if let Some(tok) = vcl.api_token {
                        let t = tok.trim();
                        if !t.contains("****") {
                            cfg.dns_providers.vercel.api_token = t.to_string();
                        }
                    }
                    if let Some(tid) = vcl.team_id {
                        cfg.dns_providers.vercel.team_id = tid.trim().to_string();
                    }
                }
            }
            if let Some(ac) = input.acme {
                cfg.acme = AcmeConfig {
                    email: ac.email.trim().to_string(),
                    environment: ac.environment,
                    renew_before_days: ac.renew_before_days.clamp(1, 60),
                };
            }
            if let Some(u) = input.update {
                if let Some(repo) = u.github_repo {
                    cfg.update.github_repo = repo.trim().to_string();
                }
                if let Some(tok) = u.github_token {
                    let t = tok.trim();
                    if t != "****" {
                        cfg.update.github_token = t.to_string();
                    }
                }
                if let Some(au) = u.auto_update {
                    cfg.update.auto_update = au;
                }
                if let Some(hrs) = u.check_interval_hours {
                    cfg.update.check_interval_hours = hrs.clamp(1, 168);
                }
                if let Some(pre) = u.include_prerelease {
                    cfg.update.include_prerelease = pre;
                }
                if let Some(mp) = u.mirror_prefix {
                    cfg.update.mirror_prefix = mp.trim().to_string();
                }
            }
            if let Some(w) = input.webhook {
                if let Some(en) = w.enabled {
                    cfg.webhook.enabled = en;
                }
                if let Some(url) = w.url {
                    let t = url.trim();
                    if t.is_empty() {
                        cfg.webhook.url.clear();
                    } else if !t.contains("****") {
                        if !(t.starts_with("http://") || t.starts_with("https://")) {
                            return Err(anyhow::anyhow!(
                                "Webhook 地址必须以 http:// 或 https:// 开头"
                            ));
                        }
                        cfg.webhook.url = t.to_string();
                    }
                }
                if let Some(v) = w.notify_node_switch {
                    cfg.webhook.notify_node_switch = v;
                }
                if let Some(v) = w.notify_offline {
                    cfg.webhook.notify_offline = v;
                }
                if let Some(v) = w.notify_online {
                    cfg.webhook.notify_online = v;
                }
            }
            if let Some(m) = input.monitor {
                cfg.monitor = MonitorConfig {
                    check_interval_ms: m.check_interval_ms.clamp(500, 30_000),
                    node_refresh_secs: m.node_refresh_secs.clamp(15, 3600),
                    ping_interval_secs: m.ping_interval_secs.clamp(15, 3600),
                    default_fail_threshold: m.default_fail_threshold.clamp(2, 60),
                    default_cooldown_secs: m.default_cooldown_secs.clamp(10, 86_400),
                    external_probe_interval_secs: m.external_probe_interval_secs.clamp(3, 300),
                };
            }
            Ok(())
        })
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if token_changed {
        let cfg_store = state.config.clone();
        let mon = state.monitor.clone();
        let logs = state.logs.clone();
        tokio::spawn(async move {
            mon.clear_node_info_cache().await;
            let c = cfg_store.get().await;
            if let Ok(client) = ChmlFrpClient::new(&c.chmlfrp_base_url) {
                if let Ok(auth) = ensure_api_auth(&cfg_store, Some(&logs)).await {
                    let is_vip = client
                        .get_userinfo(&auth.api_token)
                        .await
                        .map(|u| u.is_vip())
                        .unwrap_or(false);
                    if let Err(e) = mon.refresh(&client, Some(&auth.api_token), is_vip, true).await {
                        logs.warn("nodes", format!("post-token-save refresh failed: {}", e));
                    }
                }
            }
        });
    }

    state.logs.info("config", "Configuration updated");
    get_config(State(state)).await
}

#[derive(Deserialize, Default)]
struct WebhookTestRequest {
    url: Option<String>,
}

async fn post_webhook_test(
    State(state): State<AppState>,
    body: Option<Json<WebhookTestRequest>>,
) -> ApiResult {
    let url = body.and_then(|Json(req)| req.url);
    match state.notifier.send_test(url.as_deref()).await {
        Ok(msg) => ok_json(serde_json::json!({ "message": msg })),
        Err(e) => Err(err_json(StatusCode::BAD_REQUEST, e)),
    }
}

async fn post_device_start(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let resp = client
        .start_device_authorization(&cfg.oauth.issuer, &cfg.oauth.client_id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;

    let sid = DEVICE_SESSION_SEQ.fetch_add(1, Ordering::SeqCst);
    let expires_in = resp.expires_in.unwrap_or(300);
    let expires_at_unix = chrono::Utc::now().timestamp() + expires_in as i64;
    let session = DeviceAuthSession {
        session_id: sid,
        user_code: resp.user_code.clone(),
        verification_uri: resp.verification_uri.clone(),
        verification_uri_complete: resp.verification_uri_complete.clone(),
        status: "pending".to_string(),
        message: "请在浏览器打开授权页面并点击确认，后台正在自动检测...".to_string(),
        expires_at_unix,
    };
    *state.device_auth.write().await = Some(session.clone());
    state.logs.info(
        "auth",
        format!(
            "Started ChmlFrp OAuth2 device authorization (code={})",
            resp.user_code
        ),
    );

    let bg_state = state.clone();
    let issuer = cfg.oauth.issuer.clone();
    let client_id = cfg.oauth.client_id.clone();
    let device_code = resp.device_code.clone();
    let base_interval = resp.interval.unwrap_or(3).max(3);

    tokio::spawn(async move {
        let mut interval_secs = base_interval;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;

            // Stop if cancelled or superseded by a newer session
            {
                let guard = bg_state.device_auth.read().await;
                let still_active = guard
                    .as_ref()
                    .map(|s| s.session_id == sid && s.status == "pending")
                    .unwrap_or(false);
                if !still_active {
                    return;
                }
            }

            if chrono::Utc::now().timestamp() >= expires_at_unix {
                let mut guard = bg_state.device_auth.write().await;
                if let Some(ref mut s) = *guard {
                    if s.session_id == sid {
                        s.status = "failed".to_string();
                        s.message = "设备授权已过期，请重新点击「网页一键授权登录」".to_string();
                    }
                }
                bg_state
                    .logs
                    .warn("auth", "OAuth2 device authorization expired");
                return;
            }

            let tok_resp = match client
                .poll_device_token(&issuer, &client_id, &device_code)
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    bg_state
                        .logs
                        .warn("auth", format!("OAuth2 poll network error (retrying): {}", e));
                    continue;
                }
            };

            if let Some(ref err) = tok_resp.error {
                if err == "authorization_pending" {
                    continue;
                }
                if err == "slow_down" {
                    interval_secs += 3;
                    continue;
                }
                let desc = tok_resp
                    .error_description
                    .clone()
                    .unwrap_or_else(|| err.clone());
                bg_state
                    .logs
                    .warn("auth", format!("OAuth2 device poll stopped: {}", desc));
                let mut guard = bg_state.device_auth.write().await;
                if let Some(ref mut s) = *guard {
                    if s.session_id == sid {
                        s.status = "failed".to_string();
                        s.message = format!("授权失败: {}", desc);
                    }
                }
                return;
            }

            let Some(access_token) = tok_resp.access_token.filter(|s| !s.trim().is_empty()) else {
                continue;
            };

            // 1) Persist access_token & refresh_token IMMEDIATELY before calling /userinfo
            let tok_expires_at = tok_resp
                .expires_in
                .map(|s| chrono::Utc::now().timestamp() + s as i64)
                .unwrap_or(0);
            let refresh_token = tok_resp.refresh_token.unwrap_or_default();

            if let Err(e) = bg_state
                .config
                .update(|c| {
                    c.oauth.access_token = access_token.clone();
                    if !refresh_token.trim().is_empty() {
                        c.oauth.refresh_token = refresh_token.clone();
                    }
                    c.oauth.expires_at_unix = tok_expires_at;
                    Ok(())
                })
                .await
            {
                bg_state
                    .logs
                    .error("auth", format!("Failed saving OAuth2 token: {}", e));
            } else {
                bg_state
                    .logs
                    .info("auth", "OAuth2 access_token obtained and persisted");
            }

            // 2) Fetch /userinfo to sync frpc usertoken and VIP status
            match client.get_userinfo(&access_token).await {
                Ok(user_info) => {
                    let frpc_usertoken = user_info.usertoken.clone();
                    if !frpc_usertoken.trim().is_empty() {
                        let _ = bg_state
                            .config
                            .update(|c| {
                                c.chmlfrp_token = frpc_usertoken;
                                Ok(())
                            })
                            .await;
                    }
                    bg_state.logs.info(
                        "auth",
                        format!(
                            "ChmlFrp OAuth2 authorized as {} ({})",
                            user_info.username, user_info.usergroup
                        ),
                    );
                    let mon = bg_state.monitor.clone();
                    let logs = bg_state.logs.clone();
                    let c_clone = client.clone();
                    let at_clone = access_token.clone();
                    let is_vip = user_info.is_vip();
                    tokio::spawn(async move {
                        mon.clear_node_info_cache().await;
                        if let Err(e) = mon.refresh(&c_clone, Some(&at_clone), is_vip, true).await {
                            logs.warn("nodes", format!("post-oauth node refresh failed: {}", e));
                        }
                    });
                }
                Err(e) => {
                    bg_state.logs.warn(
                        "auth",
                        format!("OAuth2 authorized but /userinfo sync failed: {}", e),
                    );
                }
            }

            let mut guard = bg_state.device_auth.write().await;
            if let Some(ref mut s) = *guard {
                if s.session_id == sid {
                    s.status = "authorized".to_string();
                    s.message = "授权成功！已自动同步账户与节点测速".to_string();
                }
            }
            return;
        }
    });

    ok_json(session)
}

async fn get_device_status(State(state): State<AppState>) -> ApiResult {
    let guard = state.device_auth.read().await;
    ok_json(guard.clone())
}

async fn post_device_cancel(State(state): State<AppState>) -> ApiResult {
    *state.device_auth.write().await = None;
    ok_json(serde_json::json!({ "cancelled": true }))
}

async fn post_oauth_logout(State(state): State<AppState>) -> ApiResult {
    *state.device_auth.write().await = None;
    state
        .config
        .update(|c| {
            c.oauth.access_token.clear();
            c.oauth.refresh_token.clear();
            c.oauth.expires_at_unix = 0;
            Ok(())
        })
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    state.monitor.clear_node_info_cache().await;
    state.logs.info("auth", "Cleared ChmlFrp OAuth2 session");
    ok_json(serde_json::json!({ "logged_out": true }))
}

async fn get_userinfo(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let info = client
        .get_userinfo(&auth.api_token)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    if cfg.chmlfrp_token.trim().is_empty() && !info.usertoken.trim().is_empty() {
        let utok = info.usertoken.clone();
        let _ = state
            .config
            .update(|c| {
                c.chmlfrp_token = utok;
                Ok(())
            })
            .await;
    }
    ok_json(info)
}

async fn get_nodes(State(state): State<AppState>) -> ApiResult {
    let mut nodes = state.monitor.list_nodes().await;
    if nodes.is_empty() {
        let cfg = state.config.get().await;
        let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let api_tok = ensure_api_auth(&state.config, Some(&state.logs))
            .await
            .ok()
            .map(|a| a.api_token);
        let (tok_opt, is_vip) = match api_tok.as_deref() {
            Some(tok) => {
                let vip = client
                    .get_userinfo(tok)
                    .await
                    .map(|u| u.is_vip())
                    .unwrap_or(false);
                (Some(tok), vip)
            }
            None => (None, false),
        };
        nodes = state
            .monitor
            .refresh(&client, tok_opt, is_vip, true)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    }
    ok_json(nodes)
}

async fn post_nodes_refresh(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let api_tok = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .ok()
        .map(|a| a.api_token);
    let (tok_opt, is_vip) = match api_tok.as_deref() {
        Some(tok) => {
            let vip = client
                .get_userinfo(tok)
                .await
                .map(|u| u.is_vip())
                .unwrap_or(false);
            (Some(tok), vip)
        }
        None => (None, false),
    };
    let nodes = state
        .monitor
        .refresh(&client, tok_opt, is_vip, true)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(nodes)
}

async fn get_node_detail(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let node_info = match ensure_api_auth(&state.config, Some(&state.logs)).await {
        Ok(auth) => state
            .monitor
            .get_or_fetch_node_info(&client, &auth.api_token, &name)
            .await
            .ok(),
        Err(_) => None,
    };

    let status_info = client.get_node_status_info(&name).await.ok();
    let uptime = client.get_node_uptime(&name, 7).await.ok();

    ok_json(serde_json::json!({
        "name": name,
        "node_info": node_info,
        "status_info": status_info,
        "uptime": uptime,
    }))
}

async fn get_rules(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let runtimes = state.supervisor.runtime_views().await;
    let rt_map: std::collections::HashMap<String, _> = runtimes
        .into_iter()
        .map(|r| (r.rule_id.clone(), r))
        .collect();
    let mut items = Vec::with_capacity(cfg.rules.len());
    for rule in cfg.rules {
        let rt = rt_map.get(&rule.id);
        let cert = if rule.port_type == PortType::Https && rule.tls.auto_cert {
            let doms = resolve_rule_domains(&rule);
            if doms.is_empty() {
                None
            } else {
                state.certs.inspect_domains(&doms).await
            }
        } else {
            None
        };
        items.push(serde_json::json!({
            "rule": rule,
            "runtime": rt,
            "cert": cert,
        }));
    }
    ok_json(items)
}

async fn create_rule(
    State(state): State<AppState>,
    Json(mut rule): Json<ManagedRule>,
) -> ApiResult {
    rule.id = generate_short_id();
    rule.active_tunnel_id = None;
    rule.active_tunnel_name = None;
    rule.active_node = None;
    rule.active_remote_port = None;
    if rule.local_ip.trim().is_empty() {
        rule.local_ip = "127.0.0.1".to_string();
    }
    if rule.protocol.trim().is_empty() {
        rule.protocol = "tcp".to_string();
    }

    let saved = rule.clone();
    state
        .config
        .update(|cfg| {
            cfg.rules.push(rule);
            Ok(())
        })
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    state.supervisor.sync_rule_entry(&saved).await;
    state
        .logs
        .info("rules", format!("Created rule '{}' ({})", saved.name, saved.id));
    ok_json(saved)
}

async fn update_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(mut updated): Json<ManagedRule>,
) -> ApiResult {
    updated.id = id.clone();
    let saved = state
        .config
        .update(|cfg| {
            let existing = cfg
                .rules
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| anyhow::anyhow!("rule '{}' not found", id))?;
            updated.active_tunnel_id = existing.active_tunnel_id;
            updated.active_tunnel_name = existing.active_tunnel_name.clone();
            updated.active_node = existing.active_node.clone();
            updated.active_remote_port = existing.active_remote_port;
            *existing = updated.clone();
            Ok(())
        })
        .await
        .map_err(|e| err_json(StatusCode::NOT_FOUND, e))?;

    let rule = saved
        .rules
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "rule not found"))?;
    state.supervisor.reset_rule_backoff(&id).await;
    ok_json(rule)
}

#[derive(Deserialize)]
struct DeleteRuleQuery {
    delete_remote: Option<bool>,
}

async fn delete_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<DeleteRuleQuery>,
) -> ApiResult {
    state
        .supervisor
        .delete_rule(&id, q.delete_remote.unwrap_or(true))
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    state.logs.info("rules", format!("Deleted rule '{}'", id));
    ok_json(serde_json::json!({ "deleted": id }))
}

async fn start_rule(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult {
    state
        .supervisor
        .start_rule(&id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    ok_json(serde_json::json!({ "started": id }))
}

async fn stop_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<DeleteRuleQuery>,
) -> ApiResult {
    state
        .supervisor
        .stop_rule(&id, q.delete_remote.unwrap_or(false))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    ok_json(serde_json::json!({ "stopped": id }))
}

async fn switch_rule(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult {
    state
        .supervisor
        .switch_rule_now(&id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    ok_json(serde_json::json!({ "switching": id }))
}

#[derive(Deserialize)]
struct RenewCertQuery {
    force: Option<bool>,
}

async fn post_renew_rule_cert(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<RenewCertQuery>,
) -> ApiResult {
    let info = state
        .supervisor
        .renew_rule_cert(&id, q.force.unwrap_or(false))
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(info)
}

async fn get_certs(State(state): State<AppState>) -> ApiResult {
    let certs = state.certs.list_all_certs().await;
    ok_json(certs)
}

async fn get_update_status(State(state): State<AppState>) -> ApiResult {
    ok_json(state.updater.status().await)
}

async fn post_update_check(State(state): State<AppState>) -> ApiResult {
    if state.fnos_mode {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "飞牛 fnOS 应用版请通过飞牛「应用中心」检查与升级版本"
            })),
        ));
    }
    let cfg = state.config.get().await;
    let st = state
        .updater
        .check_for_update(&cfg)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(st)
}

#[derive(Deserialize)]
struct ApplyUpdateQuery {
    force: Option<bool>,
}

async fn post_update_apply(
    State(state): State<AppState>,
    Query(q): Query<ApplyUpdateQuery>,
) -> ApiResult {
    if state.fnos_mode {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "飞牛 fnOS 应用版请通过飞牛「应用中心」升级版本"
            })),
        ));
    }
    let cfg = state.config.get().await;
    let st = state
        .updater
        .apply_update(&cfg, q.force.unwrap_or(false))
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(st)
}

async fn get_tunnels(State(state): State<AppState>) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let list = client
        .get_tunnels(&auth.api_token)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(list)
}

async fn create_remote_tunnel(
    State(state): State<AppState>,
    Json(req): Json<CreateTunnelRequest>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let msg = client
        .create_tunnel(&auth.api_token, &req)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "msg": msg }))
}

async fn update_remote_tunnel(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(mut req): Json<UpdateTunnelRequest>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    req.tunnelid = id;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let msg = client
        .update_tunnel(&auth.api_token, &req)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "msg": msg }))
}

#[derive(Deserialize)]
struct TunnelConfigQuery {
    node: String,
    tunnel_names: Option<String>,
    protocol: Option<String>,
    format: Option<String>,
}

async fn get_remote_tunnel_config(
    State(state): State<AppState>,
    Query(q): Query<TunnelConfigQuery>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let content = client
        .get_tunnel_config(
            &auth.api_token,
            &q.node,
            q.tunnel_names.as_deref(),
            q.protocol.as_deref().unwrap_or("tcp"),
            q.format.as_deref().unwrap_or("toml"),
        )
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "config": content }))
}

async fn delete_remote_tunnel(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let msg = client
        .delete_tunnel(&auth.api_token, id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "msg": msg }))
}

async fn offline_remote_tunnel(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let auth = ensure_api_auth(&state.config, Some(&state.logs))
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e))?;
    let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let msg = client
        .offline_tunnel(&auth.api_token, &name)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "msg": msg }))
}

#[derive(Deserialize, Default)]
struct DnsDomainsQuery {
    provider: Option<DnsProviderKind>,
}

async fn get_dns_domains(
    State(state): State<AppState>,
    Query(q): Query<DnsDomainsQuery>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let dns = DnsDispatcher::from_config(&cfg);
    let domains = dns
        .describe_domains(q.provider)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(domains)
}

#[derive(Deserialize)]
struct DnsRecordsQuery {
    domain: String,
    rr: Option<String>,
    provider: Option<DnsProviderKind>,
}

async fn get_dns_records(
    State(state): State<AppState>,
    Query(q): Query<DnsRecordsQuery>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let dns = DnsDispatcher::from_config(&cfg);
    let records = dns
        .describe_domain_records(&q.domain, q.rr.as_deref(), q.provider)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(records)
}

#[derive(Deserialize)]
struct DnsUpsertInput {
    domain: String,
    rr: String,
    record_type: String,
    value: String,
    ttl: Option<u32>,
    priority: Option<u16>,
    provider: Option<DnsProviderKind>,
}

async fn create_dns_record(
    State(state): State<AppState>,
    Json(input): Json<DnsUpsertInput>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let dns = DnsDispatcher::from_config(&cfg);
    let ttl = input.ttl.unwrap_or(cfg.aliyun.default_ttl);
    let id = dns
        .add_domain_record(
            &input.domain,
            &input.rr,
            &input.record_type,
            &input.value,
            ttl,
            input.priority,
            input.provider,
        )
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "record_id": id }))
}

async fn update_dns_record(
    State(state): State<AppState>,
    Path(record_id): Path<String>,
    Json(input): Json<DnsUpsertInput>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let dns = DnsDispatcher::from_config(&cfg);
    let ttl = input.ttl.unwrap_or(cfg.aliyun.default_ttl);
    dns.update_domain_record(
        &record_id,
        &input.domain,
        &input.rr,
        &input.record_type,
        &input.value,
        ttl,
        input.priority,
    )
    .await
    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "updated": record_id }))
}

async fn delete_dns_record(
    State(state): State<AppState>,
    Path(record_id): Path<String>,
) -> ApiResult {
    let cfg = state.config.get().await;
    let dns = DnsDispatcher::from_config(&cfg);
    dns.delete_domain_record(&record_id)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, e))?;
    ok_json(serde_json::json!({ "deleted": record_id }))
}

#[derive(Deserialize)]
struct LogsQuery {
    limit: Option<usize>,
}

async fn get_logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> ApiResult {
    ok_json(state.logs.recent(q.limit.unwrap_or(150)))
}

fn read_process_rss_kb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/self/status") {
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(num) = rest.split_whitespace().next() {
                        if let Ok(kb) = num.parse::<u64>() {
                            return Some(kb);
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout);
                if let Ok(kb) = s.trim().parse::<u64>() {
                    return Some(kb);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Notify;

    async fn make_test_state(fnos_mode: bool) -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("chmlfrp_web_test_{}", generate_short_id()));
        let cfg_path = dir.join("config.json");
        let config = ConfigStore::load_or_init(cfg_path).await.unwrap();
        let logs = LogBuffer::new();
        let restart_notify = Arc::new(Notify::new());
        let monitor = Arc::new(NodeMonitor::new(logs.clone()));
        let certs = Arc::new(CertManager::new(config.certs_dir().to_path_buf(), logs.clone()));
        let updater = Arc::new(SelfUpdater::new(logs.clone(), restart_notify));
        let notifier = Arc::new(WebhookNotifier::new(config.clone(), logs.clone()));
        let supervisor = Arc::new(Supervisor::new(
            config.clone(),
            monitor.clone(),
            certs.clone(),
            logs.clone(),
            notifier.clone(),
        ));
        let state = AppState {
            config,
            monitor,
            supervisor,
            certs,
            updater,
            notifier,
            logs,
            started_at: Instant::now(),
            device_auth: Arc::new(RwLock::new(None)),
            fnos_mode,
        };
        (state, dir)
    }

    #[tokio::test]
    async fn fnos_gateway_prefix_routing_and_admin_guard() {
        let (state, dir) = make_test_state(true).await;
        let router = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let http = reqwest::Client::new();
        let base = format!("http://{}", addr);

        // 1. Local readiness probe works without headers
        let r_ready = http
            .get(format!("{}/__fnos_ready", base))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ready.status(), StatusCode::OK);

        // 2. Non-admin or missing X-Trim-Isadmin is blocked with 403
        let r_unauth = http
            .get(format!("{}/app/chmlfrp-lite", base))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::FORBIDDEN);

        let r_non_admin_api = http
            .get(format!("{}/app/chmlfrp-lite/api/health", base))
            .header("X-Trim-Userid", "1001")
            .header("X-Trim-Isadmin", "false")
            .send()
            .await
            .unwrap();
        assert_eq!(r_non_admin_api.status(), StatusCode::FORBIDDEN);

        // 3. fnOS admin passes both /app/chmlfrp-lite (no trailing slash), /app/chmlfrp-lite/, and /app/chmlfrp-lite/api/health
        for path in ["/app/chmlfrp-lite", "/app/chmlfrp-lite/"] {
            let r_html = http
                .get(format!("{}{}", base, path))
                .header("X-Trim-Userid", "1000")
                .header("X-Trim-Isadmin", "true")
                .send()
                .await
                .unwrap();
            assert_eq!(r_html.status(), StatusCode::OK);
            let body = r_html.text().await.unwrap();
            assert!(body.contains("ChmlFrp Lite"));
        }

        let r_api = http
            .get(format!("{}/app/chmlfrp-lite/api/health", base))
            .header("X-Trim-Userid", "1000")
            .header("X-Trim-Isadmin", "true")
            .send()
            .await
            .unwrap();
        assert_eq!(r_api.status(), StatusCode::OK);
        let j: serde_json::Value = r_api.json().await.unwrap();
        assert_eq!(j.pointer("/data/fnos_mode").and_then(|v| v.as_bool()), Some(true));

        // 4. Fresh install without ChmlFrp OAuth must NOT return 401 (which would trigger Web password modal)
        let r_uinfo = http
            .get(format!("{}/app/chmlfrp-lite/api/userinfo", base))
            .header("X-Trim-Userid", "1000")
            .header("X-Trim-Isadmin", "true")
            .send()
            .await
            .unwrap();
        assert_eq!(r_uinfo.status(), StatusCode::BAD_REQUEST);

        srv.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
