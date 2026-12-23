use crate::acme::{normalize_domains, CertManager, CertificateInfo};
use crate::chmlfrp::{
    ensure_api_auth, pick_remote_port, ChmlFrpClient, CreateTunnelRequest, NodeInfo, TunnelItem,
};
use crate::config::{AppConfig, ConfigStore, ManagedRule, PortType};
use crate::dns_providers::DnsDispatcher;
use crate::frpc::{format_host_port, FrpcConfigSpec, FrpcHealth, FrpcProcess, Https2HttpPluginSpec};
use crate::logging::LogBuffer;
use crate::node_monitor::{select_best_nodes, NodeMonitor};
use crate::notifier::{NotifyEvent, WebhookNotifier};
use anyhow::{anyhow, Result};
use chrono::Local;
use rand::Rng;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Stopped,
    Starting,
    Running,
    Degraded,
    LocalServiceDown,
    Switching,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleRuntimeView {
    pub rule_id: String,
    pub status: RuleStatus,
    pub status_message: String,
    pub active_tunnel_id: Option<i64>,
    pub active_tunnel_name: Option<String>,
    pub active_node: Option<String>,
    pub active_node_ip: Option<String>,
    pub active_remote_port: Option<u16>,
    pub active_public_addr: Option<String>,
    pub consecutive_failures: u32,
    pub switch_count: u64,
    pub last_check_at: Option<String>,
    pub last_switch_at: Option<String>,
    pub dns_status: Option<String>,
    pub cert_status: Option<String>,
    pub cooldown_nodes: Vec<String>,
    pub recent_logs: Vec<String>,
}

struct RuleRuntime {
    status: RuleStatus,
    status_message: String,
    active_tunnel_id: Option<i64>,
    active_tunnel_name: Option<String>,
    active_node: Option<String>,
    active_node_ip: Option<String>,
    active_remote_port: Option<u16>,
    active_public_addr: Option<String>,
    consecutive_failures: u32,
    switch_count: u64,
    last_check_at: Option<String>,
    last_switch_at: Option<String>,
    last_external_probe: Option<Instant>,
    dns_status: Option<String>,
    cert_status: Option<String>,
    cooldowns: HashMap<String, Instant>,
    retry_after: Option<Instant>,
    last_logs: Vec<String>,
    process: Option<FrpcProcess>,
    busy: bool,
    notified_offline: bool,
}

impl RuleRuntime {
    fn from_rule(rule: &ManagedRule) -> Self {
        Self {
            status: RuleStatus::Stopped,
            status_message: if rule.enabled {
                "Waiting for startup".to_string()
            } else {
                "Disabled".to_string()
            },
            active_tunnel_id: rule.active_tunnel_id,
            active_tunnel_name: rule.active_tunnel_name.clone(),
            active_node: rule.active_node.clone(),
            active_node_ip: None,
            active_remote_port: rule.active_remote_port,
            active_public_addr: None,
            consecutive_failures: 0,
            switch_count: 0,
            last_check_at: None,
            last_switch_at: None,
            last_external_probe: None,
            dns_status: None,
            cert_status: None,
            cooldowns: HashMap::new(),
            retry_after: None,
            last_logs: Vec::new(),
            process: None,
            busy: false,
            notified_offline: false,
        }
    }

    fn active_blacklisted(&mut self) -> HashSet<String> {
        let now = Instant::now();
        self.cooldowns.retain(|_, until| *until > now);
        self.cooldowns.keys().cloned().collect()
    }

    fn build_view(&mut self, rule_id: &str) -> RuleRuntimeView {
        let now = Instant::now();
        self.cooldowns.retain(|_, until| *until > now);
        let recent_logs = self
            .process
            .as_ref()
            .map(|p| p.recent_logs())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| self.last_logs.clone());
        RuleRuntimeView {
            rule_id: rule_id.to_string(),
            status: self.status.clone(),
            status_message: self.status_message.clone(),
            active_tunnel_id: self.active_tunnel_id,
            active_tunnel_name: self.active_tunnel_name.clone(),
            active_node: self.active_node.clone(),
            active_node_ip: self.active_node_ip.clone(),
            active_remote_port: self.active_remote_port,
            active_public_addr: self.active_public_addr.clone(),
            consecutive_failures: self.consecutive_failures,
            switch_count: self.switch_count,
            last_check_at: self.last_check_at.clone(),
            last_switch_at: self.last_switch_at.clone(),
            dns_status: self.dns_status.clone(),
            cert_status: self.cert_status.clone(),
            cooldown_nodes: self.cooldowns.keys().cloned().collect(),
            recent_logs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchStrategy {
    CreateNewThenDeleteOld,
    DeleteOldThenCreateNew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthDecision {
    HealthyReset,
    WaitLocalService,
    IncrementFailure(u32),
    TriggerFailover,
}

/// Pure state-machine decision for 1-second health polling.
pub fn decide_health_transition(
    is_healthy: bool,
    local_service_up: bool,
    current_failures: u32,
    threshold: u32,
) -> HealthDecision {
    if is_healthy {
        return HealthDecision::HealthyReset;
    }
    if !local_service_up {
        return HealthDecision::WaitLocalService;
    }
    let next = current_failures.saturating_add(1);
    if next >= threshold.max(1) {
        HealthDecision::TriggerFailover
    } else {
        HealthDecision::IncrementFailure(next)
    }
}

/// Decides whether to allocate the replacement tunnel before deleting the old one
/// or delete first when quota is full or explicitly requested.
pub fn choose_switch_strategy(
    delete_old_before_create: bool,
    used_tunnels: i64,
    max_tunnels: i64,
    has_old_tunnel: bool,
) -> SwitchStrategy {
    if !has_old_tunnel {
        return SwitchStrategy::CreateNewThenDeleteOld;
    }
    if delete_old_before_create || (max_tunnels > 0 && used_tunnels >= max_tunnels) {
        SwitchStrategy::DeleteOldThenCreateNew
    } else {
        SwitchStrategy::CreateNewThenDeleteOld
    }
}

#[derive(Clone)]
pub struct Supervisor {
    config: ConfigStore,
    monitor: Arc<NodeMonitor>,
    certs: Arc<CertManager>,
    logs: LogBuffer,
    notifier: Arc<WebhookNotifier>,
    runtimes: Arc<RwLock<HashMap<String, RuleRuntime>>>,
    op_lock: Arc<Mutex<()>>,
}

impl Supervisor {
    pub fn new(
        config: ConfigStore,
        monitor: Arc<NodeMonitor>,
        certs: Arc<CertManager>,
        logs: LogBuffer,
        notifier: Arc<WebhookNotifier>,
    ) -> Self {
        Self {
            config,
            monitor,
            certs,
            logs,
            notifier,
            runtimes: Arc::new(RwLock::new(HashMap::new())),
            op_lock: Arc::new(Mutex::new(())),
        }
    }

    pub async fn init_from_config(&self) {
        let cfg = self.config.get().await;
        let mut map = self.runtimes.write().await;
        for rule in &cfg.rules {
            map.insert(rule.id.clone(), RuleRuntime::from_rule(rule));
        }
    }

    pub async fn runtime_views(&self) -> Vec<RuleRuntimeView> {
        let mut map = self.runtimes.write().await;
        map.iter_mut()
            .map(|(id, rt)| rt.build_view(id))
            .collect()
    }

    pub async fn sync_rule_entry(&self, rule: &ManagedRule) {
        let mut map = self.runtimes.write().await;
        map.entry(rule.id.clone())
            .or_insert_with(|| RuleRuntime::from_rule(rule));
    }

    pub async fn run_loop(self: Arc<Self>) {
        loop {
            let interval_ms = self.config.get().await.monitor.check_interval_ms.max(500);
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            if let Err(e) = self.tick_once().await {
                self.logs.warn("supervisor", format!("monitor tick error: {}", e));
            }
        }
    }

    async fn tick_once(&self) -> Result<()> {
        let cfg = self.config.get().await;
        if !cfg.has_api_auth() {
            return Ok(());
        }

        let now_str = Local::now().format("%H:%M:%S").to_string();

        for rule in cfg.rules.iter().filter(|r| r.enabled) {
            let action = {
                let mut map = self.runtimes.write().await;
                let rt = map
                    .entry(rule.id.clone())
                    .or_insert_with(|| RuleRuntime::from_rule(rule));

                if rt.busy {
                    continue;
                }

                if rt.process.is_none() {
                    if rt.retry_after.map(|t| Instant::now() < t).unwrap_or(false) {
                        continue;
                    }
                    rt.busy = true;
                    rt.status = RuleStatus::Starting;
                    rt.status_message = "Initializing tunnel...".to_string();
                    TickAction::StartOrRecover
                } else {
                    TickAction::CheckRunning
                }
            };

            match action {
                TickAction::StartOrRecover => {
                    let sup = self.clone();
                    let rule_clone = rule.clone();
                    tokio::spawn(async move {
                        let _ = sup.start_or_recover_rule(&rule_clone).await;
                    });
                }
                TickAction::CheckRunning => {
                    let health_res = {
                        let mut map = self.runtimes.write().await;
                        let Some(rt) = map.get_mut(&rule.id) else {
                            continue;
                        };
                        rt.last_check_at = Some(now_str.clone());
                        if let Some(ref mut proc) = rt.process {
                            Some((
                                proc.check_health().await,
                                rt.active_node_ip.clone(),
                                rt.active_remote_port,
                                rt.last_external_probe,
                            ))
                        } else {
                            None
                        }
                    };

                    let Some((proc_health, node_ip, remote_port, last_ext)) = health_res else {
                        continue;
                    };

                    let mut healthy = match &proc_health {
                        FrpcHealth::Healthy | FrpcHealth::Starting => true,
                        FrpcHealth::Unhealthy(_) | FrpcHealth::ProcessExited(_) => false,
                    };
                    let mut fail_reason = match proc_health {
                        FrpcHealth::Unhealthy(r) | FrpcHealth::ProcessExited(r) => r,
                        _ => String::new(),
                    };

                    // Optional periodic external TCP probe for TCP tunnels when frpc reports Healthy
                    if healthy
                        && matches!(rule.port_type, PortType::Tcp)
                        && last_ext
                            .map(|t| {
                                t.elapsed().as_secs() >= cfg.monitor.external_probe_interval_secs.max(5)
                            })
                            .unwrap_or(true)
                    {
                        if let (Some(ip), Some(rp)) = (node_ip.as_deref(), remote_port) {
                            let probe_ok = tcp_probe(ip, rp, 2000).await;
                            let mut map = self.runtimes.write().await;
                            if let Some(rt) = map.get_mut(&rule.id) {
                                rt.last_external_probe = Some(Instant::now());
                            }
                            if !probe_ok {
                                healthy = false;
                                fail_reason = format!("external TCP probe to {}:{} timed out", ip, rp);
                            }
                        }
                    }

                    let local_up = if healthy || matches!(rule.port_type, PortType::Udp) {
                        true
                    } else {
                        tcp_probe(&rule.local_ip, rule.local_port, 500).await
                    };

                    let threshold = rule
                        .failover
                        .fail_threshold
                        .unwrap_or(cfg.monitor.default_fail_threshold);

                    let (trigger_switch, pending_notify) = {
                        let mut map = self.runtimes.write().await;
                        let Some(rt) = map.get_mut(&rule.id) else {
                            continue;
                        };
                        match decide_health_transition(healthy, local_up, rt.consecutive_failures, threshold) {
                            HealthDecision::HealthyReset => {
                                rt.consecutive_failures = 0;
                                if rt.status != RuleStatus::Running {
                                    rt.status = RuleStatus::Running;
                                    rt.status_message = "Running".to_string();
                                }
                                let ev = if rt.notified_offline {
                                    rt.notified_offline = false;
                                    Some(NotifyEvent::NodeOnline {
                                        rule_name: rule.name.clone(),
                                        port_type: rule.port_type.as_str().to_string(),
                                        local_target: format_host_port(&rule.local_ip, rule.local_port),
                                        node: rt
                                            .active_node
                                            .clone()
                                            .unwrap_or_else(|| "未知节点".to_string()),
                                        public_addr: rt
                                            .active_public_addr
                                            .clone()
                                            .unwrap_or_else(|| "--".to_string()),
                                        dns_status: rt.dns_status.clone(),
                                        recovered: true,
                                    })
                                } else {
                                    None
                                };
                                (false, ev)
                            }
                            HealthDecision::WaitLocalService => {
                                rt.status = RuleStatus::LocalServiceDown;
                                rt.status_message = format!(
                                    "Local service {}:{} unreachable (node switch paused)",
                                    rule.local_ip, rule.local_port
                                );
                                let ev = if !rt.notified_offline {
                                    rt.notified_offline = true;
                                    Some(NotifyEvent::NodeOffline {
                                        rule_name: rule.name.clone(),
                                        port_type: rule.port_type.as_str().to_string(),
                                        node: rt.active_node.clone(),
                                        public_addr: rt.active_public_addr.clone(),
                                        reason: format!(
                                            "本地服务 {}:{} 不可达（已暂停切换节点）",
                                            rule.local_ip, rule.local_port
                                        ),
                                    })
                                } else {
                                    None
                                };
                                (false, ev)
                            }
                            HealthDecision::IncrementFailure(n) => {
                                rt.consecutive_failures = n;
                                rt.status = RuleStatus::Degraded;
                                rt.status_message =
                                    format!("Unhealthy ({}/{}): {}", n, threshold, fail_reason);
                                (false, None)
                            }
                            HealthDecision::TriggerFailover => {
                                rt.consecutive_failures = threshold;
                                rt.busy = true;
                                rt.status = RuleStatus::Switching;
                                rt.status_message = format!(
                                    "Failover triggered after {}s: {}",
                                    threshold, fail_reason
                                );
                                let ev = if !rt.notified_offline {
                                    rt.notified_offline = true;
                                    Some(NotifyEvent::NodeOffline {
                                        rule_name: rule.name.clone(),
                                        port_type: rule.port_type.as_str().to_string(),
                                        node: rt.active_node.clone(),
                                        public_addr: rt.active_public_addr.clone(),
                                        reason: fail_reason.clone(),
                                    })
                                } else {
                                    None
                                };
                                (true, ev)
                            }
                        }
                    };

                    if let Some(ev) = pending_notify {
                        self.notifier.notify(ev);
                    }

                    if trigger_switch {
                        let sup = self.clone();
                        let rule_clone = rule.clone();
                        tokio::spawn(async move {
                            sup.execute_switch(&rule_clone, "auto-failover").await;
                        });
                    }
                }
            }
        }
        Ok(())
    }

    async fn start_or_recover_rule(&self, rule: &ManagedRule) -> Result<()> {
        let _guard = self.op_lock.lock().await;
        let cfg = self.config.get().await;
        let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)?;
        let auth = match ensure_api_auth(&self.config, Some(&self.logs)).await {
            Ok(a) => a,
            Err(e) => {
                self.set_error(&rule.id, e.to_string()).await;
                return Ok(());
            }
        };
        let token = auth.api_token.as_str();

        // Try reusing persisted active_tunnel_id if it still exists and its node is online
        if let Some(tid) = rule.active_tunnel_id {
            if let Ok(tunnels) = client.get_tunnels(token).await {
                if let Some(existing) = tunnels.into_iter().find(|t| t.id == tid) {
                    if let Ok(node_info) = self
                        .monitor
                        .get_or_fetch_node_info(&client, token, &existing.node)
                        .await
                    {
                        if node_info.state.eq_ignore_ascii_case("online")
                            && self
                                .launch_process_for_tunnel(&cfg, rule, &existing, &node_info)
                                .await
                                .is_ok()
                        {
                            self.logs.info(
                                "supervisor",
                                format!(
                                    "Recovered rule '{}' on existing tunnel #{} ({})",
                                    rule.name, existing.id, existing.node
                                ),
                            );
                            let (pub_addr, dns_st) = {
                                let mut map = self.runtimes.write().await;
                                if let Some(rt) = map.get_mut(&rule.id) {
                                    rt.busy = false;
                                    (
                                        rt.active_public_addr
                                            .clone()
                                            .unwrap_or_else(|| existing.dorp.clone()),
                                        rt.dns_status.clone(),
                                    )
                                } else {
                                    (existing.dorp.clone(), None)
                                }
                            };
                            self.notifier.notify(NotifyEvent::NodeOnline {
                                rule_name: rule.name.clone(),
                                port_type: rule.port_type.as_str().to_string(),
                                local_target: format_host_port(&rule.local_ip, rule.local_port),
                                node: existing.node.clone(),
                                public_addr: pub_addr,
                                dns_status: dns_st,
                                recovered: true,
                            });
                            return Ok(());
                        }
                    }
                }
            }
        }

        // Otherwise provision a fresh optimal tunnel (cleaning up stale active_tunnel_id if any)
        self.provision_and_switch_locked(rule, "initial-start").await;
        Ok(())
    }

    pub async fn start_rule(&self, rule_id: &str) -> Result<()> {
        let rule = self
            .config
            .update(|cfg| {
                let r = cfg
                    .rules
                    .iter_mut()
                    .find(|r| r.id == rule_id)
                    .ok_or_else(|| anyhow!("rule '{}' not found", rule_id))?;
                r.enabled = true;
                Ok(())
            })
            .await?
            .rules
            .into_iter()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| anyhow!("rule not found"))?;

        {
            let mut map = self.runtimes.write().await;
            let rt = map
                .entry(rule.id.clone())
                .or_insert_with(|| RuleRuntime::from_rule(&rule));
            if rt.busy {
                return Err(anyhow!("rule is currently busy switching"));
            }
            rt.busy = true;
            rt.retry_after = None;
            rt.status = RuleStatus::Starting;
            rt.status_message = "Starting...".to_string();
        }

        let sup = self.clone();
        tokio::spawn(async move {
            let _ = sup.start_or_recover_rule(&rule).await;
        });
        Ok(())
    }

    pub async fn stop_rule(&self, rule_id: &str, delete_remote: bool) -> Result<()> {
        let updated_cfg = self
            .config
            .update(|cfg| {
                if let Some(r) = cfg.rules.iter_mut().find(|r| r.id == rule_id) {
                    r.enabled = false;
                }
                Ok(())
            })
            .await?;

        let (mut proc, old_tid, old_tname, offline_ev) = {
            let mut map = self.runtimes.write().await;
            if let Some(rt) = map.get_mut(rule_id) {
                let was_running = matches!(
                    rt.status,
                    RuleStatus::Running
                        | RuleStatus::Degraded
                        | RuleStatus::LocalServiceDown
                        | RuleStatus::Starting
                        | RuleStatus::Switching
                );
                let ev = if was_running && !rt.notified_offline {
                    rt.notified_offline = true;
                    let (rname, ptype) = updated_cfg
                        .rules
                        .iter()
                        .find(|r| r.id == rule_id)
                        .map(|r| (r.name.clone(), r.port_type.as_str().to_string()))
                        .unwrap_or_else(|| (rule_id.to_string(), "tcp".to_string()));
                    Some(NotifyEvent::NodeOffline {
                        rule_name: rname,
                        port_type: ptype,
                        node: rt.active_node.clone(),
                        public_addr: rt.active_public_addr.clone(),
                        reason: "用户手动停止规则".to_string(),
                    })
                } else {
                    None
                };
                rt.status = RuleStatus::Stopped;
                rt.status_message = "Stopped by user".to_string();
                rt.consecutive_failures = 0;
                rt.busy = false;
                (
                    rt.process.take(),
                    rt.active_tunnel_id,
                    rt.active_tunnel_name.clone(),
                    ev,
                )
            } else {
                (None, None, None, None)
            }
        };

        if let Some(ev) = offline_ev {
            self.notifier.notify(ev);
        }

        if let Some(ref mut p) = proc {
            p.stop().await;
        }

        if delete_remote {
            if let Some(tid) = old_tid {
                let cfg = self.config.get().await;
                if let Ok(auth) = ensure_api_auth(&self.config, Some(&self.logs)).await {
                    if let Ok(client) = ChmlFrpClient::new(&cfg.chmlfrp_base_url) {
                        if let Some(name) = old_tname.as_deref() {
                            let _ = client.offline_tunnel(&auth.api_token, name).await;
                        }
                        let _ = client.delete_tunnel(&auth.api_token, tid).await;
                    }
                }
                let _ = self
                    .config
                    .update(|cfg| {
                        if let Some(r) = cfg.rules.iter_mut().find(|r| r.id == rule_id) {
                            r.active_tunnel_id = None;
                            r.active_tunnel_name = None;
                            r.active_node = None;
                            r.active_remote_port = None;
                        }
                        Ok(())
                    })
                    .await;
                let mut map = self.runtimes.write().await;
                if let Some(rt) = map.get_mut(rule_id) {
                    rt.active_tunnel_id = None;
                    rt.active_tunnel_name = None;
                    rt.active_node = None;
                    rt.active_node_ip = None;
                    rt.active_remote_port = None;
                    rt.active_public_addr = None;
                }
            }
        }
        Ok(())
    }

    pub async fn switch_rule_now(&self, rule_id: &str) -> Result<()> {
        let cfg = self.config.get().await;
        let rule = cfg
            .rules
            .iter()
            .find(|r| r.id == rule_id)
            .cloned()
            .ok_or_else(|| anyhow!("rule '{}' not found", rule_id))?;

        {
            let mut map = self.runtimes.write().await;
            let rt = map
                .entry(rule.id.clone())
                .or_insert_with(|| RuleRuntime::from_rule(&rule));
            if rt.busy {
                return Err(anyhow!("rule is already switching"));
            }
            rt.busy = true;
            rt.retry_after = None;
            rt.status = RuleStatus::Switching;
            rt.status_message = "Manual node switch requested...".to_string();
        }

        let sup = self.clone();
        tokio::spawn(async move {
            sup.execute_switch(&rule, "manual-switch").await;
        });
        Ok(())
    }

    pub async fn delete_rule(&self, rule_id: &str, delete_remote: bool) -> Result<()> {
        let _ = self.stop_rule(rule_id, delete_remote).await;
        self.config
            .update(|cfg| {
                cfg.rules.retain(|r| r.id != rule_id);
                Ok(())
            })
            .await?;
        self.runtimes.write().await.remove(rule_id);
        Ok(())
    }

    pub async fn cleanup_all_on_shutdown(&self) {
        let mut procs = Vec::new();
        {
            let mut map = self.runtimes.write().await;
            for rt in map.values_mut() {
                if let Some(p) = rt.process.take() {
                    procs.push(p);
                }
            }
        }
        for mut p in procs {
            p.stop().await;
        }
    }

    async fn execute_switch(&self, rule: &ManagedRule, reason: &str) {
        let _guard = self.op_lock.lock().await;
        self.provision_and_switch_locked(rule, reason).await;
    }

    async fn provision_and_switch_locked(&self, rule: &ManagedRule, reason: &str) {
        let mut cfg = self.config.get().await;
        let auth = match ensure_api_auth(&self.config, Some(&self.logs)).await {
            Ok(a) => a,
            Err(e) => {
                self.set_error(&rule.id, e.to_string()).await;
                return;
            }
        };
        let token = auth.api_token;

        let client = match ChmlFrpClient::new(&cfg.chmlfrp_base_url) {
            Ok(c) => c,
            Err(e) => {
                self.set_error(&rule.id, format!("HTTP client error: {}", e))
                    .await;
                return;
            }
        };

        let user_info = match client.get_userinfo(&token).await {
            Ok(u) => u,
            Err(e) => {
                self.set_error(&rule.id, format!("ChmlFrp /userinfo failed: {}", e))
                    .await;
                return;
            }
        };

        if cfg.chmlfrp_token.trim().is_empty() && !user_info.usertoken.trim().is_empty() {
            let utok = user_info.usertoken.trim().to_string();
            if let Ok(updated) = self
                .config
                .update(|c| {
                    c.chmlfrp_token = utok.clone();
                    Ok(())
                })
                .await
            {
                cfg = updated;
            }
        }

        let is_vip = user_info.is_vip();
        let cooldown_secs = rule
            .failover
            .cooldown_secs
            .unwrap_or(cfg.monitor.default_cooldown_secs);

        // Validate HTTP/HTTPS domains & issue SSL certificate ONCE before looping candidate nodes
        let (web_domains, preloaded_https_plugin) = if rule.port_type.is_web() {
            let doms = match resolve_rule_domains_strict(rule) {
                Ok(d) => d,
                Err(e) => {
                    self.set_error(&rule.id, e.to_string()).await;
                    return;
                }
            };
            let plugin = if rule.port_type == PortType::Https && rule.tls.auto_cert {
                self.set_status_message(&rule.id, "正在校验/申请 Let's Encrypt SSL 证书...")
                    .await;
                self.set_cert_status(&rule.id, Some("正在申请/校验 SSL 证书...".to_string()))
                    .await;
                match self
                    .certs
                    .ensure_cert_for_domains(
                        &cfg,
                        &doms,
                        rule.dns.root_domain.as_deref(),
                        rule.dns.provider,
                        false,
                    )
                    .await
                {
                    Ok(paths) => {
                        self.set_cert_status(
                            &rule.id,
                            Some(format!("有效 (剩 {} 天)", paths.info.days_remaining)),
                        )
                        .await;
                        Some(Https2HttpPluginSpec {
                            local_addr: format_host_port(&rule.local_ip, rule.local_port),
                            crt_path: paths.crt_path,
                            key_path: paths.key_path,
                            host_header_rewrite: rule
                                .tls
                                .host_header_rewrite
                                .clone()
                                .filter(|s| !s.trim().is_empty()),
                        })
                    }
                    Err(e) => {
                        self.set_cert_status(&rule.id, Some(format!("证书错误: {}", e)))
                            .await;
                        self.set_error(&rule.id, format!("SSL 证书申请失败: {}", e))
                            .await;
                        return;
                    }
                }
            } else {
                None
            };
            (Some(doms.join(",")), plugin)
        } else {
            (None, None)
        };

        self.set_status_message(&rule.id, "正在筛选并评估最优节点...")
            .await;

        // Cooldown previous node on failover/manual switch
        let (old_tunnel_id, old_tunnel_name, old_node_name, blacklisted) = {
            let mut map = self.runtimes.write().await;
            let rt = map
                .entry(rule.id.clone())
                .or_insert_with(|| RuleRuntime::from_rule(rule));
            if let Some(ref prev_node) = rt.active_node {
                if reason != "initial-start" && cooldown_secs > 0 {
                    rt.cooldowns.insert(
                        prev_node.clone(),
                        Instant::now() + Duration::from_secs(cooldown_secs),
                    );
                }
            }
            (
                rt.active_tunnel_id,
                rt.active_tunnel_name.clone(),
                rt.active_node.clone(),
                rt.active_blacklisted(),
            )
        };

        // Ensure node list is fresh enough
        let stale = self
            .monitor
            .last_refresh_age_secs()
            .await
            .map(|a| a > 30)
            .unwrap_or(true);
        if stale {
            let _ = self
                .monitor
                .refresh(&client, Some(&token), is_vip, true)
                .await;
        }

        let all_nodes = self.monitor.list_nodes().await;
        let mut candidates = select_best_nodes(&all_nodes, rule, is_vip, &blacklisted);
        // If cooldown excluded everything, allow retrying even cooled-down nodes
        if candidates.is_empty() && !blacklisted.is_empty() {
            candidates = select_best_nodes(&all_nodes, rule, is_vip, &HashSet::new());
        }

        if candidates.is_empty() {
            self.set_error(
                &rule.id,
                "No online eligible nodes matched your rule filters/permissions",
            )
            .await;
            return;
        }

        let existing_tunnels = client.get_tunnels(&token).await.unwrap_or_default();
        let used_tunnels = existing_tunnels.len() as i64;
        let strategy = choose_switch_strategy(
            rule.failover.delete_old_before_create,
            used_tunnels,
            user_info.tunnel,
            old_tunnel_id.is_some(),
        );

        let mut old_deleted = false;
        if strategy == SwitchStrategy::DeleteOldThenCreateNew {
            if let Some(tid) = old_tunnel_id {
                self.stop_old_process_only(&rule.id).await;
                old_deleted = self
                    .offline_and_delete_tunnel(
                        &client,
                        &token,
                        tid,
                        old_tunnel_name.as_deref(),
                        "before creating replacement",
                    )
                    .await;
            }
        }

        let mut last_err = String::from("no candidate attempted");
        for candidate in candidates.into_iter().take(4) {
            let node_info = match self
                .monitor
                .get_or_fetch_node_info(&client, &token, &candidate.name)
                .await
            {
                Ok(i) => i,
                Err(e) => {
                    last_err = format!("nodeinfo {} failed: {}", candidate.name, e);
                    continue;
                }
            };

            if !node_info.state.eq_ignore_ascii_case("online") {
                continue;
            }
            if rule.selection.exclude_toowhite && node_info.toowhite == Some(true) {
                continue;
            }

            let band_domain = web_domains.clone();

            let port_attempts = if rule.port_type.is_web() { 1 } else { 3 };
            let mut excluded_ports: HashSet<u16> = HashSet::new();

            for _ in 0..port_attempts {
                let remote_port = if rule.port_type.is_web() {
                    None
                } else {
                    match pick_remote_port(
                        &node_info.rport,
                        rule.preferred_remote_port,
                        &excluded_ports,
                    ) {
                        Some(p) => Some(p),
                        None => {
                            last_err = format!("no available remote port in range '{}'", node_info.rport);
                            break;
                        }
                    }
                };
                if let Some(rp) = remote_port {
                    excluded_ports.insert(rp);
                }

                let suffix: u16 = rand::thread_rng().gen_range(1000..9999);
                let safe_prefix: String = rule
                    .name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .take(12)
                    .collect();
                let prefix = if safe_prefix.is_empty() { "lite" } else { &safe_prefix };
                let tunnel_name = format!("{}_{}", prefix, suffix);

                let req = CreateTunnelRequest {
                    tunnelname: tunnel_name.clone(),
                    node: candidate.name.clone(),
                    porttype: rule.port_type.as_str().to_string(),
                    localip: rule.local_ip.clone(),
                    localport: rule.local_port,
                    encryption: rule.encryption,
                    compression: rule.compression,
                    extraparams: rule.extra_params.clone(),
                    remoteport: remote_port,
                    banddomain: band_domain.clone(),
                    force_https: if matches!(rule.port_type, PortType::Https) {
                        Some(rule.force_https)
                    } else {
                        None
                    },
                    ip_rule_mode: rule.ip_rule_mode.clone().filter(|s| !s.is_empty() && s != "none"),
                    ip_rules: if rule.ip_rules.is_empty() {
                        None
                    } else {
                        Some(rule.ip_rules.clone())
                    },
                    region_rule_mode: rule
                        .region_rule_mode
                        .clone()
                        .filter(|s| !s.is_empty() && s != "none"),
                    region_rules: if rule.region_rules.is_empty() {
                        None
                    } else {
                        Some(rule.region_rules.clone())
                    },
                };

                self.set_status_message(&rule.id, format!("正在节点 {} 创建隧道...", candidate.name))
                    .await;

                if let Err(e) = client.create_tunnel(&token, &req).await {
                    last_err = format!("create_tunnel on {} failed: {}", candidate.name, e);
                    continue;
                }

                // Resolve created tunnel_id from /tunnel (retry briefly for eventual consistency)
                let mut created = None;
                for attempt in 0..3 {
                    match client.get_tunnels(&token).await {
                        Ok(list) => {
                            if let Some(found) = list
                                .into_iter()
                                .find(|t| t.name == tunnel_name && t.node == candidate.name)
                            {
                                created = Some(found);
                                break;
                            }
                            last_err = format!(
                                "created tunnel '{}' not visible in /tunnel",
                                tunnel_name
                            );
                        }
                        Err(e) => {
                            last_err = format!("failed querying /tunnel after create: {}", e);
                        }
                    }
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(300 * (attempt + 1) as u64)).await;
                    }
                }

                let Some(tunnel) = created else {
                    self.logs.warn(
                        "supervisor",
                        format!(
                            "Could not resolve newly created tunnel '{}' on '{}' after retries: {}",
                            tunnel_name, candidate.name, last_err
                        ),
                    );
                    continue;
                };

                self.set_status_message(&rule.id, format!("正在节点 {} 启动 frpc...", candidate.name))
                    .await;

                // Start new frpc process and verify it binds cleanly before deleting old tunnel
                let new_proc = match self
                    .spawn_and_verify_frpc(
                        &cfg,
                        rule,
                        &tunnel,
                        &node_info,
                        preloaded_https_plugin.clone(),
                    )
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        last_err = format!("frpc startup on {} failed: {}", candidate.name, e);
                        self.offline_and_delete_tunnel(
                            &client,
                            &token,
                            tunnel.id,
                            Some(&tunnel.name),
                            "rollback after frpc startup failure",
                        )
                        .await;
                        continue;
                    }
                };

                // Sync DNS if enabled
                self.set_status_message(&rule.id, "正在同步 DNS 解析...")
                    .await;
                let dns_msg = if rule.dns.enabled {
                    if !cfg.has_any_dns_provider() {
                        Some("DNS skipped: 未配置 DNS 服务商凭据".to_string())
                    } else {
                        let dns = DnsDispatcher::from_config(&cfg);
                        match dns
                            .sync_rule_dns(rule, &node_info, remote_port, cfg.aliyun.default_ttl)
                            .await
                        {
                            Ok(m) => Some(m),
                            Err(e) => {
                                self.logs.warn(
                                    "dns",
                                    format!("Rule '{}' DNS sync failed: {}", rule.name, e),
                                );
                                Some(format!("DNS error: {}", e))
                            }
                        }
                    }
                } else {
                    None
                };

                // Now stop & delete old tunnel if create-first strategy was used
                if !old_deleted {
                    self.stop_old_process_only(&rule.id).await;
                    if let Some(old_id) = old_tunnel_id {
                        self.offline_and_delete_tunnel(
                            &client,
                            &token,
                            old_id,
                            old_tunnel_name.as_deref(),
                            "after switch",
                        )
                        .await;
                    }
                }

                let public_addr = if rule.port_type.is_web() {
                    band_domain.clone().unwrap_or_else(|| node_info.ip.clone())
                } else {
                    format!(
                        "{}:{}",
                        node_info.ip,
                        remote_port.map(|p| p.to_string()).unwrap_or_else(|| tunnel.dorp.clone())
                    )
                };

                let _ = self
                    .config
                    .update(|c| {
                        if let Some(r) = c.rules.iter_mut().find(|r| r.id == rule.id) {
                            r.active_tunnel_id = Some(tunnel.id);
                            r.active_tunnel_name = Some(tunnel.name.clone());
                            r.active_node = Some(candidate.name.clone());
                            r.active_remote_port = remote_port;
                        }
                        Ok(())
                    })
                    .await;

                let (was_offline, dns_for_notify, switch_count_for_notify) = {
                    let mut map = self.runtimes.write().await;
                    let rt = map
                        .entry(rule.id.clone())
                        .or_insert_with(|| RuleRuntime::from_rule(rule));
                    let was_off = rt.notified_offline;
                    rt.notified_offline = false;
                    rt.process = Some(new_proc);
                    rt.active_tunnel_id = Some(tunnel.id);
                    rt.active_tunnel_name = Some(tunnel.name.clone());
                    rt.active_node = Some(candidate.name.clone());
                    rt.active_node_ip = Some(node_info.ip.clone());
                    rt.active_remote_port = remote_port;
                    rt.active_public_addr = Some(public_addr.clone());
                    rt.consecutive_failures = 0;
                    rt.last_external_probe = Some(Instant::now());
                    rt.last_switch_at = Some(Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
                    if reason != "initial-start" {
                        rt.switch_count += 1;
                    }
                    rt.dns_status = dns_msg;
                    rt.status = RuleStatus::Running;
                    rt.status_message = format!("Running on {} ({})", candidate.name, public_addr);
                    rt.retry_after = None;
                    rt.busy = false;
                    (was_off, rt.dns_status.clone(), rt.switch_count)
                };

                self.logs.info(
                    "supervisor",
                    format!(
                        "Rule '{}' [{}] -> node '{}' (tunnel #{}, {})",
                        rule.name, reason, candidate.name, tunnel.id, public_addr
                    ),
                );
                let local_target = format_host_port(&rule.local_ip, rule.local_port);
                if reason != "initial-start" {
                    let human_reason = match reason {
                        "auto-failover" => "自动故障切换".to_string(),
                        "manual-switch" => "手动切换节点".to_string(),
                        other => other.to_string(),
                    };
                    self.notifier.notify(NotifyEvent::NodeSwitched {
                        rule_name: rule.name.clone(),
                        port_type: rule.port_type.as_str().to_string(),
                        local_target,
                        old_node: old_node_name,
                        new_node: candidate.name.clone(),
                        public_addr,
                        reason: human_reason,
                        dns_status: dns_for_notify,
                        switch_count: switch_count_for_notify,
                    });
                } else {
                    self.notifier.notify(NotifyEvent::NodeOnline {
                        rule_name: rule.name.clone(),
                        port_type: rule.port_type.as_str().to_string(),
                        local_target,
                        node: candidate.name.clone(),
                        public_addr,
                        dns_status: dns_for_notify,
                        recovered: was_offline,
                    });
                }
                return;
            }
        }

        self.set_error(&rule.id, format!("All candidate nodes failed: {}", last_err))
            .await;
    }

    async fn launch_process_for_tunnel(
        &self,
        cfg: &AppConfig,
        rule: &ManagedRule,
        tunnel: &TunnelItem,
        node_info: &NodeInfo,
    ) -> Result<()> {
        let proc = self
            .spawn_and_verify_frpc(cfg, rule, tunnel, node_info, None)
            .await?;

        let remote_port = tunnel.dorp.parse::<u16>().ok();
        let public_addr = if rule.port_type.is_web() {
            tunnel.dorp.clone()
        } else {
            format!("{}:{}", node_info.ip, tunnel.dorp)
        };

        let dns_msg = if rule.dns.enabled && cfg.has_any_dns_provider() {
            DnsDispatcher::from_config(cfg)
                .sync_rule_dns(rule, node_info, remote_port, cfg.aliyun.default_ttl)
                .await
                .ok()
        } else {
            None
        };

        let mut map = self.runtimes.write().await;
        let rt = map
            .entry(rule.id.clone())
            .or_insert_with(|| RuleRuntime::from_rule(rule));
        if let Some(mut old) = rt.process.take() {
            old.stop().await;
        }
        rt.process = Some(proc);
        rt.active_tunnel_id = Some(tunnel.id);
        rt.active_tunnel_name = Some(tunnel.name.clone());
        rt.active_node = Some(node_info.name.clone());
        rt.active_node_ip = Some(node_info.ip.clone());
        rt.active_remote_port = remote_port;
        rt.active_public_addr = Some(public_addr.clone());
        rt.consecutive_failures = 0;
        rt.last_external_probe = Some(Instant::now());
        rt.dns_status = dns_msg;
        rt.status = RuleStatus::Running;
        rt.status_message = format!("Running on {} ({})", node_info.name, public_addr);
        rt.notified_offline = false;
        Ok(())
    }

    async fn spawn_and_verify_frpc(
        &self,
        cfg: &AppConfig,
        rule: &ManagedRule,
        tunnel: &TunnelItem,
        node_info: &NodeInfo,
        preloaded_https_plugin: Option<Https2HttpPluginSpec>,
    ) -> Result<FrpcProcess> {
        let remote_port = if rule.port_type.is_web() {
            None
        } else {
            tunnel.dorp.parse::<u16>().ok().or(rule.preferred_remote_port)
        };
        let custom_domains = if rule.port_type.is_web() {
            Some(tunnel.dorp.clone())
        } else {
            None
        };

        let https_plugin = if let Some(plugin) = preloaded_https_plugin {
            Some(plugin)
        } else if rule.port_type == PortType::Https && rule.tls.auto_cert {
            let domains = resolve_rule_domains_strict(rule)?;
            self.set_cert_status(&rule.id, Some("正在申请/校验 SSL 证书...".to_string()))
                .await;
            match self
                .certs
                .ensure_cert_for_domains(
                    cfg,
                    &domains,
                    rule.dns.root_domain.as_deref(),
                    rule.dns.provider,
                    false,
                )
                .await
            {
                Ok(paths) => {
                    self.set_cert_status(
                        &rule.id,
                        Some(format!("有效 (剩 {} 天)", paths.info.days_remaining)),
                    )
                    .await;
                    Some(Https2HttpPluginSpec {
                        local_addr: format_host_port(&rule.local_ip, rule.local_port),
                        crt_path: paths.crt_path,
                        key_path: paths.key_path,
                        host_header_rewrite: rule
                            .tls
                            .host_header_rewrite
                            .clone()
                            .filter(|s| !s.trim().is_empty()),
                    })
                }
                Err(e) => {
                    self.set_cert_status(&rule.id, Some(format!("证书错误: {}", e)))
                        .await;
                    return Err(e);
                }
            }
        } else {
            None
        };

        let spec = FrpcConfigSpec {
            tunnel_name: tunnel.name.clone(),
            user_token: cfg.chmlfrp_token.clone(),
            server_addr: node_info.ip.clone(),
            server_port: if node_info.port > 0 {
                node_info.port
            } else {
                tunnel.server_port.unwrap_or(7000)
            },
            node_token: if !node_info.nodetoken.is_empty() {
                node_info.nodetoken.clone()
            } else {
                tunnel.node_token.clone().unwrap_or_default()
            },
            port_type: rule.port_type,
            local_ip: rule.local_ip.clone(),
            local_port: rule.local_port,
            remote_port,
            custom_domains,
            protocol: rule.protocol.clone(),
            encryption: rule.encryption,
            compression: rule.compression,
            force_tls: rule.force_tls,
            https_plugin,
            extra_params: rule.extra_params.clone(),
            admin_port: 0,
        };

        let mut proc = FrpcProcess::spawn(
            &cfg.frpc_path,
            self.config.runtime_dir(),
            &rule.id,
            cfg.frpc_config_format,
            cfg.frpc_gogc,
            &cfg.frpc_gomemlimit,
            spec,
        )
        .await?;

        for _ in 0..16 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            match proc.check_health().await {
                FrpcHealth::Healthy => return Ok(proc),
                FrpcHealth::Starting => continue,
                FrpcHealth::Unhealthy(err) | FrpcHealth::ProcessExited(err) => {
                    let logs = proc.recent_logs();
                    if !logs.is_empty() {
                        self.set_last_logs(&rule.id, logs).await;
                    }
                    proc.stop().await;
                    return Err(anyhow!(err));
                }
            }
        }

        let logs = proc.recent_logs();
        if !logs.is_empty() {
            self.set_last_logs(&rule.id, logs).await;
        }
        proc.stop().await;
        Err(anyhow!("timed out waiting for frpc proxy startup (8s)"))
    }

    async fn stop_old_process_only(&self, rule_id: &str) {
        let old = {
            let mut map = self.runtimes.write().await;
            map.get_mut(rule_id).and_then(|rt| rt.process.take())
        };
        if let Some(mut p) = old {
            p.stop().await;
        }
    }

    async fn offline_and_delete_tunnel(
        &self,
        client: &ChmlFrpClient,
        token: &str,
        tunnel_id: i64,
        tunnel_name: Option<&str>,
        context: &str,
    ) -> bool {
        if let Some(name) = tunnel_name {
            if let Err(e) = client.offline_tunnel(token, name).await {
                self.logs.warn(
                    "supervisor",
                    format!(
                        "Failed offlining tunnel #{} ({}) [{}]: {}",
                        tunnel_id, name, context, e
                    ),
                );
            }
        }
        for attempt in 0..2 {
            match client.delete_tunnel(token, tunnel_id).await {
                Ok(_) => {
                    self.logs.info(
                        "supervisor",
                        format!("Deleted tunnel #{} [{}]", tunnel_id, context),
                    );
                    return true;
                }
                Err(e) => {
                    let msg = e.to_string();
                    if is_tunnel_already_gone_err(&msg) {
                        self.logs.info(
                            "supervisor",
                            format!(
                                "Tunnel #{} already absent on remote [{}]: {}",
                                tunnel_id, context, msg
                            ),
                        );
                        return true;
                    }
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    } else {
                        self.logs.warn(
                            "supervisor",
                            format!(
                                "Failed deleting tunnel #{} [{}] after retry: {}",
                                tunnel_id, context, msg
                            ),
                        );
                    }
                }
            }
        }
        false
    }

    async fn set_cert_status(&self, rule_id: &str, status: Option<String>) {
        let mut map = self.runtimes.write().await;
        if let Some(rt) = map.get_mut(rule_id) {
            rt.cert_status = status;
        }
    }

    async fn set_status_message(&self, rule_id: &str, msg: impl Into<String>) {
        let mut map = self.runtimes.write().await;
        if let Some(rt) = map.get_mut(rule_id) {
            rt.status_message = msg.into();
        }
    }

    async fn set_last_logs(&self, rule_id: &str, logs: Vec<String>) {
        let mut map = self.runtimes.write().await;
        if let Some(rt) = map.get_mut(rule_id) {
            rt.last_logs = logs;
        }
    }

    pub async fn reset_rule_backoff(&self, rule_id: &str) {
        let mut map = self.runtimes.write().await;
        if let Some(rt) = map.get_mut(rule_id) {
            rt.retry_after = None;
        }
    }

    pub async fn reload_rule_process(&self, rule_id: &str) -> Result<()> {
        let _guard = self.op_lock.lock().await;
        let cfg = self.config.get().await;
        let Some(rule) = cfg.rules.iter().find(|r| r.id == rule_id).cloned() else {
            return Err(anyhow!("rule '{}' not found", rule_id));
        };
        if !rule.enabled {
            return Ok(());
        }
        let Some(tid) = rule.active_tunnel_id else {
            return Ok(());
        };
        let auth = ensure_api_auth(&self.config, Some(&self.logs)).await?;
        let client = ChmlFrpClient::new(&cfg.chmlfrp_base_url)?;
        let tunnels = client.get_tunnels(&auth.api_token).await?;
        let Some(tunnel) = tunnels.into_iter().find(|t| t.id == tid) else {
            return Ok(());
        };
        let node_info = self
            .monitor
            .get_or_fetch_node_info(&client, &auth.api_token, &tunnel.node)
            .await?;

        self.stop_old_process_only(rule_id).await;
        let _ = client.offline_tunnel(&auth.api_token, &tunnel.name).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.launch_process_for_tunnel(&cfg, &rule, &tunnel, &node_info)
            .await?;
        self.logs.info(
            "acme",
            format!("Reloaded frpc for rule '{}' with updated SSL certificate", rule.name),
        );
        Ok(())
    }

    pub async fn renew_rule_cert(&self, rule_id: &str, force: bool) -> Result<CertificateInfo> {
        let cfg = self.config.get().await;
        let rule = cfg
            .rules
            .iter()
            .find(|r| r.id == rule_id)
            .cloned()
            .ok_or_else(|| anyhow!("rule '{}' not found", rule_id))?;
        if rule.port_type != PortType::Https {
            return Err(anyhow!("仅 HTTPS 协议规则支持自动签发 SSL 证书"));
        }
        let domains = resolve_rule_domains(&rule);
        if domains.is_empty() {
            return Err(anyhow!("规则缺少绑定域名或 DNS 解析域名"));
        }

        self.set_cert_status(rule_id, Some("正在签发/续签 SSL 证书...".to_string()))
            .await;
        match self
            .certs
            .ensure_cert_for_domains(
                &cfg,
                &domains,
                rule.dns.root_domain.as_deref(),
                rule.dns.provider,
                force,
            )
            .await
        {
            Ok(paths) => {
                self.set_cert_status(
                    rule_id,
                    Some(format!("有效 (剩 {} 天)", paths.info.days_remaining)),
                )
                .await;
                let has_proc = {
                    let map = self.runtimes.read().await;
                    map.get(rule_id).map(|rt| rt.process.is_some()).unwrap_or(false)
                };
                if rule.enabled && rule.tls.auto_cert && has_proc {
                    if let Err(e) = self.reload_rule_process(rule_id).await {
                        self.logs.warn(
                            "acme",
                            format!("Certificate renewed for '{}' but frpc reload failed: {}", rule.name, e),
                        );
                    }
                }
                Ok(paths.info)
            }
            Err(e) => {
                self.set_cert_status(rule_id, Some(format!("证书错误: {}", e)))
                    .await;
                Err(e)
            }
        }
    }

    pub async fn check_and_renew_all_certs(&self) {
        let cfg = self.config.get().await;
        let renew_before = i64::from(cfg.acme.renew_before_days.max(1));
        for rule in cfg
            .rules
            .iter()
            .filter(|r| r.enabled && r.port_type == PortType::Https && r.tls.auto_cert)
        {
            let domains = resolve_rule_domains(rule);
            if domains.is_empty() {
                continue;
            }
            let need_renew = match self.certs.inspect_domains(&domains).await {
                Some(info) => info.days_remaining <= renew_before,
                None => true,
            };
            if need_renew {
                match self.renew_rule_cert(&rule.id, false).await {
                    Ok(info) => self.logs.info(
                        "acme",
                        format!(
                            "Auto-renewed cert for rule '{}' (remaining {} days)",
                            rule.name, info.days_remaining
                        ),
                    ),
                    Err(e) => self.logs.warn(
                        "acme",
                        format!("Auto-renewal for rule '{}' failed: {}", rule.name, e),
                    ),
                }
            }
        }
    }

    async fn set_error(&self, rule_id: &str, msg: impl Into<String>) {
        let m = msg.into();
        self.logs.error("supervisor", format!("Rule '{}': {}", rule_id, m));
        let notify_info = {
            let mut map = self.runtimes.write().await;
            if let Some(rt) = map.get_mut(rule_id) {
                rt.status = RuleStatus::Error;
                rt.status_message = m.clone();
                rt.retry_after = Some(Instant::now() + Duration::from_secs(15));
                rt.busy = false;
                if !rt.notified_offline {
                    rt.notified_offline = true;
                    Some((rt.active_node.clone(), rt.active_public_addr.clone()))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((node, public_addr)) = notify_info {
            let cfg = self.config.get().await;
            let (rule_name, port_type) = cfg
                .rules
                .iter()
                .find(|r| r.id == rule_id)
                .map(|r| (r.name.clone(), r.port_type.as_str().to_string()))
                .unwrap_or_else(|| (rule_id.to_string(), "tcp".to_string()));
            self.notifier.notify(NotifyEvent::NodeOffline {
                rule_name,
                port_type,
                node,
                public_addr,
                reason: m,
            });
        }
    }
}

enum TickAction {
    StartOrRecover,
    CheckRunning,
}

pub fn resolve_rule_domains_strict(rule: &ManagedRule) -> Result<Vec<String>> {
    let raw = rule
        .band_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let fd = rule.dns.full_domain.trim();
            if fd.is_empty() {
                None
            } else {
                Some(fd)
            }
        })
        .ok_or_else(|| anyhow!("HTTP/HTTPS 规则需要填写「绑定域名」或「阿里云完整解析域名」"))?;
    normalize_domains(&[raw.to_string()])
}

pub fn resolve_rule_domains(rule: &ManagedRule) -> Vec<String> {
    resolve_rule_domains_strict(rule).unwrap_or_default()
}

async fn tcp_probe(host: &str, port: u16, timeout_ms: u64) -> bool {
    let addr = format!("{}:{}", host, port);
    matches!(
        tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await,
        Ok(Ok(_))
    )
}

fn is_tunnel_already_gone_err(msg: &str) -> bool {
    let lower = msg.to_lowercase();
    msg.contains("不存在") || msg.contains("不属于你") || lower.contains("not found")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debouncing_and_local_service_guard() {
        assert_eq!(
            decide_health_transition(true, true, 4, 5),
            HealthDecision::HealthyReset
        );
        // Local service down must NOT increment failure or switch node
        assert_eq!(
            decide_health_transition(false, false, 4, 5),
            HealthDecision::WaitLocalService
        );
        // 5 consecutive 1-sec failures trigger failover
        assert_eq!(
            decide_health_transition(false, true, 0, 5),
            HealthDecision::IncrementFailure(1)
        );
        assert_eq!(
            decide_health_transition(false, true, 3, 5),
            HealthDecision::IncrementFailure(4)
        );
        assert_eq!(
            decide_health_transition(false, true, 4, 5),
            HealthDecision::TriggerFailover
        );
    }

    #[test]
    fn quota_switch_strategy_selection() {
        assert_eq!(
            choose_switch_strategy(false, 1, 4, true),
            SwitchStrategy::CreateNewThenDeleteOld
        );
        assert_eq!(
            choose_switch_strategy(false, 4, 4, true),
            SwitchStrategy::DeleteOldThenCreateNew
        );
        assert_eq!(
            choose_switch_strategy(true, 1, 4, true),
            SwitchStrategy::DeleteOldThenCreateNew
        );
        assert_eq!(
            choose_switch_strategy(true, 4, 4, false),
            SwitchStrategy::CreateNewThenDeleteOld
        );
    }

    #[test]
    fn tunnel_already_gone_detection() {
        assert!(is_tunnel_already_gone_err(
            "/delete_tunnel failed (code=403): 此隧道不属于你，或隧道不存在"
        ));
        assert!(is_tunnel_already_gone_err("tunnel not found"));
        assert!(!is_tunnel_already_gone_err("request timed out"));
    }
}
