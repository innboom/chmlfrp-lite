use crate::chmlfrp::{ChmlFrpClient, NodeInfo, NodeItem, NodeStatsItem};
use crate::config::{ManagedRule, RegionFilter, SelectionMode};
use crate::logging::LogBuffer;
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, Semaphore};

const NODEINFO_TTL_SECS: u64 = 600;
const TCP_PING_TIMEOUT_MS: u64 = 2200;

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: i64,
    pub name: String,
    pub area: String,
    pub nodegroup: String,
    pub china: bool,
    pub web: bool,
    pub udp: bool,
    pub fangyu: bool,
    pub ipv6: bool,
    pub quic: bool,
    pub state: String,
    pub notes: String,
    pub bandwidth_usage_percent: f64,
    pub upload_usage_percent: Option<f64>,
    pub cpu_usage: f64,
    pub cur_counts: i64,
    pub client_counts: i64,
    pub tunnel_counts: i64,
    pub total_traffic_in: u64,
    pub total_traffic_out: u64,
    pub ip: Option<String>,
    pub real_ip: Option<String>,
    pub ipv6_addr: Option<String>,
    pub frp_port: Option<u16>,
    pub rport: Option<String>,
    pub toowhite: Option<bool>,
    pub latency_ms: Option<u32>,
    pub last_ping_at: Option<String>,
    pub score_hint: Option<f64>,
}

struct CachedNodeInfo {
    info: NodeInfo,
    fetched_at: Instant,
}

type LatencyCache = HashMap<String, (Option<u32>, String)>;

pub struct NodeMonitor {
    nodes: Arc<RwLock<Vec<NodeView>>>,
    node_infos: Arc<RwLock<HashMap<String, CachedNodeInfo>>>,
    latencies: Arc<RwLock<LatencyCache>>,
    last_refresh: Arc<RwLock<Option<Instant>>>,
    last_ping: Arc<RwLock<Option<Instant>>>,
    logs: LogBuffer,
}

impl NodeMonitor {
    pub fn new(logs: LogBuffer) -> Self {
        Self {
            nodes: Arc::new(RwLock::new(Vec::new())),
            node_infos: Arc::new(RwLock::new(HashMap::new())),
            latencies: Arc::new(RwLock::new(HashMap::new())),
            last_refresh: Arc::new(RwLock::new(None)),
            last_ping: Arc::new(RwLock::new(None)),
            logs,
        }
    }

    pub async fn list_nodes(&self) -> Vec<NodeView> {
        self.nodes.read().await.clone()
    }

    pub async fn last_refresh_age_secs(&self) -> Option<u64> {
        self.last_refresh
            .read()
            .await
            .map(|t| t.elapsed().as_secs())
    }

    pub async fn last_ping_age_secs(&self) -> Option<u64> {
        self.last_ping.read().await.map(|t| t.elapsed().as_secs())
    }

    pub async fn clear_node_info_cache(&self) {
        self.node_infos.write().await.clear();
        self.latencies.write().await.clear();
        *self.last_ping.write().await = None;
    }

    /// Refreshes `/node` + `/node_stats`, optionally populates `/nodeinfo` (when `token` is non-empty),
    /// and optionally runs concurrent TCP ping across nodes.
    pub async fn refresh(
        &self,
        client: &ChmlFrpClient,
        token: Option<&str>,
        is_vip: bool,
        run_ping: bool,
    ) -> Result<Vec<NodeView>> {
        let (node_list, stats_list) =
            tokio::try_join!(client.get_nodes(token), client.get_node_stats())?;

        let stats_map: HashMap<String, NodeStatsItem> = stats_list
            .into_iter()
            .map(|s| (s.node_name.clone(), s))
            .collect();

        // Populate missing or stale /nodeinfo for accessible nodes when token is configured.
        if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
            let need_fetch: Vec<String> = {
                let infos = self.node_infos.read().await;
                node_list
                    .iter()
                    .filter(|n| {
                        let online = n
                            .state
                            .as_deref()
                            .map(|s| s.eq_ignore_ascii_case("online"))
                            .unwrap_or(true);
                        let permitted = is_vip || !n.nodegroup.eq_ignore_ascii_case("vip");
                        if !online || !permitted {
                            return false;
                        }
                        match infos.get(&n.name) {
                            Some(cached) => cached.fetched_at.elapsed().as_secs() >= NODEINFO_TTL_SECS,
                            None => true,
                        }
                    })
                    .map(|n| n.name.clone())
                    .collect()
            };

            if !need_fetch.is_empty() {
                let sem = Arc::new(Semaphore::new(4));
                let mut tasks = Vec::with_capacity(need_fetch.len());
                for name in need_fetch {
                    let c = client.clone();
                    let t = tok.to_string();
                    let s = sem.clone();
                    tasks.push(tokio::spawn(async move {
                        let _permit = s
                            .acquire()
                            .await
                            .map_err(|e| (name.clone(), e.to_string()))?;
                        match c.get_node_info(&t, &name).await {
                            Ok(info) => Ok((name, info)),
                            Err(e) => Err((name, format!("{:#}", e))),
                        }
                    }));
                }
                let mut fetched = Vec::new();
                let mut first_err: Option<String> = None;
                for t in tasks {
                    if let Ok(res) = t.await {
                        match res {
                            Ok(pair) => fetched.push(pair),
                            Err((name, err)) => {
                                if first_err.is_none() {
                                    first_err = Some(format!("{} -> {}", name, err));
                                }
                            }
                        }
                    }
                }
                if let Some(err) = first_err {
                    self.logs.warn(
                        "nodes",
                        format!("Failed fetching some /nodeinfo entries (e.g. {})", err),
                    );
                }
                if !fetched.is_empty() {
                    let mut infos = self.node_infos.write().await;
                    let now = Instant::now();
                    for (name, info) in fetched {
                        infos.insert(name, CachedNodeInfo { info, fetched_at: now });
                    }
                }
            }
        }

        if run_ping {
            self.measure_all_latencies(&node_list).await;
        }

        let infos = self.node_infos.read().await;
        let lat_map = self.latencies.read().await;

        let merged: Vec<NodeView> = node_list
            .into_iter()
            .map(|n| {
                let stat = stats_map.get(&n.name);
                let cached_info = infos.get(&n.name).map(|c| &c.info);
                let lat = lat_map.get(&n.name);
                build_node_view(n, stat, cached_info, lat)
            })
            .collect();

        *self.nodes.write().await = merged.clone();
        *self.last_refresh.write().await = Some(Instant::now());
        Ok(merged)
    }

    async fn measure_all_latencies(&self, node_list: &[NodeItem]) {
        let targets: Vec<(String, String, u16)> = {
            let infos = self.node_infos.read().await;
            node_list
                .iter()
                .filter_map(|n| {
                    let info = infos.get(&n.name).map(|c| &c.info)?;
                    let host = if !info.ip.trim().is_empty() {
                        info.ip.trim().to_string()
                    } else if !info.real_ip.trim().is_empty() {
                        info.real_ip.trim().to_string()
                    } else {
                        return None;
                    };
                    let port = if info.port > 0 { info.port } else { 7000 };
                    Some((n.name.clone(), host, port))
                })
                .collect()
        };

        if targets.is_empty() {
            return;
        }

        let sem = Arc::new(Semaphore::new(12));
        let mut tasks = Vec::with_capacity(targets.len());
        for (name, host, port) in targets {
            let s = sem.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = s.acquire().await.ok();
                let ms = tcp_ping_median(&host, port).await;
                (name, ms)
            }));
        }

        let now_str = Utc::now().format("%H:%M:%S").to_string();
        let mut results = Vec::new();
        for t in tasks {
            if let Ok((name, ms)) = t.await {
                results.push((name, ms));
            }
        }

        let mut lat_map = self.latencies.write().await;
        for (name, ms) in results {
            lat_map.insert(name, (ms, now_str.clone()));
        }
        *self.last_ping.write().await = Some(Instant::now());
        self.logs.info(
            "nodes",
            format!("Completed TCP latency probe for {} nodes", lat_map.len()),
        );
    }

    pub async fn get_or_fetch_node_info(
        &self,
        client: &ChmlFrpClient,
        token: &str,
        node_name: &str,
    ) -> Result<NodeInfo> {
        {
            let infos = self.node_infos.read().await;
            if let Some(cached) = infos.get(node_name) {
                if cached.fetched_at.elapsed().as_secs() < NODEINFO_TTL_SECS {
                    return Ok(cached.info.clone());
                }
            }
        }
        let info = client.get_node_info(token, node_name).await?;
        let mut infos = self.node_infos.write().await;
        infos.insert(
            node_name.to_string(),
            CachedNodeInfo {
                info: info.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(info)
    }
}

fn build_node_view(
    n: NodeItem,
    stat: Option<&NodeStatsItem>,
    info: Option<&NodeInfo>,
    lat: Option<&(Option<u32>, String)>,
) -> NodeView {
    let state = stat
        .map(|s| s.state.clone())
        .or(n.state)
        .unwrap_or_else(|| "online".to_string());
    let bw = stat
        .and_then(|s| s.bandwidth_usage_percent)
        .or_else(|| info.and_then(|i| i.bandwidth_usage_percent))
        .unwrap_or(0.0);
    let cpu = stat.and_then(|s| s.cpu_usage).unwrap_or(0.0);
    let latency_ms = lat.and_then(|(ms, _)| *ms);

    let score_hint = if state.eq_ignore_ascii_case("online") {
        let lat_norm = latency_ms.map(|ms| (ms.min(500) as f64) / 500.0).unwrap_or(0.85);
        let bw_norm = (bw.clamp(0.0, 100.0)) / 100.0;
        let cpu_norm = (cpu.clamp(0.0, 100.0)) / 100.0;
        Some(((0.50 * lat_norm + 0.35 * bw_norm + 0.15 * cpu_norm) * 1000.0).round() / 1000.0)
    } else {
        None
    };

    NodeView {
        id: n.id,
        name: n.name,
        area: n.area,
        nodegroup: n.nodegroup,
        china: n.china,
        web: n.web,
        udp: n.udp,
        fangyu: n.fangyu,
        ipv6: n.ipv6,
        quic: n.quic,
        state,
        notes: n.notes.unwrap_or_default(),
        bandwidth_usage_percent: bw,
        upload_usage_percent: stat.and_then(|s| s.current_upload_usage_percent),
        cpu_usage: cpu,
        cur_counts: stat.and_then(|s| s.cur_counts).unwrap_or(0),
        client_counts: stat.and_then(|s| s.client_counts).unwrap_or(0),
        tunnel_counts: stat.and_then(|s| s.tunnel_counts).unwrap_or(0),
        total_traffic_in: stat.and_then(|s| s.total_traffic_in).unwrap_or(0),
        total_traffic_out: stat.and_then(|s| s.total_traffic_out).unwrap_or(0),
        ip: info.map(|i| i.ip.clone()),
        real_ip: info.map(|i| i.real_ip.clone()),
        ipv6_addr: info.and_then(|i| i.ipv6.clone()),
        frp_port: info.map(|i| i.port),
        rport: info.map(|i| i.rport.clone()),
        toowhite: info.and_then(|i| i.toowhite),
        latency_ms,
        last_ping_at: lat.map(|(_, t)| t.clone()),
        score_hint,
    }
}

async fn tcp_ping_once(host: &str, port: u16) -> Option<u32> {
    let addr = format!("{}:{}", host, port);
    let start = Instant::now();
    match tokio::time::timeout(
        Duration::from_millis(TCP_PING_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(_stream)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

async fn tcp_ping_median(host: &str, port: u16) -> Option<u32> {
    let a = tcp_ping_once(host, port).await;
    let b = tcp_ping_once(host, port).await;
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Filters and ranks candidate nodes for a `ManagedRule`.
/// Returns nodes ordered from best to worst.
pub fn select_best_nodes(
    nodes: &[NodeView],
    rule: &ManagedRule,
    is_vip: bool,
    blacklisted_nodes: &HashSet<String>,
) -> Vec<NodeView> {
    if let SelectionMode::Pinned(ref pinned_name) = rule.selection.mode {
        let mut pinned: Vec<NodeView> = nodes
            .iter()
            .filter(|n| n.name == *pinned_name && n.state.eq_ignore_ascii_case("online"))
            .cloned()
            .collect();
        if !pinned.is_empty() {
            return pinned;
        }
        // If pinned node is offline, fall back to any matching online node only if pinned wasn't found/online.
        pinned.clear();
    }

    let policy = &rule.selection;
    let exclude_set: HashSet<&str> = policy.exclude_nodes.iter().map(String::as_str).collect();

    let mut scored: Vec<(f64, NodeView)> = nodes
        .iter()
        .filter(|n| {
            if !n.state.eq_ignore_ascii_case("online") {
                return false;
            }
            if !is_vip && n.nodegroup.eq_ignore_ascii_case("vip") {
                return false;
            }
            if rule.port_type.is_web() && !n.web {
                return false;
            }
            if rule.port_type.is_udp() && !n.udp {
                return false;
            }
            match policy.region {
                RegionFilter::Any => {}
                RegionFilter::ChinaOnly if !n.china => return false,
                RegionFilter::OverseasOnly if n.china => return false,
                _ => {}
            }
            if policy.require_defense && !n.fangyu {
                return false;
            }
            if policy.require_ipv6 && !n.ipv6 {
                return false;
            }
            if policy.require_quic && !n.quic {
                return false;
            }
            if policy.exclude_toowhite && n.toowhite == Some(true) {
                return false;
            }
            if exclude_set.contains(n.name.as_str()) || blacklisted_nodes.contains(&n.name) {
                return false;
            }
            true
        })
        .map(|n| {
            let lat_norm = n
                .latency_ms
                .map(|ms| (ms.min(500) as f64) / 500.0)
                .unwrap_or(0.85);
            let bw_norm = n.bandwidth_usage_percent.clamp(0.0, 100.0) / 100.0;
            let cpu_norm = n.cpu_usage.clamp(0.0, 100.0) / 100.0;

            let w_sum = (policy.weight_latency + policy.weight_bandwidth + policy.weight_cpu).max(0.01);
            let score = (policy.weight_latency * lat_norm
                + policy.weight_bandwidth * bw_norm
                + policy.weight_cpu * cpu_norm)
                / w_sum;

            (score, n.clone())
        })
        .collect();

    scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.into_iter().map(|(_, n)| n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortType;

    fn mk_node(
        name: &str,
        nodegroup: &str,
        web: bool,
        lat: Option<u32>,
        bw: f64,
        cpu: f64,
    ) -> NodeView {
        NodeView {
            id: 1,
            name: name.to_string(),
            area: "Test".to_string(),
            nodegroup: nodegroup.to_string(),
            china: true,
            web,
            udp: true,
            fangyu: false,
            ipv6: false,
            quic: false,
            state: "online".to_string(),
            notes: String::new(),
            bandwidth_usage_percent: bw,
            upload_usage_percent: None,
            cpu_usage: cpu,
            cur_counts: 0,
            client_counts: 0,
            tunnel_counts: 0,
            total_traffic_in: 0,
            total_traffic_out: 0,
            ip: Some("1.2.3.4".into()),
            real_ip: Some("1.2.3.4".into()),
            ipv6_addr: None,
            frp_port: Some(7000),
            rport: Some("10000-65535".into()),
            toowhite: Some(false),
            latency_ms: lat,
            last_ping_at: None,
            score_hint: None,
        }
    }

    #[test]
    fn node_filtering_and_weighted_ranking() {
        let mut vip_node = mk_node("vip-fast", "vip", true, Some(10), 5.0, 5.0);
        vip_node.toowhite = Some(false);
        let free_slow = mk_node("free-slow", "user", true, Some(220), 60.0, 40.0);
        let free_fast = mk_node("free-fast", "user", true, Some(25), 10.0, 10.0);
        let free_no_web = mk_node("free-noweb", "user", false, Some(5), 1.0, 1.0);
        let mut free_white = mk_node("free-white", "user", true, Some(8), 2.0, 2.0);
        free_white.toowhite = Some(true);

        let nodes = vec![vip_node, free_slow, free_fast, free_no_web, free_white];

        let rule = ManagedRule {
            port_type: PortType::Http,
            ..Default::default()
        };

        let bl = HashSet::new();
        let ranked_free = select_best_nodes(&nodes, &rule, false, &bl);
        let names: Vec<&str> = ranked_free.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["free-fast", "free-slow"]);

        let ranked_vip = select_best_nodes(&nodes, &rule, true, &bl);
        assert_eq!(ranked_vip[0].name, "vip-fast");

        let mut bl2 = HashSet::new();
        bl2.insert("free-fast".to_string());
        let ranked_after_bl = select_best_nodes(&nodes, &rule, false, &bl2);
        assert_eq!(ranked_after_bl.len(), 1);
        assert_eq!(ranked_after_bl[0].name, "free-slow");
    }
}
