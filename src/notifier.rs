use crate::config::ConfigStore;
use crate::logging::LogBuffer;
use anyhow::{anyhow, Context, Result};
use chrono::Local;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum NotifyEvent {
    NodeSwitched {
        rule_name: String,
        port_type: String,
        local_target: String,
        old_node: Option<String>,
        new_node: String,
        public_addr: String,
        reason: String,
        dns_status: Option<String>,
        switch_count: u64,
    },
    NodeOffline {
        rule_name: String,
        port_type: String,
        node: Option<String>,
        public_addr: Option<String>,
        reason: String,
    },
    NodeOnline {
        rule_name: String,
        port_type: String,
        local_target: String,
        node: String,
        public_addr: String,
        dns_status: Option<String>,
        recovered: bool,
    },
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebhookProvider {
    WeCom,
    DingTalk,
    Feishu,
    Generic,
}

#[derive(Clone)]
pub struct WebhookNotifier {
    config: ConfigStore,
    logs: LogBuffer,
    http: reqwest::Client,
}

impl WebhookNotifier {
    pub fn new(config: ConfigStore, logs: LogBuffer) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(1)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { config, logs, http }
    }

    /// Fires a notification asynchronously so the 1-second supervisor loop is never blocked.
    pub fn notify(&self, event: NotifyEvent) {
        let this = self.clone();
        tokio::spawn(async move {
            let cfg = this.config.get().await;
            if !cfg.webhook.enabled {
                return;
            }
            let url = cfg.webhook.url.trim();
            if url.is_empty() {
                return;
            }
            let allowed = match &event {
                NotifyEvent::NodeSwitched { .. } => cfg.webhook.notify_node_switch,
                NotifyEvent::NodeOffline { .. } => cfg.webhook.notify_offline,
                NotifyEvent::NodeOnline { .. } => cfg.webhook.notify_online,
                NotifyEvent::Test => true,
            };
            if !allowed {
                return;
            }
            let label = event_label(&event);
            match this.send_to_url(url, &event).await {
                Ok(_) => this.logs.info("webhook", format!("Sent webhook notification [{}]", label)),
                Err(e) => this
                    .logs
                    .warn("webhook", format!("Failed sending webhook [{}]: {}", label, e)),
            }
        });
    }

    /// Sends a synchronous test message using `override_url` (unless empty/masked) or the saved URL.
    pub async fn send_test(&self, override_url: Option<&str>) -> Result<String> {
        let cfg = self.config.get().await;
        let raw_url = override_url
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains("****"))
            .unwrap_or_else(|| cfg.webhook.url.trim());

        if raw_url.is_empty() {
            return Err(anyhow!("请先填写 Webhook 地址"));
        }
        self.send_to_url(raw_url, &NotifyEvent::Test).await?;
        self.logs.info("webhook", "Test webhook message delivered");
        Ok("Webhook 测试消息发送成功，请查收！".to_string())
    }

    async fn send_to_url(&self, url: &str, event: &NotifyEvent) -> Result<()> {
        let trimmed = url.trim();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(anyhow!("Webhook 地址必须以 http:// 或 https:// 开头"));
        }
        let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let payload = build_payload(trimmed, event, &now);
        let resp = self
            .http
            .post(trimmed)
            .json(&payload)
            .send()
            .await
            .with_context(|| "Webhook HTTP 请求失败")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        validate_webhook_response(status.as_u16(), &body)
    }
}

fn detect_provider(url: &str) -> WebhookProvider {
    let lower = url.to_ascii_lowercase();
    if lower.contains("qyapi.weixin.qq.com") {
        WebhookProvider::WeCom
    } else if lower.contains("oapi.dingtalk.com") {
        WebhookProvider::DingTalk
    } else if lower.contains("open.feishu.cn") || lower.contains("open.larksuite.com") {
        WebhookProvider::Feishu
    } else {
        WebhookProvider::Generic
    }
}

fn event_label(event: &NotifyEvent) -> &'static str {
    match event {
        NotifyEvent::NodeSwitched { .. } => "node_switch",
        NotifyEvent::NodeOffline { .. } => "node_offline",
        NotifyEvent::NodeOnline { .. } => "node_online",
        NotifyEvent::Test => "test",
    }
}

fn build_payload(url: &str, event: &NotifyEvent, timestamp: &str) -> Value {
    match detect_provider(url) {
        WebhookProvider::WeCom => json!({
            "msgtype": "markdown",
            "markdown": {
                "content": format_wecom_markdown(event, timestamp)
            }
        }),
        WebhookProvider::DingTalk => {
            let (title, text) = format_dingtalk_markdown(event, timestamp);
            json!({
                "msgtype": "markdown",
                "markdown": { "title": title, "text": text }
            })
        }
        WebhookProvider::Feishu => json!({
            "msgtype": "text",
            "content": { "text": format_plain_text(event, timestamp) }
        }),
        WebhookProvider::Generic => build_generic_json(event, timestamp),
    }
}

fn format_wecom_markdown(event: &NotifyEvent, timestamp: &str) -> String {
    match event {
        NotifyEvent::NodeSwitched {
            rule_name,
            port_type,
            local_target,
            old_node,
            new_node,
            public_addr,
            reason,
            dns_status,
            switch_count,
        } => {
            let route = match old_node {
                Some(old) if old != new_node => format!("{} -> {}", old, new_node),
                _ => new_node.clone(),
            };
            let mut lines = vec![
                "### <font color=\"warning\">ChmlFrp Lite · 节点已切换</font>".to_string(),
                format!("> 规则名称：**{}** ({})", rule_name, port_type.to_uppercase()),
                format!("> 节点变更：**{}**", route),
                format!("> 公网地址：`{}`", public_addr),
                format!("> 本地目标：`{}`", local_target),
                format!("> 触发原因：{}（累计切换 {} 次）", reason, switch_count),
            ];
            if let Some(dns) = dns_status.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("> DNS 同步：{}", dns));
            }
            lines.push(format!("> 时间：{}", timestamp));
            lines.join("\n")
        }
        NotifyEvent::NodeOffline {
            rule_name,
            port_type,
            node,
            public_addr,
            reason,
        } => {
            let mut lines = vec![
                "### <font color=\"warning\">ChmlFrp Lite · 节点/隧道下线告警</font>".to_string(),
                format!("> 规则名称：**{}** ({})", rule_name, port_type.to_uppercase()),
                format!("> 所在节点：{}", node.as_deref().unwrap_or("未分配")),
            ];
            if let Some(addr) = public_addr.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("> 公网地址：`{}`", addr));
            }
            lines.push(format!("> 下线原因：{}", reason));
            lines.push(format!("> 时间：{}", timestamp));
            lines.join("\n")
        }
        NotifyEvent::NodeOnline {
            rule_name,
            port_type,
            local_target,
            node,
            public_addr,
            dns_status,
            recovered,
        } => {
            let heading = if *recovered {
                "### <font color=\"info\">ChmlFrp Lite · 节点/隧道已恢复上线</font>"
            } else {
                "### <font color=\"info\">ChmlFrp Lite · 节点/隧道已上线</font>"
            };
            let mut lines = vec![
                heading.to_string(),
                format!("> 规则名称：**{}** ({})", rule_name, port_type.to_uppercase()),
                format!("> 当前节点：**{}**", node),
                format!("> 公网地址：`{}`", public_addr),
                format!("> 本地目标：`{}`", local_target),
            ];
            if let Some(dns) = dns_status.as_deref().filter(|s| !s.trim().is_empty()) {
                lines.push(format!("> DNS 同步：{}", dns));
            }
            lines.push(format!("> 时间：{}", timestamp));
            lines.join("\n")
        }
        NotifyEvent::Test => [
            "### <font color=\"info\">ChmlFrp Lite · Webhook 通知测试</font>".to_string(),
            "> 状态：连接成功，节点切换/上线/下线通知已就绪".to_string(),
            format!("> 时间：{}", timestamp),
        ]
        .join("\n"),
    }
}

fn format_dingtalk_markdown(event: &NotifyEvent, timestamp: &str) -> (&'static str, String) {
    let title = match event {
        NotifyEvent::NodeSwitched { .. } => "ChmlFrp Lite · 节点已切换",
        NotifyEvent::NodeOffline { .. } => "ChmlFrp Lite · 节点/隧道下线",
        NotifyEvent::NodeOnline { .. } => "ChmlFrp Lite · 节点/隧道上线",
        NotifyEvent::Test => "ChmlFrp Lite · Webhook 测试",
    };
    let text = format!("**{}**\n\n{}", title, format_plain_text(event, timestamp).replace('\n', "\n\n"));
    (title, text)
}

fn format_plain_text(event: &NotifyEvent, timestamp: &str) -> String {
    match event {
        NotifyEvent::NodeSwitched {
            rule_name,
            port_type,
            local_target,
            old_node,
            new_node,
            public_addr,
            reason,
            dns_status,
            switch_count,
        } => {
            let route = match old_node {
                Some(old) if old != new_node => format!("{} -> {}", old, new_node),
                _ => new_node.clone(),
            };
            let dns = dns_status
                .as_deref()
                .map(|s| format!("\nDNS 同步：{}", s))
                .unwrap_or_default();
            format!(
                "[ChmlFrp Lite] 节点已切换\n规则：{} ({})\n节点：{}\n公网：{}\n本地：{}\n原因：{}（累计切换 {} 次）{}\n时间：{}",
                rule_name,
                port_type.to_uppercase(),
                route,
                public_addr,
                local_target,
                reason,
                switch_count,
                dns,
                timestamp
            )
        }
        NotifyEvent::NodeOffline {
            rule_name,
            port_type,
            node,
            public_addr,
            reason,
        } => {
            let addr = public_addr
                .as_deref()
                .map(|s| format!("\n公网：{}", s))
                .unwrap_or_default();
            format!(
                "[ChmlFrp Lite] 节点/隧道下线\n规则：{} ({})\n节点：{}\n原因：{}\n时间：{}{}",
                rule_name,
                port_type.to_uppercase(),
                node.as_deref().unwrap_or("未分配"),
                reason,
                timestamp,
                addr
            )
        }
        NotifyEvent::NodeOnline {
            rule_name,
            port_type,
            local_target,
            node,
            public_addr,
            dns_status,
            recovered,
        } => {
            let act = if *recovered { "已恢复上线" } else { "已上线" };
            let dns = dns_status
                .as_deref()
                .map(|s| format!("\nDNS 同步：{}", s))
                .unwrap_or_default();
            format!(
                "[ChmlFrp Lite] 节点/隧道{}\n规则：{} ({})\n节点：{}\n公网：{}\n本地：{}\n时间：{}{}",
                act,
                rule_name,
                port_type.to_uppercase(),
                node,
                public_addr,
                local_target,
                timestamp,
                dns
            )
        }
        NotifyEvent::Test => format!(
            "[ChmlFrp Lite] Webhook 通知测试成功\n状态：节点切换/上线/下线通知已就绪\n时间：{}",
            timestamp
        ),
    }
}

fn build_generic_json(event: &NotifyEvent, timestamp: &str) -> Value {
    let text = format_plain_text(event, timestamp);
    match event {
        NotifyEvent::NodeSwitched {
            rule_name,
            port_type,
            local_target,
            old_node,
            new_node,
            public_addr,
            reason,
            dns_status,
            switch_count,
        } => json!({
            "event": "node_switch",
            "title": "ChmlFrp Lite · 节点已切换",
            "text": text,
            "timestamp": timestamp,
            "details": {
                "rule_name": rule_name,
                "port_type": port_type,
                "local_target": local_target,
                "old_node": old_node,
                "new_node": new_node,
                "public_addr": public_addr,
                "reason": reason,
                "dns_status": dns_status,
                "switch_count": switch_count,
            }
        }),
        NotifyEvent::NodeOffline {
            rule_name,
            port_type,
            node,
            public_addr,
            reason,
        } => json!({
            "event": "node_offline",
            "title": "ChmlFrp Lite · 节点/隧道下线",
            "text": text,
            "timestamp": timestamp,
            "details": {
                "rule_name": rule_name,
                "port_type": port_type,
                "node": node,
                "public_addr": public_addr,
                "reason": reason,
            }
        }),
        NotifyEvent::NodeOnline {
            rule_name,
            port_type,
            local_target,
            node,
            public_addr,
            dns_status,
            recovered,
        } => json!({
            "event": "node_online",
            "title": "ChmlFrp Lite · 节点/隧道上线",
            "text": text,
            "timestamp": timestamp,
            "details": {
                "rule_name": rule_name,
                "port_type": port_type,
                "local_target": local_target,
                "node": node,
                "public_addr": public_addr,
                "dns_status": dns_status,
                "recovered": recovered,
            }
        }),
        NotifyEvent::Test => json!({
            "event": "test",
            "title": "ChmlFrp Lite · Webhook 通知测试",
            "text": text,
            "timestamp": timestamp,
            "details": {}
        }),
    }
}

pub fn validate_webhook_response(status: u16, body: &str) -> Result<()> {
    if !(200..300).contains(&status) {
        return Err(anyhow!(
            "Webhook 返回 HTTP {}: {}",
            status,
            body.chars().take(200).collect::<String>()
        ));
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(code) = val.get("errcode").and_then(|v| v.as_i64()) {
            if code != 0 {
                let msg = val
                    .get("errmsg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                return Err(anyhow!("Webhook 接口报错 (errcode={}): {}", code, msg));
            }
        }
        if let Some(code) = val
            .get("code")
            .or_else(|| val.get("StatusCode"))
            .and_then(|v| v.as_i64())
        {
            if code != 0 {
                let msg = val
                    .get("msg")
                    .or_else(|| val.get("StatusMessage"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error");
                return Err(anyhow!("Webhook 接口报错 (code={}): {}", code, msg));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::mask_webhook_url;

    #[test]
    fn mask_webhook_url_hides_query_secret() {
        let masked = mask_webhook_url(
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=11112222-3333-4444-5555-666677778888",
        );
        assert_eq!(
            masked,
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=1111****8888"
        );
        assert!(!masked.contains("3333-4444-5555"));

        let feishu = mask_webhook_url(
            "https://open.feishu.cn/open-apis/bot/v2/hook/abcdef1234567890",
        );
        assert_eq!(
            feishu,
            "https://open.feishu.cn/open-apis/bot/v2/hook/abcd****7890"
        );
    }

    #[test]
    fn build_wecom_markdown_payload_for_events() {
        let url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=dummy-uuid";
        let switched = build_payload(
            url,
            &NotifyEvent::NodeSwitched {
                rule_name: "web_https".into(),
                port_type: "https".into(),
                local_target: "127.0.0.1:9090".into(),
                old_node: Some("香港-1".into()),
                new_node: "香港-2".into(),
                public_addr: "frp.example.com".into(),
                reason: "自动故障切换".into(),
                dns_status: Some("CNAME -> hk2.example.com".into()),
                switch_count: 3,
            },
            "2026-12-16 13:45:00",
        );
        assert_eq!(switched["msgtype"], "markdown");
        let md = switched["markdown"]["content"].as_str().unwrap();
        assert!(md.contains("节点已切换"));
        assert!(md.contains("香港-1 -> 香港-2"));
        assert!(md.contains("frp.example.com"));

        let offline = build_payload(
            url,
            &NotifyEvent::NodeOffline {
                rule_name: "ssh".into(),
                port_type: "tcp".into(),
                node: Some("上海-1".into()),
                public_addr: Some("1.2.3.4:22222".into()),
                reason: "external TCP probe timed out".into(),
            },
            "2026-12-16 13:46:00",
        );
        assert!(offline["markdown"]["content"]
            .as_str()
            .unwrap()
            .contains("节点/隧道下线告警"));

        let online = build_payload(
            url,
            &NotifyEvent::NodeOnline {
                rule_name: "ssh".into(),
                port_type: "tcp".into(),
                local_target: "127.0.0.1:22".into(),
                node: "成都-1".into(),
                public_addr: "5.6.7.8:22222".into(),
                dns_status: None,
                recovered: true,
            },
            "2026-12-16 13:47:00",
        );
        assert!(online["markdown"]["content"]
            .as_str()
            .unwrap()
            .contains("已恢复上线"));
    }

    #[test]
    fn validate_provider_json_errcode() {
        assert!(validate_webhook_response(200, r#"{"errcode":0,"errmsg":"ok"}"#).is_ok());
        let err = validate_webhook_response(200, r#"{"errcode":93000,"errmsg":"invalid key"}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("93000"));
        assert!(validate_webhook_response(502, "bad gateway").is_err());
    }
}
