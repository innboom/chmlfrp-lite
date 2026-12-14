# ChmlFrp Lite

面向 **Linux Ubuntu** 的超低内存 ChmlFrp 客户端与守护面板（**Rust + Tokio + Axum + 原生极简 Web UI + `frpc` 子进程管理**）。

## 核心特性

1. **极低内存**：守护进程使用 Rust 异步单二进制（2 个工作线程 + 零前端运行时驻留内存），静态网页内嵌于二进制，不开网页时前端 0 占用；为 `frpc` 子进程默认注入 `GOGC=20`、`GOMEMLIMIT=12MiB` 且 `poolCount=2`。
2. **全协议支持**：支持 ChmlFrp 全部 4 种穿透类型（`tcp` / `udp` / `http` / `https`）、全部节点传输协议（`tcp` / `kcp` / `quic` / `websocket` / `wss`）、加密/压缩/TLS、强制 HTTPS、额外参数及 IP/地区黑白名单规则。
3. **仅凭密钥授权**：填入 ChmlFrp 官方面板提供的 `usertoken` 即可工作，无需登录/注册/人机验证。
4. **节点中心**：合并 `/node` + `/node_stats` + `/nodeinfo`，支持并发 TCP Ping 测速、自由排序（延迟、带宽负载、CPU、在线客户端数、综合分）、多条件筛选与节点详情弹窗（含硬件/端口范围/7 日在线率）。
5. **阿里云 DNS 自动解析**：内置纯 Rust 阿里云 DNS POP HMAC-SHA1 签名实现（无臃肿 SDK），支持 `A` / `AAAA` / `CNAME` 以及 TCP/UDP 服务所需的 **`SRV` 记录** 自动更新。
6. **自动选优 + 1 秒守护自动切换**：
   - 创建托管规则时自动筛选权限/协议/地区/高防/过白等条件，按加权评分选出最优节点、申请隧道、写入阿里云 DNS 并启动 `frpc`。
   - 后台每 **1 秒** 检测一次本地 `frpc` 代理状态（零远端 API 消耗）+ 定期外网端口探活；连续失败达到阈值（默认 5 秒）且排除本地服务自身宕机后，自动拉黑故障节点、切换到下一个最优节点、同步更新阿里云 DNS，并**自动删除旧隧道**释放额度。

---

## Ubuntu 编译与安装

### 1. 准备依赖与 ChmlFrp `frpc` 核心

1. 安装 Rust 工具链（如尚未安装）：
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source "$HOME/.cargo/env"
   ```
2. 下载 ChmlFrp 官方对应的 Linux `frpc`（例如 `amd64` 或 `arm64`），放到 `/usr/local/bin/frpc` 或 `/opt/chmlfrp-lite/frpc` 并赋予可执行权限：
   ```bash
   chmod +x /usr/local/bin/frpc
   ```

### 2. 编译与部署

```bash
bash scripts/build-ubuntu.sh
sudo bash scripts/install-ubuntu.sh
```

安装完成后，浏览器访问：`http://<Ubuntu服务器IP>:9090`

---

## 阿里云 RAM 最小权限策略建议

建议在阿里云 RAM 控制台创建专用子账号并仅授予 DNS 解析权限（如系统策略 `AliyunDNSFullAccess`，或限制到特定域名的最小权限策略），然后将 `AccessKeyId` 与 `AccessKeySecret` 填入面板的「概览与配置」中。

### SRV 记录用法示例（如 Minecraft / 自定义 TCP 服务）
- 在托管规则中勾选 **启用阿里云自动 DNS 解析**，填写完整域名如 `mc.example.com`。
- 勾选 **自动写 SRV 记录**，SRV 前缀填 `_minecraft._tcp`（或其他服务协议前缀）。
- 当系统自动切换节点并分配了新的外网端口（如 `24567`）时，会自动更新 `mc.example.com` 的 `CNAME/A` 记录指向新节点，并同步更新 `_minecraft._tcp.mc.example.com` 的 `SRV` 记录指向 `0 5 24567 mc.example.com.`。
