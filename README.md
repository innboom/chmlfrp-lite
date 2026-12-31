# ChmlFrp Lite

**ChmlFrp Lite** 是一个专为 **ChmlFrp 内网穿透** 打造的高可用、超低内存第三方守护客户端与 Web 控制面板（基于 **Rust + Tokio + Axum + 原生内嵌 Web UI + 内置纯 Rust `frpc` 核心**，零外部二进制依赖）。

---

## 这是什么 / 用来干嘛的？

如果你有一台位于家庭宽带、公司内网或无公网 IP 环境下运行的机器（如 **Debian / Ubuntu 无桌面服务器、Mac、软路由、树莓派、NAS 或 Windows 主机**），想把本地端口稳定映射到公网访问（例如 **个人网站 HTTP/HTTPS、Linux SSH 22、Windows RDP 3389、Docker/NAS 面板、Minecraft 等游戏联机**），但觉得官方桌面客户端偏重、或希望无人值守全自动运维，就可以使用 **ChmlFrp Lite**。

它不仅帮你管理 `frpc` 隧道进程，还内置了自动化运维闭环：

1. **自动选优节点**：结合账户权限、可建站/UDP/高防/IPv6/QUIC/过白要求、并发 TCP 延迟与负载自动评分选出最优节点。
2. **1 秒断线自动切换**：后台每秒探测隧道健康与外网端口连通性；确认异常（且本地服务正常）后自动拉黑故障节点、新建最优隧道并**删除旧隧道释放额度**。
3. **自动更新多云 DNS 与免费 HTTPS 证书**：换节点或换端口后自动修改域名解析（原生适配 **阿里云 DNS、阿里云 ESA、Cloudflare、腾讯云 DNS、腾讯云 EdgeOne、华为云 DNS、火山引擎 DNS、百度智能云、DNSPod Token、DNS.LA、NameSilo、Porkbun、Vercel DNS** 共 13 家服务商，支持 `A` / `AAAA` / `CNAME` / `SRV` 及多家同时配置自动按域名路由），并支持 Let's Encrypt 免费证书自动签发与续签。
4. **Webhook 实时推送**：节点切换、上线、下线状态可通过企业微信 / 钉钉 / 飞书或通用 Webhook 及时推送通知。

> **免责与定位说明**：本项目是基于 ChmlFrp 开放接口编写的开源第三方客户端工具，仅提供本地守护与控制面板；实际的节点资源、隧道配额与穿透线路均由 **ChmlFrp 官方** 提供与维护。

---

## 原项目 / ChmlFrp 官方链接

首次使用需先拥有 **ChmlFrp 账号** 并下载官方对应架构的 **`frpc` 核心程序**：

| 资源 | 说明 | 链接 |
| :--- | :--- | :--- |
| **ChmlFrp 官网** | 了解服务特性、线路节点与使用说明 | https://www.chmlfrp.net/ （备用：https://www.chmlfrp.cn/） |
| **ChmlFrp 官方控制台** | 注册登录、实名认证、获取节点与下载官方 `frpc` 核心 | https://panel.chmlfrp.cn/ |
| **ChmlFrp 官方使用文档** | 客户端配置说明与常见问题 | https://docs.chmlfrp.net/ |
| **ChmlFrp 开放 API 文档** | 节点、隧道、用户信息及 OAuth2 等公开接口说明 | https://s.apifox.cn/24b31bd1-e48b-44ab-a486-81cf5f964422 |
| **本项目 GitHub Releases** | 下载已编译的 Linux (`amd64`/`arm64`)、macOS (`arm64`/`amd64`) 与 Windows 二进制 | https://github.com/innboom/chmlfrp-lite/releases |

---

## 核心特性（截至 `v0.1.12`）

1. **内置纯 Rust `frpc` 核心，极低内存单二进制**：守护进程与穿透协议栈（`yamux v0` + FRP v1 + AES-128-CFB 控制流加密 + 内置 `https2http`）全部集成在单个 ~5 MB 静态二进制内，无需额外下载官方 `frpc`，常规单进程运行仅约 **7.5–10 MB RSS**。
2. **网页一键 OAuth2 设备码授权**：通过轻爪账户中心 OAuth2 设备授权流一键登录并自动刷新令牌、同步 `frpc usertoken`，免去手动复制配置文件。
3. **Cloudflare 风格 Web 控制面板**：
   - 采用固定左侧边栏 + 顶部面包屑导航，支持 **深色 / 浅色** 双主题切换与 **Web 访问密码保护**。
   - **概览首页一体化管理**：账户状态、运行环境、所有托管隧道卡片与快捷操作同屏展示，内置 **7 种快速场景模板**（HTTPS 自动证书建站、HTTP 建站、单纯 TCP/UDP、SSH、RDP、Minecraft+SRV）。
4. **全协议支持**：支持 ChmlFrp 全部 4 种穿透类型（`tcp` / `udp` / `http` / `https`）与传输协议（`tcp` / `kcp` / `quic` / `websocket` / `wss`），支持加密、压缩、强制 HTTPS、节点 TLS、额外参数及 IP/地区黑白名单规则。
5. **节点中心与并发 TCP 测速**：聚合 `/node` + `/node_stats` + `/nodeinfo`，完整展示与官网一致的节点属性（**可建站 / 不可建站**、会员/免费权限、防御、UDP、IPv6、QUIC、域名过白、7 日在线率），支持并发 TCP 测速与表头自由排序。
6. **1 秒健康守护 + 自动故障切换**：
   - 后台每 `1000ms` 检测本地 `frpc` 状态（零远端 API 消耗），配合周期性外网端口探活。
   - 若本地业务端口未启动会暂停换节点防止误切；确认节点异常后自动冷却故障节点、选择下一个最优节点重启、刷新 DNS，并根据配额自动清理旧隧道。
7. **多云 DNS 自动解析（13 家原生支持）**：全部采用纯 Rust 轻量签名实现（无臃肿第三方云厂商 SDK），原生支持 **阿里云 DNS**、**阿里云 ESA (边缘安全加速)**、**Cloudflare DNS**、**腾讯云 DNSPod (TC3)**、**腾讯云 EdgeOne (TEO)**、**华为云 DNS**、**火山引擎 DNS**、**百度智能云 DNS**、**DNSPod 传统 Token**、**DNS.LA**、**NameSilo**、**Porkbun** 与 **Vercel DNS**；支持同时配置多家服务商并按域名自动识别归属，自动同步 `A` / `AAAA` / `CNAME` 及游戏/TCP 服务所需的 **`SRV` 记录**，也可在面板中直接统一增删各家 DNS 记录。
8. **Let's Encrypt 自动免费 SSL 证书**：针对 HTTPS 规则内置 ACME DNS-01 自动验证（兼容上述全部 13 家 DNS 服务商）与内置 `https2http` 反代，本地仅需运行普通 HTTP 服务即可获得受浏览器信任的 HTTPS 访问，到期前自动续签热加载。
9. **Webhook 实时消息通知**：原生支持 **企业微信机器人 Markdown**，同时兼容 **钉钉**、**飞书** 与通用 JSON Webhook，可分别开关「节点自动更换」「节点/隧道下线」「节点/隧道上线」告警，支持在面板内直接配置与一键测试。
10. **GitHub Releases 一键在线更新**：支持后台定时检查新版本、页面一键更新并自动平滑重启，提供国内下载加速前缀配置与私有仓库 Token 支持。

---

## 安装与快速开始

### 方法零：飞牛 fnOS 原生应用安装（`.fpk`）

- 从 [GitHub Releases](https://github.com/innboom/chmlfrp-lite/releases/latest) 下载 `chmlfrp-lite-fnos-amd64.fpk`（x86_64 设备）或 `chmlfrp-lite-fnos-arm64.fpk`（ARM64 设备）。
- 打开飞牛 fnOS 桌面 **「应用中心 → 右上角设置 → 手动安装应用」** 上传 `.fpk`（正式上架后可直接在应用商店搜索安装）。
- 原生接入**飞牛统一网关**（`/app/chmlfrp-lite` + Unix Socket，无端口冲突、支持飞牛远程连接 FN Connect 与 HTTPS 访问，且严格校验飞牛管理员身份 `X-Trim-Isadmin`），内置 **「飞牛桌面 (5666)」** 与 **「飞牛影视 (8005)」** 一键自动证书穿透模板。
- **开发者签名上架打包**：将申请好的 `developer.key` 与 `developer.crt` 放在本地（切勿提交进代码库），运行 `.\scripts\build-fnos-fpk.ps1 -KeyPath .\developer.key -CertPath .\developer.crt`（或在 GitHub Secrets 配置 `FNOS_DEVELOPER_KEY` / `FNOS_DEVELOPER_CRT`）即可生成符合飞牛开发者中心审核规范的签名 `.fpk` 包。

### 方法一：Debian / Ubuntu 一键安装（推荐，无需 Rust 环境）

直接从 GitHub Releases 下载预编译二进制并配置 `systemd` 开机自启（`amd64` / `arm64` 自动识别）：

```bash
curl -fsSL https://raw.githubusercontent.com/innboom/chmlfrp-lite/main/scripts/install-from-release.sh -o install.sh
sudo bash install.sh innboom/chmlfrp-lite
```

如国内服务器拉取 GitHub Release 较慢，可传入下载加速前缀（可选）：

```bash
sudo bash install.sh innboom/chmlfrp-lite https://gh-proxy.com/
```

安装完成后，将 ChmlFrp 官方 Linux `frpc` 放入 `/opt/chmlfrp-lite/frpc`（或 `/usr/local/bin/frpc`）并赋予执行权限：

```bash
chmod +x /opt/chmlfrp-lite/frpc
```

浏览器访问面板：`http://<服务器IP>:9090`

常用 `systemd` 管理命令：

```bash
systemctl status chmlfrp-lite        # 查看服务状态
systemctl restart chmlfrp-lite       # 重启服务
journalctl -u chmlfrp-lite -f        # 查看实时运行日志
```

### 方法二：macOS 一键安装 / 直接运行（Apple Silicon & Intel）

**方式 A：一键安装并配置 LaunchAgent 开机后台守护（无需 Rust）**

```bash
curl -fsSL https://raw.githubusercontent.com/innboom/chmlfrp-lite/main/scripts/install-macos.sh -o install-macos.sh
bash install-macos.sh innboom/chmlfrp-lite
```

如国内拉取 GitHub 较慢，可加下载加速前缀：`bash install-macos.sh innboom/chmlfrp-lite https://gh-proxy.com/`。  
默认安装目录为 `~/Library/Application Support/chmlfrp-lite`，随后将 ChmlFrp 官方 macOS 版 `frpc` 放入该目录：

```bash
chmod +x "$HOME/Library/Application Support/chmlfrp-lite/frpc"
xattr -d com.apple.quarantine "$HOME/Library/Application Support/chmlfrp-lite/frpc" 2>/dev/null || true
```

浏览器打开：`http://127.0.0.1:9090`

常用 `launchctl` 管理命令：

```bash
launchctl kickstart -k "gui/$(id -u)/com.chmlfrp.lite"   # 重启服务
launchctl bootout "gui/$(id -u)/com.chmlfrp.lite"        # 停止并卸载开机自启
```

**方式 B：手动下载单文件直接运行**

1. 从 [Releases 页面](https://github.com/innboom/chmlfrp-lite/releases) 下载 `chmlfrp-lite-darwin-arm64`（M 系列芯片）或 `chmlfrp-lite-darwin-amd64`（Intel 芯片）。
2. 从 [ChmlFrp 官方控制台](https://panel.chmlfrp.cn/) 下载对应架构的 macOS 版 `frpc`，放到同一目录，并解除 Gatekeeper 隔离与添加执行权限：
   ```bash
   chmod +x chmlfrp-lite-darwin-* frpc
   xattr -d com.apple.quarantine chmlfrp-lite-darwin-* frpc 2>/dev/null || true
   ./chmlfrp-lite-darwin-*
   ```

### 方法三：Windows 直接运行

1. 从 [Releases 页面](https://github.com/innboom/chmlfrp-lite/releases) 下载 `chmlfrp-lite-windows-amd64.exe`。
2. 从 [ChmlFrp 官方控制台](https://panel.chmlfrp.cn/) 下载 Windows 版 `frpc.exe`，放到同一目录（或在面板「系统配置 → `frpc` 路径」指定其路径）。
3. 双击或命令行运行 `chmlfrp-lite-windows-amd64.exe`，浏览器打开 `http://127.0.0.1:9090`。

### 方法四：Linux / macOS 源码编译部署

```bash
# 1. 安装 Rust 工具链（如尚未安装）
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# 2. 编译并安装 systemd 服务
bash scripts/build-ubuntu.sh
sudo bash scripts/install-ubuntu.sh
```

支持通过命令行参数覆盖配置路径与监听地址：

```bash
./chmlfrp-lite --config /opt/chmlfrp-lite/data/config.json --listen 0.0.0.0:9090
```

---

## 初次配置指南

1. **完成账号授权**：打开面板首页「概览 → ChmlFrp 账户状态」，点击 **「网页一键授权」**，在新打开的页面确认登录后即自动同步账户权限、可用隧道数与 `usertoken`。
2. **完善「系统配置」**（右上角按钮，全部配置本地持久化保存）：
   - **Web 访问密码**（强烈建议公网访问面板时设置密码保护）。
   - **多云 DNS 服务商与自动 SSL 证书**：支持同时配置 **阿里云**（`AccessKeyId` / `AccessKeySecret`）、**Cloudflare**（`API Token` 或 `Email + Global API Key`）、**腾讯云**（`SecretId` / `SecretKey`）、**华为云**（`AK` / `SK`）或 **DNSPod Token**（`ID` + `Token`），可点击 **「测试当前 DNS 凭据」** 验证；系统会按域名自动匹配所属云厂商，配置 `ACME 联系邮箱` 即可启用 Let's Encrypt 正式证书自动签发。
   - **Webhook 消息通知**：勾选启用并填入企业微信 / 钉钉 / 飞书 / 自定义 Webhook 地址，点击底部 **「测试 Webhook」** 确认通知通道可用后保存。
   - **GitHub 自动更新**：默认已指向 `innboom/chmlfrp-lite`，可按需填写国内加速前缀或开启后台自动更新。
3. **创建托管隧道**：在首页点击 **「+ 新建规则」**，可直接选择上方场景模板一键填入推荐参数，保存后即由守护进程接管运行。

### 典型用法补充

- **SRV 记录示例（Minecraft 等 TCP/UDP 端口发现）**：
  - 在托管规则中勾选 **启用阿里云自动 DNS 解析**，填写完整域名（例如 `mc.example.com`）。
  - 勾选 **自动写 SRV 记录**，SRV 前缀填 `_minecraft._tcp`（或其他服务协议前缀）。
  - 当系统自动切换节点并分配新的外网端口（如 `24567`）时，会自动更新 `mc.example.com` 指向新节点，并同步将 `_minecraft._tcp.mc.example.com` 的 `SRV` 记录更新为 `0 5 24567 mc.example.com.`，客户端无需输入端口号即可直连。
- **HTTPS 自动免费证书**：
  - 选择 **「HTTPS 建站 (自动免费证书)」** 模板，填入你的已解析域名（需为已在阿里云托管的域名）及本地 HTTP 端口即可；若域名未在中国大陆备案，地区偏好请保持 **「仅海外」**（使用免备案香港/海外可建站节点）。

---

## 常见问题

- **为什么提示节点不可建站或过白限制？**  
  HTTP / HTTPS 类型必须匹配 ChmlFrp 官网标注为 **可建站** 的节点；部分国内节点要求域名先在官方控制台过白并完成备案。节点中心已完整同步官网的「可建站」「需过白/免过白」标记。
- **忘记 Web 访问密码怎么办？**  
  所有配置保存在运行目录下的 `data/config.json`（Debian 一键安装路径为 `/opt/chmlfrp-lite/data/config.json`，Linux 下权限为 `0600`）。删除或清空其中的 `"web_password"` 字段后重启服务即可解除密码限制。
