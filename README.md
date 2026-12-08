<p align="center">    
  <img src="crates/hakimi-ui/assets/app-icon.png" width="128" height="128" alt="hakimi">    
</p>

<h1 align="center">hakimi</h1>

## 这是什么

hakimi 运行在本机，优化已启用站点的连接，让它们在国内不需要中转服务器的情况下直连

它的工作前提是信任一个本地证书：站点在 TLS 层被识别和干扰时，只有本地终结 TLS 才能改写握手参数；证书装一次长期有效，不用了可以随时卸载并撤销信任

```
浏览器 / 应用
   │  PAC、固定代理或 VPN
   ▼
 hakimi
   ├─ 已启用站点 ──> 本地终结 TLS
   │                   └─ 选路：直连 / ECH / 伪装 SNI ──> 上游连接池 ──> 真实站点
   └─ 其他站点 ──> 原样转发，不碰 TLS（用 PAC 时直接直连，不经过 hakimi）
```

## 功能

- 内置了一部分站点（GitHub、Pixiv、Hugging Face、E-Hentai、Hitomi、Hanime、Steam、Poipiku），也可以自己添加，域名和线路都能改
- 线路默认自动，直连、ECH、伪装 SNI 同时试，哪个先通就用哪个
- IP 选择：按实测延迟排序，快的优先、失败的降权，记忆上次可用的地址
- 在用的线路定期与备选地址复测，保持最优 IP 连接
- DoH、IP 目录、镜像列表都已内置，到手即用
- DoH 端点自动排序，慢就并行补一个，多端点答案合并，过期答案先用后刷新
- GitHub 下载：release 文件走镜像，并按分块并行下载
- 图片中转：把指定域名的图片请求改走中转，加速图片加载；默认规则开箱即用，可按需对某个站点全图加速，也可以自建 Worker
- TCP 中继：给 cloudflared tunnel 这类不走代理的客户端用，国内打隧道时可以避开干扰（试验性，默认关闭）
- Android TUN 透明代理（测试中可能不稳定）
- 并发连接：默认对 GitHub、Pixiv 的资源走 h1 独立并发连接，JS 这类小文件更快加载；可以在配置页添加或移除并发站点
- HTTP/2 多路复用，半死连接自动进恢复池重试
- 启动时预热已启用域名，首次访问不用等冷路由

## 快速开始

### 桌面

启动后按引导走完，之后正常访问已启用站点即可，证书安装和系统代理会在引导里完成

Linux：GNOME 支持自动完成证书安装和自动设置代理；KDE 等桌面需要自己处理 CA 信任并配置浏览器代理；CA 位于 `~/.local/share/hakimi/ca/ca.pem`

### Android

TUN 对浏览器和应用都有效；本地代理和 VPN 主要面向浏览器

Android 8.0 及以上可以用 TUN；Android 10.0 及以上另有 VPN 模式（系统 HTTP 代理）；Android 8 以下只能用本地代理，手动把 Wi-Fi 代理指向 `127.0.0.1:8443`

本地代理和 VPN 需要先导出 CA，导入系统「用户凭据」；浏览器推荐 Via，它可以关掉证书警告

### TUN 模式（Android）

TUN 通过 Android VpnService 接管「接管范围」里应用的全部 TCP 流量，不经过 HTTP 代理，也不需要证书；没有匹配内置站点的域名先走 DoH 回退，再回退原地址；建议只选需要的应用；限制：只处理 TCP，UDP/QUIC 不接管；不走本地 TLS 终结，因此 Pixiv 图片中转和 GitHub 下载加速不可用

## 配置

配置文件是数据目录下的 `config.json`，只保存改动过的值，未改动的项跟随程序默认值：

| 段          | 说明                                           |
| ---------- | -------------------------------------------- |
| `doh`      | DoH 主/备端点与自定义端点                              |
| `catalogs` | IP 目录与 DoH 目录的远程源、镜像、超时                      |
| `proxy`    | 接管方式（PAC、本地 HTTP 代理或关闭）、端口、绑定地址、是否写入系统代理     |
| `groups`   | 各站点的域名与线路，可在界面中增删                            |
| `advanced` | 调优项：下载分块、独立连接的站点、TCP 中继、图片中转、候选超时、plan 缓存时长等 |

每个域名都可以单独设线路，默认自动：直连、ECH、伪装 SNI 同时尝试，哪个先通就用哪个，成功的线路会被记住

图片中转的参数与匹配规则见 [docs/image-relay.md](docs/image-relay.md)，自己部署 Worker 见 [docs/self-hosted-relay.md](docs/self-hosted-relay.md)

## 已知限制

- 效果取决于地区运营商，限制严格时部分站点不保证完全可用
- 本地代理/VPN 只对已启用站点做终结和选路，其他站点原样透传
- 只处理 TCP 流量，UDP 流量不接管

## 常见问题

### 手机 App 能加速吗

Android 8.0 及以上用 TUN 可以接管所选 App 的 TCP；详见上面的 TUN 说明

如果不使用 TUN、只走 VPN 或本地代理，现代安卓大部分 App 仍不适配：部分 App 不读系统代理，读了代理且设了加速规则的也会因为证书报错而无网络；每个 App 的网络栈不同，是否读系统代理由 App 自己决定

### 安卓端接管范围是干嘛用的

VPN 模式把代理提供给接管范围内的 App，某个 App 如果读了代理又刚好访问已启用站点，就会证书报错、断网，只接管浏览器即可

TUN 模式接管所选应用的 TCP，建议只选需要的应用

### 添加站点不生效

添加站点只登记域名和线路，不会自动给出可用 IP；Cloudflare 等站点靠 DoH 就能拿到国内可用的地址，谷歌系 DoH 返回的地址在国内多不可用，要靠 IP 探测找到可用地址并维护进远程 IP 目录；可用 IP 是前提，DoH 和目录都没有可用地址时，加了站点也不通

## 隐私与数据

- 终结 TLS 是工作前提：已启用站点的 TLS 内容对本机进程可见
- 数据只保存在本地，不上传，日志不包含完整 URL

## 文档

- [图片中转](docs/image-relay.md)：参数、匹配规则、全站图片加速与隐私说明
- [自建图片中转 Worker](docs/self-hosted-relay.md)：用自己的 Cloudflare 账号部署一份，做全站加速时推荐
- [IP 探测技巧](docs/ip-probe-tool.md)：用 `tools/ip_probe.py` 找可用 IP，并生成可粘贴到手动 IP 的结果

## 许可

MIT，见 [LICENSE](LICENSE)

## 社区

[Linux.do](https://linux.do)

内置首选 DoH 使用社区「一摩尔氚」大佬提供的端点：[原帖](https://linux.do/t/topic/2946664)；该端点从 core 0.1.19 开始内置
