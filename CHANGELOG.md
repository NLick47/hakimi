# 更新日志

## 2026-12-03

新增手动 IP：可为指定域名维护本地 IP，按站点分组折叠管理，探测结果可直接粘贴导入，优先级高于远程目录

内置目录调整

新增按 authority 的 HTTP/2 连接池：同域名并发请求合并为单条上游连接，减少重复握手

新增全局握手并发上限 `advanced.maxHandshakeConcurrency`，默认 8

修复共用地址的失败探测重复与失败分类问题

修复直连失败后同一 IP 上的 ECH/伪装 SNI 被提前丢弃，以及 ECH 查询被丢到后台后本轮不再尝试 ECH（#30）

记住每个域名上次成功的线路模式并持久化，冷连接直接用它，不再每次都先发会被重置的真实域名握手

直连隧道在候选耗尽前预取 DoH

修复 VPN 模式判断不统一

升级 `rustls-webpki` 与 `webpki-roots`，修复 emSign 证书链校验问题

应用体积轻微优化

首次安装提示：

- 安卓下载 `android.apk` 即可，`armv7.apk` 留给老旧设备兼容
- macOS：先把 `hakimi.app` 拖进「应用程序」，再在终端执行  
  `xattr -dr com.apple.quarantine /Applications/hakimi.app`
