# 更新日志

## 2026-12-31

Android TUN 新增「SNI 伪装」模式；TUN 仍作为测试项

首页加速卡片可直接切换「SNI 分片 / SNI 伪装」，默认保持 SNI 分片；切换后对新连接生效

SNI 伪装通过低 TTL 首包让网络检查看到伪装域名、源站收到真实域名，无需 root 和证书；该路径独立于 SNI 分片，失败不回落分片

调整 Steam 内置分组

超时补查改为域名级独立任务，避免被竞速取消

伪装 SNI 新增 `<domain>.` 写法，表示当前域名末尾加一个点（如 `example.com.`）；Steam 分组已改用该写法

首次安装提示：

- 安卓下载 `android.apk` 即可，`armv7.apk` 留给老旧设备兼容
- macOS：先把 `hakimi.app` 拖进「应用程序」，再在终端执行  
  `xattr -dr com.apple.quarantine /Applications/hakimi.app`
