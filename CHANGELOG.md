# 更新日志

## 2026-12-11

优化 Android TUN 的 IP 回退；TUN 仍作为测试项

上游连接超时缩短到 3 秒；连接失败或不回数据时补试更多候选

默认关闭启动域名预热

DoH 展开面板优化

统一 Android manifest，移除核心服务栏状

升级提示：仅对升级前访问过某些仓库 `releases/latest` 页面的人有影响——旧版本可能把这个地址缓存成一条指向镜像首页的跳转，再访问时直接被重定向到镜像首页。遇到这种情况清一下浏览器缓存即可（不删 Cookie，登录不受影响，缓存会自动重建）；没访问过这些页面的人不受影响，无需处理

- macOS Safari：菜单栏「开发 → 清空缓存」（若没有开发菜单，先在「设置 → 高级」勾选「显示开发菜单」）
- Chrome / Edge：Ctrl+Shift+Delete → 只勾「缓存的图片和文件」→ 清除

新版代理不会再产生这类缓存

首次安装提示：

- 安卓下载 `android.apk` 即可，`armv7.apk` 留给老旧设备兼容
- macOS：先把 `hakimi.app` 拖进「应用程序」，再在终端执行  
  `xattr -dr com.apple.quarantine /Applications/hakimi.app`
