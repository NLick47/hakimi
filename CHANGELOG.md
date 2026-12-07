# 更新日志

## 2026-12-08

Android 新增 TUN 透明代理模式：最低 Android 8.0，无需安装证书，仅接管 TCP 流量，测试项可能不稳定

Android 内置 Google Play 站点，补充 Play 服务和下载 CDN 的内置 IP，仅 Android 端生效（只能下载无法安装）

内置目录新增 myaccount.google.com、waa-pa.clients6.google.com、lh3.google.com

更新默认 DoH 

用户 IP 与远程目录都没有地址时，不再复用旧缓存

首个 Linux 版本支持 GNOME 桌面端版本

修复 h2 连接回收在 UI 线程崩溃

修复android避免编辑旧快照

路线选择层优化

升级提示：仅对升级前访问过某些仓库 `releases/latest` 页面的人有影响——旧版本可能把这个地址缓存成一条指向镜像首页的跳转，再访问时直接被重定向到镜像首页。遇到这种情况清一下浏览器缓存即可（不删 Cookie，登录不受影响，缓存会自动重建）；没访问过这些页面的人不受影响，无需处理

- macOS Safari：菜单栏「开发 → 清空缓存」（若没有开发菜单，先在「设置 → 高级」勾选「显示开发菜单」）
- Chrome / Edge：Ctrl+Shift+Delete → 只勾「缓存的图片和文件」→ 清除

新版代理不会再产生这类缓存

首次安装提示：

- 安卓下载 `android.apk` 即可，`armv7.apk` 留给老旧设备兼容
- macOS：先把 `hakimi.app` 拖进「应用程序」，再在终端执行  
  `xattr -dr com.apple.quarantine /Applications/hakimi.app`
