# 更新日志

## 2026-12-04

候选全部 TCP 超时后补查一次 DoH

Android 端新增快捷设置磁贴，可直接开关加速

修复被过滤域名上 ECH 查询被推迟后本轮跳过 ECH

增加对已成功的线路模式记忆

修复 releases/latest 被误判为下载、页面被改写到镜像首页

内置目录调整

手动 IP 界面与功能优化

导入配置不再自动读取剪贴板

升级提示：仅对升级前访问过某些仓库 `releases/latest` 页面的人有影响——旧版本可能把这个地址缓存成一条指向镜像首页的跳转，再访问时直接被重定向到镜像首页。遇到这种情况清一下浏览器缓存即可（不删 Cookie，登录不受影响，缓存会自动重建）；没访问过这些页面的人不受影响，无需处理

- macOS Safari：菜单栏「开发 → 清空缓存」（若没有开发菜单，先在「设置 → 高级」勾选「显示开发菜单」）
- Chrome / Edge：Ctrl+Shift+Delete → 只勾「缓存的图片和文件」→ 清除

新版代理不会再产生这类缓存

首次安装提示：

- 安卓下载 `android.apk` 即可，`armv7.apk` 留给老旧设备兼容
- macOS：先把 `hakimi.app` 拖进「应用程序」，再在终端执行  
  `xattr -dr com.apple.quarantine /Applications/hakimi.app`
