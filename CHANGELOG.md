# 更新日志

## 2026-11-30

新增配置导入导出，自定义站点与网络设置可复制为文本

站点列表在每个域名下显示当前线路，含地址、来源和 SNI/ECH/直连方式

新增内置 Google Translate 分组，翻译 API 一并纳入

内置X分组改名并纳入twitter.com

修复安卓站点编辑器选 SNI 伪装时无输入框填写

安卓站点列表刷新纳入名称、主页、线路、校验与域名规则等配置字段

安卓 VPN 模式支持到 Android 10

自动路线 ECH 改用共享配置，证书和握手失败不再给 IP 降权

首次安装提示：

- 安卓下载android.apk就行了，armv7.apk是留给老旧设备兼容的
- macOS：先把 hakimi.app 拖进「应用程序」，再在终端执行  
  \`xattr -dr com.apple.quarantine /Applications/hakimi.app
