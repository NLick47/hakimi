# IP 探测技巧

`tools/ip_probe.py` 是一个独立的 IP 探测脚本，用于 DoH 拿不到可用地址，或者 DoH 返回的地址无法连通时，尝试找出可用的备用 IP，并生成可直接粘贴到 hakimi「手动 IP」里的文本。

它不依赖 hakimi 配置导出，也不需要你先准备 JSON。直接输入域名即可。

## 快速开始

```bash
python3 tools/ip_probe.py 域名
```

例如：

```bash
python3 tools/ip_probe.py duckduckgo.com
```

输出示例：

```text
duckduckgo.com: 40.114.177.156

=== 手动 IP（可直接粘贴到 hakimi） ===
# 由 hakimi IP 探测生成
duckduckgo.com 40.114.177.156
```

把 `=== 手动 IP ===` 下面的内容复制到桌面端「手动 IP」输入框即可。

## 一次探测多个域名

```bash
python3 tools/ip_probe.py duckduckgo.com html.duckduckgo.com lite.duckduckgo.com
```

## 找谷歌系 IP

直接输入域名：

```bash
python3 tools/ip_probe.py www.google.com www.google.com.hk accounts.google.com
```

如果已经知道某个 IP 想验证，加入 `--manual-ip`：

```bash
python3 tools/ip_probe.py www.google.com \
  --manual-ip 113.108.239.225 \
  --manual-ip 58.63.233.101
```

如果要指定 Google 系外层 SNI：

```bash
python3 tools/ip_probe.py www.google.com --sni g.cn
```

## 找 Cloudflare 系 IP

例如 X、AO3、Hugging Face、E-Hentai 这类站点，可以指定：

```bash
python3 tools/ip_probe.py x.com --sni cloudflare-ech.com
```

不指定也可以，脚本默认会自动尝试：

```text
真实域名
ECH own
ECH shared
SNI 回退
```

## 手动 IP

```bash
python3 tools/ip_probe.py 域名 --manual-ip 1.2.3.4
```

可重复使用：

```bash
python3 tools/ip_probe.py 域名 \
  --manual-ip 1.2.3.4 \
  --manual-ip 5.6.7.8
```

## 内置 DoH

脚本内置 4 个 DoH：

```text
Piku Relay       https://pic-relay.cyou/dns-query
CleanBrowsing    https://doh.cleanbrowsing.org/doh/security-filter/
Applied Privacy  https://doh.applied-privacy.net/query
DeCloudUs        https://dns.decloudus.com/dns-query
```

这些和 `gitee-catalog/doh.json` 保持一致。

如果不想用 DoH，只测手动或已有 IP：

```bash
python3 tools/ip_probe.py 域名 --no-doh
```

## 常用参数

```bash
--rounds N       每个 IP 探测几轮，默认 3
--timeout N      连接超时秒数，默认 2
--doh-timeout N  DoH 超时秒数，默认 8
--workers N      并发数，默认 16
--sni SNI        指定 SNI，可重复
--manual-ip IP   手动加入 IP，可重复
--no-doh         不通过 DoH 发现新 IP
--insecure       跳过证书校验
--verbose        打印完整技术报告
--out-dir DIR    写入报告文件，而不是只打印到控制台
```

## 输出到文件

默认只打印到控制台。需要保存文件时：

```bash
python3 tools/ip_probe.py duckduckgo.com --out-dir ./probe-out
```

会生成：

```text
hakimi-ip-probe-report.md
hakimi-ip-probe-suggest.json
hakimi-user-ips.txt
```

## 结果怎么看

控制台默认只显示:

```text
域名: IP
```

如果没有找到候选：

```text
域名: 未找到候选
```

找到的 IP 会同时出现在 `手动 IP` 段落中。

## 重要说明

这个脚本不是常规加速流程的一部分。它主要用于两种情况：

1. DoH 拿不到目标域名的可用地址
2. DoH 虽然返回了地址，但这些地址在当前网络下无法连通

脚本探测的是候选 IP 是否能完成 TCP + TLS 握手，不等于真实页面一定可用。

尤其注意：

- `ECH own` / `ECH shared` 是近似探测，Python 标准库不能完整执行 ECH
- `--insecure` 只适合找候选 IP，不能证明线路可用
- `*.googlevideo.com` 这类节点唯一域名不要写手动 IP，会导致 404 类故障
- 最终请在 hakimi 里用真实线路再验证一次

## 推荐流程

1. 用脚本找到候选 IP
2. 把输出的 `手动 IP` 文本粘贴到 hakimi
3. 在 hakimi 里检测域名
4. 确认线路状态和真实页面都正常
5. 稳定后再考虑是否同步到公共 IP 目录
