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

不指定也可以，脚本默认会自动尝试（安全的外层名在前，真实域名最后）：

```text
cloudflare-ech.com
g.cn
域名.
<no SNI>
真实域名
```

按顺序试，第一个能完成握手的步骤就是它的结果，再用这条重复采样 `rounds` 次。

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

这些和 `gitee-catalog/doh.json` 保持一致，脚本会自动合并它们的解析结果。

## 自动扩展

DoH 往往只能给出很少的种子地址，所以脚本会做一轮同网段扩展：

```text
DoH 种子 IP + 手动 IP
  ↓
取每个种子的 /24
  ↓
探测该网段内的常见边缘尾号
  ↓
用多 SNI 阶梯逐个握手验证
```

整个过程自动完成，不需要额外参数。候选总数有上限，探测时间通常在十秒级。

一个实际例子：

```bash
python3 tools/ip_probe.py www.google.com --manual-ip 58.63.233.101
```

会以 `58.63.233.101` 为种子扩展整段，输出该网段内可用的 Google 边缘地址。

## 参数

只有四个可选参数：

```bash
--sni SNI        指定 SNI，可重复
--manual-ip IP   手动加入 IP（同时作为扩展种子），可重复
--verbose        打印完整技术报告
--out-dir DIR    写入报告文件，而不是只打印到控制台
```

其余参数（探测轮数、超时、并发、存活阈值）都由脚本内置，不需要调整。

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

脚本先用较短超时快速扫一遍，再对通过握手的地址复测延迟。它证明的是这个 IP 的 TCP + TLS 可达，不等于真实页面一定可用。

尤其注意：

- ECH 相关步骤是近似探测，Python 标准库不能完整执行 ECH
- 伪装 SNI 和 ECH 步骤无法校验证书，只代表外层握手成功
- `*.googlevideo.com` 这类节点唯一域名不要写手动 IP，会导致 404 类故障
- 最终请在 hakimi 里用真实线路再验证一次

## 推荐流程

1. 用脚本找到候选 IP
2. 把输出的 `手动 IP` 文本粘贴到 hakimi
3. 在 hakimi 里检测域名
4. 确认线路状态和真实页面都正常
5. 稳定后再考虑是否同步到公共 IP 目录
