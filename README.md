# Cloudflare 优选 DNS for Surge

一个轻量、无需独立 DNS 服务的 Surge Module。通过两张表动态优化 Cloudflare CDN 的域名解析，仅改变确认匹配的地址结果；其他域名继续使用 Surge 原来的 DNS。

## 安装（推荐：远程 Module）

公开仓库可通过一个 Module URL 安装，Surge 自动获取并缓存固定版本的 JS，无需手动下载脚本。

- [远程 DNS-only（推荐）](https://raw.githubusercontent.com/wh0isroot/cf-preferred-dns/main/cf-preferred-dns-only.remote.sgmodule)：默认 scope 为保留示例域名 `example.invalid`，请将其设置为一个实际的公开测试域名。不新增 Split DNS 映射或 DIRECT 规则。
- [远程 DNS + DIRECT（进阶）](https://raw.githubusercontent.com/wh0isroot/cf-preferred-dns/main/cf-preferred-dns.remote.sgmodule)：仅在确认域名改写的请求上应用 DIRECT，但 `requires-resolve` 可触发提前解析；先在复制的 Profile 中验证。

默认使用 Cloudflare JSON DoH 和下面的社区动态优选 IP 订阅；可自定义 `upstream` 和 `preferred_url`，将 `preferred_url` 设为 `-` 可关闭订阅。不要同时安装两个版本。即使没有优选池，通配 Host 仍可能遮挡原有 Host 项；不要未经验证就将 scope 设为 `*`。现有 Split DNS 配置不应被直接替换。

### 两张 IP 表

- 识别表：[Cloudflare 官方 CIDR API](https://api.cloudflare.com/client/v4/ips)，脚本已内置自动更新；[Git 镜像](https://github.com/femueller/cloud-ip-ranges)仅供参考。
- 优选表：[best-cf-ips](https://github.com/LancelotRar/best-cf-ips)，默认订阅 [GitHub Raw Top50](https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt)。结果来自他人测速，不保证适合所有网络；仅 IPv4 候选不加速 IPv6。

## 安装（本地 Module）

将根目录的 `cf-preferred-dns.js` 放到 Surge **当前 Profile 所在目录**，再将下列二选一的 `.sgmodule` 放到同一目录并在 Surge 中启用。脚本相对路径以 Profile 目录为准，无需联网下载脚本，适合离线使用。

- [cf-preferred-dns.sgmodule](./cf-preferred-dns.sgmodule)：DNS + DIRECT，匹配本次已确认替换的 HTTP(S) 请求。
- [cf-preferred-dns-only.sgmodule](./cf-preferred-dns-only.sgmodule)：仅 DNS，原分流策略不变。适合已配置 CDN DIRECT 规则或不希望模块强制提前解析的用户。

不要同时启用两个模块。将优选订阅与静态池均关闭时不改写解析结果。**建议先把 scope 设置为 `*.example.com` 小范围测试，确认不会覆盖已有 Host 映射后再考虑 `*`。**

|参数|作用|
|---|---|
|scope|Surge Host 模式，`*` 为全域，`*.example.com` 为指定子域|
|upstream|HTTPS JSON DoH 端点（支持 name/type，默认 `https://cloudflare-dns.com/dns-query`；也支持 AliDNS、Google 的兼容 JSON 响应）|
|preferred_url|优选 IP 订阅，HTTPS；默认 `https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top50.txt`；`-` 为关闭；纯文本逐行或逗号分隔或 JSON 字符串数组 / `{"ips":[...]}`|
|latency_test|默认 true，在本机测速面板与每天凌晨 4 点刷新时进行候选测速；false 保留订阅排序。|
|preferred_ips|静态 IP 池，分号分隔；`-` 为关闭，优选订阅不可用时使用明确配置的静态池|
|exclude|排除域名后缀，以分号分隔；不进行探测或改写|
|bypass_host|仅本地版定义：明确保留的 Split DNS 模式，默认 `*.ts.net`；按原 Profile 修改|
|bypass_dns|仅本地版定义：其原 DNS 服务器，默认 `syslib`；按现有 Profile 调整|

订阅接受纯 IPv4/IPv6、`IP:443`、`[IPv6]:443`、每行 `#备注`（默认 Top50 的格式如 `172.64.144.64:443#SG 🇸🇬`，地区代码只在测速面板显示，不参与 DNS 决策）。不接受其他端口、第三方代理 IP、域名或任意脚本内容。模块只对订阅提供的、通过官方网段验证的最多 50 个候选进行测速，不扫描 IP 网段。只选择属于 Cloudflare 官方公共 CDN 段的有效 IP，每个地址族最多取 3 个。

## Surge 本机测速（类似节点延迟列表）

启用 Module 后，在 iOS 的策略选择页 / Mac 的 Panels 菜单找到 **Cloudflare 443 延迟**。点击刷新，面板显示本机最快 10 个候选、订阅地区（如 SG、JP）、毫秒延迟与全部候选的可达数量。每天凌晨 4 点自动测速，界面自动刷新时只在缓存过期、网络或池变化后复测；iOS 休眠时可能错过定时。因此不需要为每个候选建立代理节点，也不会在 DNS 热路径做 50 次请求。

- 测速用 Surge 的 `$httpClient.head`，DIRECT、禁重定向、无 Cookie、固定公共 Host，向已验证的候选 IP 的 **443 端口发送 HTTP HEAD**。仅将 Cloudflare 的 `400` 与 `Server: cloudflare` 响应视为成功，测量请求响应耗时（包含连接）。这是轻量端口可达性/延迟测试，不等于真实 TLS、下载带宽、节点或目标域名的成功率。
- 最多 50 个候选，并发 6，每项 2 秒超时；结果按网络和池缓存 24 小时。网络或 IP 列表变化、缓存失效时恢复订阅排序，直到新的测速完成。若已有有效测试结果，DNS 只选择同地址族最快的 3 个已测成功 IP；该地址族全失败时保留原 DNS 地址。
- 不开启惊群式 DNS 测速；不更改系统代理策略、TLS SNI、Host 或证书校验。设置 `latency_test:false` 可禁用本机测速（不禁用优选源）。

相关 Surge 官方说明：[脚本 API](https://manual.nssurge.com/scripting/api.html)、[信息面板](https://manual.nssurge.com/tools/panel.html)、[定时脚本](https://manual.nssurge.com/scripting/cron.html)。

## 原理

1. 使用配置的 DoH 取得 A/AAAA 及 CNAME 解析信息；验证 DNS 响应对应所请求域名。
2. Cloudflare CDN 地址表来自 [官方 IP API](https://api.cloudflare.com/client/v4/ips)，缓存最长 24 小时，获取失败暂用仓库内官方快照（2026-12-24）。动态优选 IP 表缓存最长 24 小时；由面板或每日任务在缓存过期时刷新，DNS 热路径只读缓存。网段 API 获取失败使用官方快照（5 分钟后面板或下一次后台任务可重试）；不影响优选池的独立缓存期限。
3. 所有原始有效地址均在官方 CDN 范围内才尝试替换；混合地址、查询失败、空地址、优选池失效均调用 `$done({})` 回到 Surge 正常 DNS。仅替换已有同地址族地址；无同族优选地址则保留原结果。
4. 测速结果的缓存完全独立于订阅；只有对应同一网络及同一候选表的未过期记录才参与 DNS 排序。改写 TTL 不超过 60 秒及原始 CNAME/地址 TTL 和优选池的剩余时间。
5. DIRECT 版仅在请求端口为 80/443、域名与没过期的改写标记一致，实际 DNS 地址均匹配标记时命中。没有标记或结果不一致时继续原规则。

不改写域名、TLS SNI、证书校验或 HTTP Host，不开启 MITM，不干预现有代理服务器配置。不处理字面 IP、MX/TXT 等其他 DNS 查询。

## 重要限制 / 验收

- 当前默认模块为快速回退模式：订阅冷启动或过期时直接回到 Surge DNS，请先打开测速面板手动刷新，或等待后台更新。检测 DoH 每次最多 1 秒，网络失败后 30 秒内所有域名直接回落原生 DNS，网络变化自动恢复检测；并发检测使用短时租约减少重复等待。不在 DNS 热路径下载 IP 列表。
- 采用 DNS Script 是根据官方 API 可执行的设计，并不意味着所有外部网站的 CF 特殊地址可互换。Cloudflare Anycast、Dedicated IP、特殊 CDN/Cloudflare One 服务可能不接受替换；请保留除外名单，遇证书或连接错误立即回退正常 DNS，**不要关闭 TLS 校验**。
- 模块新增的 Host 和 Rule 位于原配置之前。全局 scope=* 可能遮挡原有 Host 特殊映射；必须把原本 Split DNS (Headscale、自有内网域名、其他非通用 resolver) 的映射在模块通配项之前明确保留。已有复杂 Host 配置建议先使用限定 scope，或选择 DNS-only 并手工将 DNS Script 映射附加到原 Host 列表末尾。
- 非 CF 域名仍然会经过一次用于判断的 JSON DoH 查询（因此该受信上游能够看到待判断的域名），然后回落到原本 Surge DNS，**不是零额外 DNS 查询**。如果你希望避免对敏感域名执行探测，加入 exclude 或明确的原 Host mapping。应用自身绕过 Surge 的 DNS 不受此模块影响。
- DIRECT 版中 requires-resolve 可能让原来由代理端解析的域名提前进行本地 DNS；如影响现有 proxy-only/内网规则，使用 DNS-only 版并把需要的 DIRECT 分流放在原有例外之后。模块不可证明保持任意 profile 的所有 Host/Rule 优先级，真实配置须独立验收。
- 订阅失效而且无有效静态池时保持原解析，不使用已经过期的优选列表；禁用模块即可停止改写。
- 已运行无外网依赖的 JS fixture 回归，已用公开 Top50 中两个 IP 实际核验 HTTP:443 的 400 Cloudflare 响应；真实 Surge 客户端面板、网站 TLS 与分流仍需实机验证。建议在 Surge 中核对非 CF 域、自己的测试域和 Cloudflare HTTPS 网站（证书有效），再启用全域。关闭模块即可回退，必要时清理 Surge DNS 缓存。

## 测试

```sh
node --test tests/dns.test.mjs
```

使用 mock Surge `$httpClient`、`$persistentStore` 与 `$done` 运行实际脚本。覆盖 IPv4/IPv6、非 CF、混合、CNAME/TTL、查询失败、缓存刷新、内网排除、空配置、静态回退、直连标记、过期、Top50 格式、面板排序、失败回退、跨网络和测速上限。无 npm 依赖。

官方资料：[DNS Script](https://manual.nssurge.com/scripting/dns.html)、[Module](https://manual.nssurge.com/profile/module.html)、[Rule Script](https://manual.nssurge.com/scripting/rule.html)、[Cloudflare IP addresses](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/)。
