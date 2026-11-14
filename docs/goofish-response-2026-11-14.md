# 闲鱼推荐响应大小修复（2026-11-14）

用户确认后，仅将两份订阅的同一条 `item.recommend.list` HTTPS jq 规则迁移到本仓库响应脚本；URL 正则完全不变。脚本保留清空整个 `data.cardList` 的既有行为，不是只删除已识别的广告。

- `requires-body=true, max-size=2097152`：有限 2 MiB 上限，避免原 jq 1 MiB 限制；超过 2 MiB 仍可能由 Surge 跳过处理。
- JSON 解析失败、缺少或非对象 `data` 时原样放行；不输出响应内容日志。正常数据仅修改 `data.cardList`。
- 未新增 HTTPS 解密主机、HTTP 引擎范围、请求域名、跳转或路由。
- 精确旧规则缺失、漂移、重复或者脚本冲突会阻断构建；原有上游、范围排除、发布和安全门禁保留。
- Node 合成测试覆盖超过原 1 MiB 上限的响应与异常场景；不是 Surge / 闲鱼实机验证。

## 独立 Local Device Loopback

另按用户给出的设置保存 `modules/local-device-loopback.sgmodule`，不合入去广告订阅。它启用后将改变虚拟接口与 `10.7.0.1/32` 路由，并将该地址反射回本机。仓库发布不等于已在设备启用，注释中的网络连续性效果尚未实机验证。

语法核对：[General 官方说明](https://manual.nssurge.com/profile/general.html)、[IP Rewrite 官方说明](https://manual.nssurge.com/features/ip-rewrite.html)。注意原注释所称“强制”与 `auto` 的官方语义不同：`auto` 仅在本地网络支持有效 IPv6 时提供 IPv6 地址，并不保证关闭蜂窝后的隧道连续性。保留用户的 `auto` 值，仅纠正误导注释，没有擅自改为其他网络设置。

## 上游更新的安全范围保留

本次同时审查了上游更新。fmz 源只改了主机列表并删除两条规则，没有新增响应脚本或依赖新主机的规则。通过绑定输入和输出行 SHA-256 的精确排除策略删除上游新增主机，再应用既有顺序和四项已批准主机补齐，最终两份订阅的 MITM 与 General 与修复前逐字相同。24 项未经确认的额外解密匹配未启用。

新过滤器只能删除明确列出的主机，不能增加主机；输入、输出、缺失、重复或未来漂移均阻断。原有自动迁移与发布差异门禁未修改。最终有效规则差异仅移除上游删除的错误 `hostname - reject` URL Rewrite 一条；另一条 WiFi Map Local 已在现有策略中被处理。全部原排除规则、参数修复、闲鱼 2 MiB 修复保留。
