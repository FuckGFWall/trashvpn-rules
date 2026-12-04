# TrashVPN Rules

供 Windows、Android、iOS 客户端共用的 Mihomo 分流规则。此仓库只生成和发布规则，不包含 VPN 节点，也不修改任何客户端。

## 下载

- [客户端清单 `manifest.json`](https://raw.githubusercontent.com/FuckGFWall/trashvpn-rules/rules/manifest.json)
- Mihomo 示例片段：[中国大陆 `cn`](https://raw.githubusercontent.com/FuckGFWall/trashvpn-rules/rules/profiles/cn.yaml) · [伊朗 `ir`](https://raw.githubusercontent.com/FuckGFWall/trashvpn-rules/rules/profiles/ir.yaml) · [俄罗斯 `ru`](https://raw.githubusercontent.com/FuckGFWall/trashvpn-rules/rules/profiles/ru.yaml)
- [发布分支](https://github.com/FuckGFWall/trashvpn-rules/tree/rules) · [生成记录](https://github.com/FuckGFWall/trashvpn-rules/actions/workflows/rules.yml)

每个国家有独立的 `local-domain.mrs` 和 `local-ip.mrs`；后者同时包含 IPv4 和 IPv6。域名、IP 文件的 `behavior` 分别是 `domain`、`ipcidr`，均为 Mihomo 的 [`format: mrs`](https://wiki.metacubex.one/en/config/rule-providers/)。另有三个共用表：VPN 服务例外、本地网络域名、本地网络 IP。

## 模式与匹配顺序

**分流**（`mode: rule`，从上到下）：

1. 明确列出的国际服务走 VPN（例如 YouTube、Telegram；优先于国家后缀/IP）。
2. 本地网络名称和私有、环回、链路本地 IP 直连。
3. 只加载用户所选国家的表：本地域名和已有目的 IP 直连。
4. 其余流量走 VPN（`MATCH,VPN`），不会因未匹配而直连。

本地网络 IP 和国家 IP 规则均使用 `no-resolve`：不会为了匹配 IP 把未知域名额外解析一次；只有当前连接已有目的 IP 时才能命中这些 IP 规则。标签按目标域名或 IP 分类，不代表服务实际托管位置、可用性或完整的封锁清单。中国大陆域名使用社区地理分类和顶级域，加上少量常用服务补充。VPN 服务例外不是封锁数据库；仅有 IP 的流量通常无法识别其服务。

**全局**：客户端仍可用 `mode: rule`，但仅生成 `rules: ["MATCH,VPN"]`，不加载国家规则、不添加 LAN 直连。这只作用于进入 Mihomo 的应用流量；由客户端管理建立 VPN 所需的控制流量及操作系统侧的排除。

## 客户端接入约定（schema 1）

1. 设置页保存枚举 `cn` / `ir` / `ru`，首页独立保存全局或分流。国家是用户手选，不需要定位权限或按 VPN 出口 IP 推断。切换国家时不回退到上一个国家的规则。
2. 读取清单的 `schema_version`、`revision` 和 `countries[code].providers`。每国只需下载这个列表中的五个文件；路径相对于清单 URL，`providers[path]` 提供 `behavior`、`format`、`bytes`、`sha256`。对路径、类型、长度和哈希做校验，不执行清单或远程 YAML 中的任意配置。可用 `revision` 跳过已缓存的整套规则。
3. 下载到同卷临时目录，整组通过校验后再切换一整套 `revision`。优先以 Mihomo 的 `type: file` 加载已验证文件，路径保持在内核 HomeDir 内。把样例中的 `VPN` 换成客户端实际使用的隧道出站或组名；不能把 `DIRECT` 作为该组的故障回退。iOS/Android/Windows 都应按自身内核版本验证。
4. 如果 GitHub 不可达、文件哈希不符、内核加载失败或清单格式不支持：保留**同国**的上个可用版本；没有缓存时明确提示，并使用全局 VPN（不要静默降级为直连）。建议随应用内置三国已验证的初始快照；也可在 VPN 已连接后后台拉取，或经自有 HTTPS 镜像提供同一目录结构。`rules` 分支指针更新是原子的，但多次 HTTP 请求可能命中不同缓存；遇到不同版本的文件应重取清单并重试，不能混用。需要固定快照时，可把下载 URL 的 `rules` 替换为该分支的完整 Git 提交 SHA。
5. 仓库只决定路由。TUN、DNS（包括 Fake-IP、IPv6、直连及 VPN 解析）、缓存位置、配置切换和失败提示仍由客户端实现。尤其不要把系统当前 DNS 设置直接等同于 VPN 的 DNS 策略。

示例 YAML 是给人审阅/试用的配置**片段**，可合并到已有 Mihomo 配置；它使用内核 HTTP provider 直接更新，不负责上述整组校验。实现客户端更新器时以清单和上述匹配顺序为准。

## 更新与验证

[GitHub Actions](.github/workflows/rules.yml) 每天 UTC 03:23（北京时间 11:23）构建，也在 `main` 推送时触发，或从 Actions 页面手动触发。每次解析一次上游提交，所有地理数据从该提交下载。经语法、关键域名、双栈、条目量、MRS 往返和真实 Mihomo 路由测试后，才向 `rules` 分支推送。不更改源分支；内容未变不发布；上游出错或规则异常缩水时保留上一版。GitHub 可能延迟定时任务；公开仓库长期无活动时，[GitHub 也可能禁用定时任务](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)。

本地构建需 Python 3.10+ 和 Mihomo（CI 固定为 `v1.19.34`）：

```sh
python -m unittest discover -s tests -v
python scripts/build_rules.py --mihomo /path/to/mihomo --output dist/run-1
python tests/smoke_mihomo.py --mihomo /path/to/mihomo --output dist/run-1
```

Windows 将 `/path/to/mihomo` 换成 `mihomo.exe` 的实际路径。输出目录须为空或不存在。可附加 `--upstream-commit <40 位 SHA>` 复现特定上游快照；可用 `--previous <manifest.json>` 比较上个版本的数据量。Wi-Fi、运营商、各国网络和客户端真机行为不由这组回环测试验证。

来源与许可证见 [NOTICE.md](NOTICE.md)。
