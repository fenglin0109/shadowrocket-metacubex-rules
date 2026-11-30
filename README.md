# Clash 与 Shadowrocket 共用规则

两端的 GeoSite 和 GeoIP 来自同一个 MetaCubeX `release` 提交。把 Clash 的 `rules:` 提取成有序列表后，可从这一个列表生成两端配置。原始配置可继续作为模板，节点和私人设置留在本地。 [MetaCubeX 规则数据](https://github.com/MetaCubeX/meta-rules-dat)

## 本地修改与验证

- `categories.txt` 列出当前 Clash 配置用到的 62 个分类，`@cn` 等属性过滤按原样保留。
- `overrides.json` 按分类同时修改两端的内容。规则格式为 `["DOMAIN", "example.test"]`，可放在分类的 `add` 或 `remove` 数组。
- `local/routing.list` 由当前 Clash YAML 提取，包含手写规则、策略和原始优先级。运营商、支付白名单、WebRTC 端口等规则变更在这里改一次，再重建配置。`local/` 已加入 Git 忽略规则。

在项目目录运行以下命令。Python 3.11 及以上版本可生成规则，渲染本地配置需要 PyYAML。测试使用 Node.js。

```powershell
python -m pip install PyYAML
python -m unittest discover -s tests
python sync_rules.py --require-complete --output preview
python routing.py capture --clash "$env:USERPROFILE\Desktop\cv\gemini_clash_20261129.yaml"
python routing.py render --clash "$env:USERPROFILE\Desktop\cv\gemini_clash_20261129.yaml" --shadowrocket "$env:USERPROFILE\Desktop\cv\gemini_shadowrocket_20261130.conf" --base-url 'http://127.0.0.1:8765'
```

`capture` 只在创建规则底稿时运行。`render` 把新配置和规则迁移清单写入 `local/candidate/`。预览 URL 可用 `python -m http.server 8765 --bind 127.0.0.1 --directory preview` 在本机核对。手机使用独立可访问的发布 URL。已列在 `inline-regex.json` 的 Trae 和 ChatGPT 正则将引用发布的脚本。新增私人正则时，生成的 `scripts/` 文件随配置导入 Shadowrocket。

## 输出与兼容范围

| 路径 | 用途 |
| --- | --- |
| `geosite.dat` / `geoip.dat` | 同一个 MetaCubeX 提交的原始二进制 |
| `shared-geosite.dat` | 保留原分类供 Clash 的 DNS 查询，并增加候选配置使用的 `shared-…` 分类。域名规则继续用原生 `GEOSITE` |
| `shadowrocket/*.list` | 对应分类的 Shadowrocket `RULE-SET`，部分规则使用 `DOMAIN-WILDCARD` |
| `shadowrocket/regex/*.js` | 保留无法简洁改写为普通域名或通配符的原始表达式，用 `SCRIPT` 接在同分类的 `RULE-SET` 后 |
| `shadowrocket/inline/*.js` | 本仓库显式发布的手写正则脚本，引用按配置原顺序放置 |
| `shadowrocket/geoip/*.list` | 从同一份 GeoIP 提取 CN、PRIVATE、Telegram，按 Clash 对应规则保留 `no-resolve` |
| `shadowrocket/cn-domainset.txt` | 当前纯域名 CN 集合的紧凑版，供 `DOMAIN-SET` 单独使用 |
| `manifest.json` | 上游提交、生成文件的 SHA-256、每条正则的转换状态 |

当前快照的 168 条 GeoSite 正则包含 139 条普通规则转换、12 条已由同分类后缀覆盖、17 条脚本转换。把大量展开或有数字位数限制的表达式保留为脚本，可以保住原有边界。转换针对标准 ASCII 或 Punycode 主机名。Shadowrocket 2.2.65 起支持 `DOMAIN-WILDCARD`，脚本读到的主机名、规则集内的通配符行为和 iOS 上实际优先级都需在目标版本验收。 [Shadowrocket 发行记录](https://apps.apple.com/us/app/shadowrocket/id932747118)

两端保留相同的可移植规则顺序。iOS 候选省略 Windows/macOS 进程匹配和 Clash 的 `INNER` 入站规则，映射 `Apple Intelligence` 至现有 `Apple_Intelligence`，并添加 `Clash_PROXY` 对应 Clash 的 `PROXY` 规则出口。设备 DNS、嗅探、策略组实际选择的节点和隧道路由受客户端设置影响。

## GitHub Actions

工作流默认每天 UTC+8 13:17 和 19:17 执行，也可手动触发。它锁定上游提交后下载两份 GeoData，校验规则，再用仓库的 `GITHUB_TOKEN` 推送 `rules/`。遇到当前转换器无法表达的新正则，或需要增加 `script-categories.txt` 的新分类，会停在推送前，继续提供最近一次通过校验的产物。

公开规则仓库发布后，建议以 `https://fastly.jsdelivr.net/gh/OWNER/REPO@main/rules` 渲染两端，通过一套 URL 更新。当前 Clash 的内核下载直连规则匹配 `fastly.jsdelivr.net`。两端各按自身刷新周期取数据，验收时把两端 URL 的 `@main` 固定为同一个生成提交 SHA，并用 `manifest.json` 对照版本。规则顺序、手写规则脚本和本地配置更新通过 `routing.py render` 统一重建。

规则数据随附 GPL‑3.0 许可。 [上游许可](https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE)
