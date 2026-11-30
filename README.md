# Shadowrocket 的 MetaCubeX 规则

本仓库把同一个 MetaCubeX `release` 提交中的 GeoSite 和 GeoIP 转成 Shadowrocket 规则。Clash 继续直接使用 MetaCubeX 发布的 `geosite.dat` 和 `geoip.dat`。 [MetaCubeX 规则数据](https://github.com/MetaCubeX/meta-rules-dat)

## 本地修改与验证

- `categories.txt` 列出要转换的 GeoSite 分类，保留 `@cn` 等属性过滤。
- `overrides.json` 按分类调整 Shadowrocket 的规则集。把 `["DOMAIN", "example.test"]` 等规则放入该分类的 `add` 或 `remove` 数组。
- `local/routing.list` 可从 Clash YAML 提取，保留手写规则、策略和优先级，供生成 Shadowrocket 候选配置。`local/` 已加入 Git 忽略规则。

在项目目录运行以下命令。Python 3.11 及以上版本可生成规则，渲染本地配置需要 PyYAML。测试使用 Node.js。

```powershell
python -m pip install PyYAML
python -m unittest discover -s tests
python sync_rules.py --require-complete --output preview
python routing.py capture --clash "$env:USERPROFILE\Desktop\cv\gemini_clash_20261129.yaml"
python routing.py render --clash "$env:USERPROFILE\Desktop\cv\gemini_clash_20261129.yaml" --shadowrocket "$env:USERPROFILE\Desktop\cv\gemini_shadowrocket_20261130.conf" --base-url 'http://127.0.0.1:8765'
```

`capture` 在创建规则底稿时运行。`render` 将 Shadowrocket 候选配置和规则迁移清单写入 `local/candidate/`，需要模板包含对应的策略组。用 `python -m http.server 8765 --bind 127.0.0.1 --directory preview` 核对本地预览。已列在 `inline-regex.json` 的 Trae 和 ChatGPT 正则引用发布的脚本。新增私人正则时，生成的 `scripts/` 文件随候选配置导入。

## 输出与兼容范围

| 路径 | 用途 |
| --- | --- |
| `shadowrocket/domainset/<tag>.txt` | 每个分类的纯 `DOMAIN-SET`，包含精确域名和以点开头的域名后缀 |
| `shadowrocket/*.list` | 对应分类的 Shadowrocket `RULE-SET`，包含域名关键词及转换出的通配规则 |
| `shadowrocket/regex/*.js` | 保留无法简洁改写为普通域名或通配符的原始表达式，用 `SCRIPT` 接在同分类的 `RULE-SET` 后 |
| `shadowrocket/inline/*.js` | 本仓库显式发布的手写正则脚本，引用按配置原顺序放置 |
| `shadowrocket/geoip/*.list` | 从同一份 GeoIP 提取 CN、PRIVATE、Telegram，按 Clash 对应规则保留 `no-resolve` |
| `shadowrocket/cn-domainset.txt` | 已有配置继续使用的 CN 链接 |
| `manifest.json` | 上游提交、两份输入和生成文件的 SHA-256、各分类条目数与正则转换状态 |

纯 `DOMAIN-SET` 也包含能展开成普通域名的正则转换结果。关键词、通配符和需要脚本的正则留在 `RULE-SET` 及配套 `SCRIPT` 中。转换针对标准 ASCII 或 Punycode 主机名。通配符和脚本的匹配行为需在目标版本验收。 [Shadowrocket 发行记录](https://apps.apple.com/us/app/shadowrocket/id932747118)

iOS 候选按源文件的顺序保留可移植规则，省略桌面进程匹配和 Clash 的 `INNER` 下载规则。它将 `Apple Intelligence` 映射至 `Apple_Intelligence`，用 `Clash_PROXY` 对应 Clash 的 `PROXY` 规则出口。

## GitHub Actions

工作流默认每天 UTC+8 13:17 和 19:17 执行，也可手动触发。它锁定上游提交后下载两份 GeoData，校验规则，再用仓库的 `GITHUB_TOKEN` 推送 `rules/`。遇到当前转换器无法表达的新正则，或需要增加 `script-categories.txt` 的新分类，会停在推送前，继续提供最近一次通过校验的产物。

Shadowrocket 发布地址的前缀为 `https://fastly.jsdelivr.net/gh/fenglin0109/shadowrocket-metacubex-rules@main/rules`。校验某次发布时，用该次 GitHub 提交 SHA 替换 `@main`，并使用同一提交里的 `manifest.json` 对照文件哈希，避免不同 URL 的缓存更新时间影响核对。

规则数据随附 GPL‑3.0 许可。 [上游许可](https://github.com/MetaCubeX/meta-rules-dat/blob/master/LICENSE)
