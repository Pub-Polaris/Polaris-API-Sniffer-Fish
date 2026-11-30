# Polaris-API-Sniffer-Fish

让大肥鱼能够嗅探本地在监听并存在服务的 llama.cpp api。（目前仅 Unsloth）

---

一个 DSH 宿主插件：注册工具 `polaris_api_sniffer`，问一句就知道本地模型服务在不在、挂了哪个模型、模型库里哪些支持多模态或草案加速。

## 它回答什么

| action | 返回 |
|---|---|
| `status` | `verdict`（`ready` / `down` / `busy` / `foreign`）、端口、pid、已加载模型、外部占用证据 |
| `catalog` | 每个模型快照的 `quant`、`multimodal` / `modalKinds`、`speculative`、`mtpInName`、`sizeGB` |
| `load` / `unload` / `ensure` | 走 Studio 的 `/api/inference/load|unload` 装卸模型 |

## 四态

| verdict | 含义 | 建议 |
|---|---|---|
| `ready` | API 可达且有模型 | 可用本地模型 |
| `down` | API 不可达 | 降级为主 agent，不自动拉起服务 |
| `busy` | 正在加载 | 等或降级 |
| `foreign` | 有别的进程/端口在占模型 | **降级为主 agent，并询问用户是否卸载** |

## 安装

本地目录安装（开发）：

```
plugin_manager install_bundle -> C:\Users\<you>\.dsh\plugins\<this repo>
```

或把它当作 bundle 包放进 profile。

## 判定依据

- 端口：从 `~/.unsloth/studio/studio-<port>-<pid>.pid` 读；读不到退回 8888，并在 `notes` 里标注 assumed。
- 能力：只看 `snapshots/<rev>/` 里的**文件名**——
  - 量化：主权重名里的 `Q4_K_M` / `UD-Q4_K_XL` / `Q6_K` / `Q8_0` / `F16` 等
  - 多模态：`mmproj-*.gguf` → `vision`；`video_preprocessor_config.json` → `video`
  - 草案加速：`mtp-*` / `dflash-*` / `*-draft.gguf`
  - 仓库名带 MTP 但快照里没有草案头时，`speculative=false`、`mtpInName=true`

## 不做的事

- 不结束任何进程（`foreign` 只报告）
- 不下载、不删除、不修改模型库
- 不擅自卸载用户已加载的模型

## 许可

MIT，见 [LICENSE](LICENSE)。
