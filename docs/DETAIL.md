# API 嗅探兽

## 它做什么

一个工具：`polaris_api_sniffer`。

- `status` —— Unsloth Studio 的模型 API 在不在、端口、已加载哪个模型、是否正在加载，以及有没有**非本 API** 的进程/端口占着模型。
- `catalog` —— 扫 `F:\UnslothModel\hub`，按每个快照目录里的**文件名**判断：量化方式、是否多模态（`mmproj-*`）、是否有草案加速头（`mtp-*` / `*-draft`）。
- `load` / `unload` / `ensure` —— 通过 Studio 的 `/api/inference/load|unload` 装卸模型。

## 判定

| verdict | 含义 | 建议 |
|---|---|---|
| `ready` | API 可达，有模型 | 可用本地模型 |
| `down` | API 不可达 | 降级为主 agent，不自动拉起 Studio |
| `busy` | 正在加载 | 等或降级 |
| `foreign` | 有别的进程/端口在占模型 | **降级为主 agent，并询问用户是否卸载** |

## 限制

- 端口从 `~\.unsloth\studio\studio-<port>-<pid>.pid` 读，读不到就退回 8888 并在 `notes` 里标注。
- 只报告外部占用，**绝不结束进程**。
- 模型库只读：不下载、不删除、不修改。
- 能力判断只依据文件名；仓库名带 MTP 但快照里没有 `mtp-*` 文件时，判为不支持。
