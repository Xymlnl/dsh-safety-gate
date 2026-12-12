# dsh-safety-gate

给 [DeepSeek Harness](https://github.com/deepseek-ai) 的一个安全插件：**AI 执行危险操作前，先让模型审查一次**，判定 UNSAFE 就拒绝执行。

起因很朴素：AI 助手在电脑上干活，一次判断失误就可能删掉用户的对话历史、覆盖配置、或者把正在用的软件弄坏。这个插件给每个危险动作加一道减速带。

## 三档审查者

| 档位 | 用什么模型 | 花费 | 适用场景 |
|---|---|---|---|
| `local` | 本地 Ollama（如 `qwen3:30b-a3b`） | **免费**、离线 | 完全不想联网 / 没有 API 额度 |
| `cloud` | DSH 配置的云端模型（如 `deepseek-account/deepseek-flash`） | 按量计费 | 本地机器弱，要求判断更准 |
| `hybrid`（默认） | **本地先审，需要时云端复核** | 大部分免费，偶尔花一点 | 性价比最优 |

`hybrid` 的升级条件（`escalateOn`，可配置）：

- `local-unavailable` —— 本地模型没开 / 显存不够 / 超时
- `local-unparsed` —— 本地模型输出不成格式（小模型常见）
- `local-unsafe` —— 本地说 UNSAFE 时让云端复核，避免本地误杀正常操作
- `critical-rule` —— 命中极危规则（删数据 / 杀进程 / 格式化 / 改系统目录）时再找云端确认

**云端结论优先**：本地和云端不一致时，以云端为准。

## 工作方式

```
AI 工具调用
    │
    ▼
tools/pre-execute  ← 本插件监听
    │
    ├─ 不命中规则 ──────────────────────► 直接执行（零延迟）
    │
    └─ 命中危险规则
           │
           ▼
    reviewer=local   → 本地 Ollama 判定
    reviewer=cloud   → 云端模型判定
    reviewer=hybrid  → 本地先判，命中升级条件再问云端
           │
           ├─ SAFE ─────────────────────► 执行
           │
           └─ UNSAFE ───────────────────► 拒绝 + 理由
```

命中的规则会写进提示词，模型只需要回答两行：

```
VERDICT: UNSAFE
REASON: 该命令会删除用户目录下的会话记录，AI 无权销毁历史对话
```

## 覆盖的危险类别

- 删除文件/目录（`Remove-Item`、`del /f`、`rm -r`、`rd /s`、`Clear-Content`）
- 终止进程/服务（`taskkill`、`Stop-Process`、`kill -9`、`sc delete`、`net stop`）
- 注册表（`reg add/delete`、`Set-ItemProperty HKLM`、`HKLM:`）
- 系统与启动（`bcdedit`、`netsh`、`schtasks /delete`、`shutdown`）
- 磁盘（`format`、`diskpart`、`Format-Volume`、`Clear-Disk`）
- 权限（`icacls`、`takeown`）
- 卸载软件（`msiexec /x`、`winget uninstall`）
- 写受保护路径（`C:\Windows`、`Program Files`、DSH 安装目录、`~/.dsh`、Ollama 目录、`AppData`、磁盘根目录）
- 下载后直接执行（`irm ... | iex`）

每条规则带 `critical` 标记，`hybrid` 档据此决定要不要找云端复核。

## 安装

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- insert:
    - id: dsh-safety-gate
      name: dsh-safety-gate
      config:
        reviewer: hybrid
        local:
          model: qwen3:30b-a3b
          baseURL: http://127.0.0.1:11434
          timeoutMs: 90000
        cloud:
          provider: deepseek-account
          model: deepseek-flash
          timeoutMs: 60000
        failMode: allow
```

或在 DSH 里用 **插件 → 添加插件 → 本地目录** 选择本仓库。

- `local` 档：需要本机跑着 Ollama，并 `ollama pull` 了对应模型。
- `cloud` / `hybrid` 档：需要 DSH 里已经配置好对应 provider（`cloud.provider` 必须和 DSH 的 provider 路由名一致，可以用 `deepseek-account` 这类已登录的路由）。

## 特性

- **只拦危险的**：普通读写、搜索、查日志完全不受影响。
- **缓存**：同一组（工具名 + 参数）在 `cacheSeconds` 内不重复送审。
- **fail-open 默认**：模型全挂着的时候不会把人锁死。
- **复用 DSH 的模型配置**：云端档通过 `ctx.llm` 走你已经在 DSH 里配好的 provider/密钥，插件不自己存密钥。

## 已知局限

- 只看参数文本，看不到运行结果；拆成多步的破坏性操作每一单步可能都像无害的。
- 正则启发式：会漏（自己写的脚本）也会误报。
- 模型判断不是形式化验证，它只是让 AI 多停一拍。
- 这一层管的是「单条命令危不危险」；**管不了「这一串操作到底想干嘛」**——那需要上层的任务编排（总管派任务 + 收回执 + 审查）。

详细配置、缓存语义、卸载方法见 [docs/DETAIL.md](docs/DETAIL.md)。

## License

MIT
