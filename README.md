# dsh-safety-gate

给 [DeepSeek Harness](https://github.com/deepseek-ai) 的一个安全插件：**AI 执行危险操作前，先让本地大模型（Ollama）审查一次**，判定 UNSAFE 就拒绝执行。

起因很朴素：AI 助手在电脑上干活，一次判断失误就可能删掉用户的对话历史、覆盖配置、或者把正在用的软件弄坏。这个插件给每个危险动作加一道减速带。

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
     本地 Ollama 模型判定
           │
           ├─ SAFE ─────────────────────► 执行
           │
           └─ UNSAFE ───────────────────► 拒绝 + 理由
```

命中的规则会被写进提示词，模型只需要回答两行：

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

## 特性

- **只拦危险的**：普通读写、搜索、查日志完全不受影响。
- **缓存**：同一组（工具名 + 参数）在 `cacheSeconds` 内不重复送审。
- **可配置**：模型名、超时、fail-open/fail-closed、规则表都能改。
- **fail-open 默认**：本地模型挂着的时候不会把人锁死。

## 安装

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- insert:
    - id: dsh-safety-gate
      name: dsh-safety-gate
      config:
        model: qwen3:30b-a3b
        baseURL: http://127.0.0.1:11434
        timeoutMs: 90000
        failMode: allow
```

或在 DSH 里用 **插件 → 添加插件 → 本地目录** 选择本仓库。

前提：本机跑着 Ollama，并且已 `ollama pull qwen3:30b-a3b`（或改成你已有的模型）。

## 已知局限

- 只看参数文本，看不到运行结果；拆成多步的破坏性操作每一单步可能都像无害的。
- 正则启发式：会漏（自己写的脚本）也会误报。
- 模型判断不是形式化验证，它只是让 AI 多停一拍。

详细配置、缓存语义、卸载方法见 [docs/DETAIL.md](docs/DETAIL.md)。

## License

MIT
