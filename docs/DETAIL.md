# 安全闸门（dsh-safety-gate）

## 它解决什么

AI 助手在电脑上执行命令时，一次判断失误就可能删掉用户的对话历史、覆盖配置文件、或者把正在用的软件弄坏。本插件在**工具调用真正执行之前**插入一道闸门：

1. 用规则库判断这次调用是不是危险操作（删文件、杀进程、改注册表、写系统目录/软件安装目录/DSH 自身配置、卸载、格式化……）。
2. 只有命中危险规则的调用才会被送去审查；普通读文件、搜索、写临时文件**没有任何额外延迟**。
3. 审查由**本地 Ollama 模型**完成，提示词里写明它要判断的是「这个 AI 助手准备做的这次操作是否安全」，并要求只输出两行：
   ```
   VERDICT: SAFE
   REASON: 一句话理由
   ```
4. 判定 `UNSAFE` 时返回 `deny`，**这次调用不会执行**，AI 收到拒绝理由。判定 `SAFE` 则正常执行。
5. 同一组（工具名 + 参数）在缓存期内不重复送审，避免同一条命令反复等待。

## 安装

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- insert:
    - id: dsh-safety-gate
      name: dsh-safety-gate
      config:
        enabled: true
        model: qwen3:30b-a3b
        baseURL: http://127.0.0.1:11434
        timeoutMs: 90000
        keepAlive: 30m
        failMode: allow
        cacheSeconds: 600
```

也可以把本目录作为 bundle 安装（`plugin_manager` → `install_bundle`，或 Plugins → 添加插件 → 选择本地目录）。

依赖：本机有 Ollama 服务，并且已经 `ollama pull` 了配置里指定的模型。

## 配置项

| 字段 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `model` | `qwen3:30b-a3b` | 审查用的本地模型名 |
| `baseURL` | `http://127.0.0.1:11434` | Ollama 服务地址 |
| `timeoutMs` | `90000` | 单次审查超时；首次加载大模型会比较久 |
| `keepAlive` | `30m` | 让 Ollama 把模型留在显存/内存里的时间 |
| `failMode` | `allow` | 模型不可用/超时/输出无法解析时的行为：`allow` 放行，`deny` 拒绝 |
| `cacheSeconds` | `600` | 相同调用的审查结果缓存时间，`0` 关闭缓存 |
| `maxArgumentChars` | `1500` | 送给模型审阅的参数截断长度 |
| `skipTools` | 内置只读工具列表 | 永不审查的工具名（前缀匹配） |
| `commandPatterns` | 内置 20+ 条 | 命令类危险正则：`{ id, re, why }` |
| `protectedPaths` | 内置 9 条 | 写操作命中即送审的路径正则：`{ id, re, why }` |

`commandPatterns` / `protectedPaths` 里的 `re` 在 YAML 里不能直接写正则字面量。需要自定义时，把这一层留空（用默认值），或在插件配置文件里通过 `!!js` 表达式构造 `RegExp`。最省事的自定义方式：直接改 `index.js` 里的 `DEFAULT_COMMAND_PATTERNS` / `DEFAULT_PROTECTED_PATHS` 并把 `config` 里对应字段删掉。

## fail-open 还是 fail-closed

默认 **fail-open**（放行）。理由：

- 本地模型可能因为显存不足、Ollama 没启动、模型被删而不可用。fail-closed 会让**所有**危险操作连带正常的修复动作一起被拒，用户反而无法自救。
- 闸门的价值在于「多一道人工判断」，而不是「保证绝对安全」。真正可靠的防线是操作前备份。

需要更严格的场合（例如给不熟悉电脑的家人用），把 `failMode` 设为 `deny`。

## 局限

- **只看得到参数文本**，看不到命令的真实运行结果；一条被拆成多步的破坏性操作可能每一步看起来都无害。
- 正则是启发式的，会漏（例如自己写的 PowerShell 脚本里删文件）也会误报。
- 模型判断本身不保证正确；它是一道减速带，不是形式化验证。
- 审查期间命令**还没执行**，所以 `ask` 决策不会被用来弹窗（本插件只返回 allow / deny / cancel）。

## 卸载

从 `cordis.patch.yml` 删除对应 `insert` 条目并刷新即可；插件监听器随 Context 释放自动移除。
