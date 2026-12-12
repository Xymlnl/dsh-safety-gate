# 安全闸门（dsh-safety-gate）

## 它解决什么

AI 助手在电脑上执行命令时，一次判断失误就可能删掉用户的对话历史、覆盖配置文件、或者把正在用的软件弄坏。本插件在**工具调用真正执行之前**插入一道闸门：

1. 用规则库判断这次调用是不是危险操作（删文件、杀进程、改注册表、写系统目录/软件安装目录/DSH 自身配置、卸载、格式化……）。
2. 只有命中危险规则的调用才会被送去审查；普通读文件、搜索、写临时文件**没有任何额外延迟**。
3. 审查由模型完成，要求它只输出两行：
   ```
   VERDICT: SAFE
   REASON: 一句话理由
   ```
4. 判定 `UNSAFE` 时返回 `deny`，**这次调用不会执行**，AI 收到拒绝理由。判定 `SAFE` 则正常执行。
5. 同一组（工具名 + 参数）在缓存期内不重复送审，避免同一条命令反复等待。

## 三档审查者

| 档位 | 调用方式 | 备注 |
|---|---|---|
| `local` | HTTP 直连 Ollama `/api/generate` | 免费、离线；会带 `think:false` 关闭 thinking 以加速 |
| `cloud` | DSH 的 `ctx.llm.stream()` | 复用 DSH 里配好的 provider / 密钥，插件不碰凭据 |
| `hybrid` | 本地先审 → 满足条件时云端复核 | 默认；**云端结论优先** |

### hybrid 的升级条件（`escalateOn`）

| 条件 | 含义 |
|---|---|
| `local-unavailable` | 本地模型不可用 / 超时 / 连接失败 |
| `local-unparsed` | 本地模型输出里没有 `VERDICT:` 行（小模型常见） |
| `local-unsafe` | 本地说 UNSAFE，交给云端复核，避免本地误杀 |
| `critical-rule` | 命中的规则带 `critical: true`（删数据、杀进程、格式化、改系统目录等） |

本地判 SAFE 且不涉极危规则时**不会**调用云端——这是省钱的关键。

## 配置

```yaml
- insert:
    - id: dsh-safety-gate
      name: dsh-safety-gate
      config:
        enabled: true
        reviewer: hybrid        # local | cloud | hybrid
        local:
          model: qwen3:30b-a3b
          baseURL: http://127.0.0.1:11434
          timeoutMs: 90000
          keepAlive: 30m        # 让 Ollama 把模型留在内存里的时间
        cloud:
          provider: deepseek-account   # 必须和 DSH 的 provider 路由名一致
          model: deepseek-flash
          timeoutMs: 60000
        escalateOn:
          - local-unavailable
          - local-unparsed
          - local-unsafe
          - critical-rule
        failMode: allow         # 所有审查者都得不出结论时：allow 放行 / deny 拒绝
        cacheSeconds: 600
        maxArgumentChars: 1500  # 送给模型的参数截断长度
        debug: false            # true 时把每次工具调用写进日志
```

| 字段 | 默认值 | 说明 |
|---|---|---|
| `reviewer` | `hybrid` | 审查档位；非法值回落 hybrid |
| `local.model` | `qwen3:30b-a3b` | 本地审查模型 |
| `local.timeoutMs` | `90000` | 本地单次超时；首次加载大模型较久 |
| `cloud.provider` | `deepseek-account` | DSH provider 路由名 |
| `cloud.model` | `deepseek-flash` | 云端模型名 |
| `cloud.timeoutMs` | `60000` | 云端单次超时 |
| `failMode` | `allow` | 全挂了时的行为 |
| `cacheSeconds` | `600` | 审查结果缓存，`0` 关闭 |
| `skipTools` | 内置只读工具 | 永不审查的工具（前缀匹配） |
| `commandPatterns` | 内置 22 条 | 命令规则 `{ id, re, why, critical }` |
| `protectedPaths` | 内置 9 条 | 路径规则 `{ id, re, why, critical }` |

`commandPatterns` / `protectedPaths` 里的 `re` 在 YAML 里不能直接写正则字面量，自定义请改 `index.js` 里的 `DEFAULT_COMMAND_PATTERNS` / `DEFAULT_PROTECTED_PATHS`。

## fail-open 还是 fail-closed

默认 **fail-open**（放行）。理由：

- 本地模型可能因为显存不足、Ollama 没启动、模型被删而不可用；云端可能断网或没额度。fail-closed 会让**所有**危险操作连带正常的修复动作一起被拒，用户反而无法自救。
- 闸门的价值在于「多一道判断」，而不是「保证绝对安全」。真正可靠的防线是操作前备份。

需要更严格的场合把 `failMode` 设为 `deny`。

## 日志

诊断日志写到 `%TEMP%\dsh-safety-gate.log`（可用环境变量 `DSH_SAFETY_GATE_LOG` 覆盖）。记录：

- `apply start` —— 装载时的档位与模型
- `hit` / `verdict` —— 命中规则与最终结论（含来源 local/cloud）
- `local review failed` / `cloud review failed` —— 审查失败原因
- `debug call ...` —— 仅 `debug: true` 时记录每次调用的参数

## 局限

- **只看得到参数文本**，看不到命令的真实运行结果；一条被拆成多步的破坏性操作可能每一步看起来都无害。
- 正则是启发式的，会漏（例如自己写的 PowerShell 脚本里删文件）也会误报。
- 模型判断本身不保证正确；它是一道减速带，不是形式化验证。
- 本插件只处理「单条命令危不危险」。要防「一串操作整体跑偏」，需要上层的任务编排：总管派任务 → 执行者交回执 → 总管审查回执。两层叠加才完整。

## 卸载

从 `cordis.patch.yml` 删除对应 `insert` 条目并重启 DSH；插件监听器随 Context 释放自动移除。
