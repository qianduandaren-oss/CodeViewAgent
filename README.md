# AI Code Review 工作台

这是《Agent 工程师养成手册 · 第一季》的入门级多 Agent 实战案例。

案例目标不是做一个完整 GitHub App，而是用一个单文件 Streamlit 应用讲清楚：如何把一次程序员熟悉的 PR Review，拆成确定性规则扫描 + 多 Agent 审查 + 综合 Review 结论 + 可复制评论。

## 这个案例适合讲什么

- Agent 不是聊天框，而是一条可编排的工作流
- 为什么要先理解 PR 意图，再做专项审查
- 为什么安全、可靠性、可维护性、测试缺口适合拆成不同 Agent
- 为什么确定性规则扫描应该放在 LLM 之前
- 如何把多个 Agent 的自然语言结果汇总成可执行 Review 结论
- 如何把 AI 输出变成程序员能直接使用的 Markdown 评论

## 当前能力

- 支持 PR 标题、目标分支、改动类型、语言/框架、测试情况输入
- 支持粘贴 diff / 代码，或上传 `.diff`、`.patch`、`.txt` 等文件
- 内置 4 个程序员熟悉的示例 PR：SQL 注入、硬编码密钥、复杂函数、登录接口
- 内置确定性规则扫描：硬编码密钥、SQL 拼接、敏感日志、弱哈希、动态执行、TLS 校验关闭、命名问题
- 多 Agent 分工：变更理解、安全风险、可靠性、可维护性、测试缺口、Review 汇总、修复建议
- 输出 Review 结论：`APPROVE` / `COMMENT` / `REQUEST_CHANGES`
- 支持下载完整 Markdown 报告和 GitHub Review 评论

## 运行

```bash
cd codeview
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

编辑 `.env`：

```bash
DASHSCOPE_API_KEY=你的 DashScope API Key
```

启动：

```bash
streamlit run app.py
```

## 小册里的建议讲法

这篇适合命名为：

> 用多 Agent 做一个 AI Code Review 助手：从 PR Diff 到可执行审查报告

推荐拆解顺序：

1. 先展示真实程序员场景：Review 一个登录接口 PR。
2. 再解释为什么不能直接把代码扔给模型。
3. 加入确定性规则扫描，说明“规则 + LLM”比纯 LLM 更稳。
4. 拆出多个 Agent，让每个 Agent 只关注一个窄问题。
5. 最后用 Review 汇总 Agent 生成可复制的 PR 评论。

这个案例的重点不是“堆很多 Agent”，而是让读者理解：Agent 工程的核心是拆任务、控上下文、设边界、让输出可执行。
