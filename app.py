import os
import re
import traceback
from pathlib import Path

import pandas as pd
import streamlit as st
from agno.agent import Agent
from agno.models.openai import OpenAIChat

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).with_name(".env"))
except Exception:
    pass


APP_TITLE = "AI Code Review 工作台"
BASE_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1"

RESULT_KEYS = [
    "req_result",
    "security_result",
    "reliability_result",
    "quality_result",
    "test_result",
    "report_result",
    "fix_result",
    "rule_findings",
    "review_error",
    "input_snapshot",
]

EXAMPLES = {
    "sql": {
        "label": "SQL 注入",
        "title": "支持按用户名搜索用户",
        "desc": "修复用户查询接口，允许客服按用户名搜索用户信息。",
        "change_type": "后端 API",
        "language": "Python / Flask",
        "tests": "未补充测试",
        "diff": """# 改动文件：user_service.py
def get_user_by_name(username):
    sql = "SELECT * FROM users WHERE name = '" + username + "'"
    result = db.execute(sql)
    print(f'[DEBUG] 查询: {username}, SQL: {sql}')  # 调试日志忘删了
    return result
""",
    },
    "secret": {
        "label": "硬编码密钥",
        "title": "新增阿里云 OSS 文件上传能力",
        "desc": "为后台管理系统新增图片上传接口，返回上传后的公网地址。",
        "change_type": "安全敏感代码",
        "language": "Python",
        "tests": "只做了手工验证",
        "diff": """# 改动文件：oss_uploader.py
import oss2

ACCESS_KEY_ID = 'LTAI5tXxxxxxxxxxxxxxxxx'
ACCESS_KEY_SECRET = 'PnxxxxxxxxxxxxxxxxxxxxxxYr'
BUCKET_NAME = 'my-prod-bucket'
ENDPOINT = 'https://oss-cn-hangzhou.aliyuncs.com'

def upload_file(local_path: str, remote_path: str):
    auth = oss2.Auth(ACCESS_KEY_ID, ACCESS_KEY_SECRET)
    bucket = oss2.Bucket(auth, ENDPOINT, BUCKET_NAME)
    bucket.put_object_from_file(remote_path, local_path)
    return f'https://{BUCKET_NAME}.{ENDPOINT}/{remote_path}'
""",
    },
    "quality": {
        "label": "复杂函数",
        "title": "重构订单提交逻辑",
        "desc": "把订单价格计算、优惠券、短信、邮件和推送逻辑合并到一个入口里。",
        "change_type": "业务逻辑",
        "language": "Python",
        "tests": "未说明",
        "diff": """# 改动文件：order_handler.py
def processOrder(orderId, userId, productList, couponCode, payMethod, addr, phone, note, isVip, discountRate):
    if not orderId: return False
    if not userId: return False
    total = 0
    for p in productList:
        total = total + p['price'] * p['qty']
    if couponCode == 'VIP88': total = total * 0.88
    elif couponCode == 'NEW50': total = total - 50
    elif couponCode == 'HALF': total = total * 0.5
    elif couponCode == 'STUDENT': total = total * 0.9
    elif couponCode == 'STAFF': total = total * 0.7
    if isVip == True:
        total = total * discountRate
    db.execute(f"INSERT INTO orders VALUES ('{orderId}','{userId}',{total})")
    send_sms(phone, f'订单{orderId}已提交，金额：{total}')
    send_email(userId, f'订单确认：{orderId}')
    push_notification(userId, '订单已提交')
    return True
""",
    },
    "auth": {
        "label": "登录接口",
        "title": "新增登录接口和 JWT 生成",
        "desc": "新增用户登录接口，校验用户名密码后生成 JWT token。",
        "change_type": "安全敏感代码",
        "language": "Python / FastAPI",
        "tests": "补充了正常登录用例，未补充异常用例",
        "diff": """# 改动文件：auth.py
import jwt, hashlib

SECRET = 'abc123'  # JWT 密钥

def login(username, pwd):
    sql = "SELECT * FROM users WHERE username='" + username + "' AND password='" + pwd + "'"
    user = db.execute(sql).fetchone()
    if user:
        token = jwt.encode({'uid': user['id']}, SECRET, algorithm='HS256')
        print('登录成功，token:', token)  # 生产环境忘删
        return {'code': 0, 'token': token}
    return {'code': -1, 'msg': '用户名或密码错误'}

def checkPassword(inputPwd, storedPwd):
    return hashlib.md5(inputPwd.encode()).hexdigest() == storedPwd
""",
    },
}

RULES = [
    {
        "category": "安全",
        "severity": "Blocker",
        "pattern": re.compile(r"(ACCESS_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)\s*=\s*['\"][^'\"]+['\"]", re.I),
        "title": "疑似硬编码密钥",
        "suggestion": "改为从环境变量、密钥管理服务或运行时配置读取，并轮换已暴露密钥。",
    },
    {
        "category": "安全",
        "severity": "Blocker",
        "pattern": re.compile(r"(SELECT|INSERT|UPDATE|DELETE).*(\+|f['\"]|\.format\()", re.I),
        "title": "疑似 SQL 拼接",
        "suggestion": "使用参数化查询或 ORM 绑定参数，禁止把用户输入拼进 SQL 字符串。",
    },
    {
        "category": "安全",
        "severity": "Major",
        "pattern": re.compile(r"print\(.*(token|secret|password|pwd|sql|key)", re.I),
        "title": "敏感信息可能写入日志",
        "suggestion": "移除调试日志，或对 token、密码、SQL、密钥等字段做脱敏。",
    },
    {
        "category": "安全",
        "severity": "Major",
        "pattern": re.compile(r"hashlib\.md5|md5\(", re.I),
        "title": "使用弱哈希算法",
        "suggestion": "密码场景使用 bcrypt、argon2 或 PBKDF2，并加入 salt 和合理迭代成本。",
    },
    {
        "category": "安全",
        "severity": "Blocker",
        "pattern": re.compile(r"\b(eval|exec)\s*\("),
        "title": "动态执行代码",
        "suggestion": "避免执行未受信任输入，必要时使用白名单解析或隔离沙箱。",
    },
    {
        "category": "可靠性",
        "severity": "Major",
        "pattern": re.compile(r"verify\s*=\s*False"),
        "title": "关闭 TLS 证书校验",
        "suggestion": "保持证书校验开启，使用可信 CA 或证书固定处理内网证书。",
    },
    {
        "category": "可维护性",
        "severity": "Minor",
        "pattern": re.compile(r"def\s+[a-z]+[A-Z][A-Za-z0-9_]*\("),
        "title": "函数命名不符合 Python snake_case",
        "suggestion": "按 PEP8 使用 snake_case 命名，降低团队阅读成本。",
    },
]


st.set_page_config(page_title=APP_TITLE, page_icon="CR", layout="wide")

st.markdown(
    """
    <style>
    .block-container {
        max-width: 1480px;
        padding-top: 1.8rem;
        padding-bottom: 3rem;
    }
    .workspace-title {
        display: flex;
        align-items: end;
        justify-content: space-between;
        gap: 24px;
        border-bottom: 1px solid rgba(120, 120, 120, .22);
        padding-bottom: 16px;
        margin-bottom: 18px;
    }
    .workspace-title h1 {
        margin: 0;
        font-size: 30px;
        letter-spacing: 0;
    }
    .workspace-title p {
        margin: 6px 0 0;
        color: rgba(120, 120, 120, .95);
        font-size: 14px;
    }
    .metric-strip {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 12px;
        margin: 12px 0 20px;
    }
    .metric-card {
        border: 1px solid rgba(120, 120, 120, .22);
        border-radius: 8px;
        padding: 14px 16px;
        background: rgba(120, 120, 120, .045);
    }
    .metric-card span {
        display: block;
        color: rgba(120, 120, 120, .95);
        font-size: 12px;
        margin-bottom: 6px;
    }
    .metric-card strong {
        display: block;
        font-size: 20px;
        line-height: 1.2;
    }
    .small-note {
        color: rgba(120, 120, 120, .95);
        font-size: 13px;
        margin: -4px 0 12px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def init_state() -> None:
    defaults = {
        "pr_title": "",
        "pr_description": "",
        "target_branch": "main",
        "change_type": "后端 API",
        "language": "Python",
        "test_status": "未说明",
        "code_input": "",
        "review_running": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value
    for key in RESULT_KEYS:
        if key not in st.session_state:
            st.session_state[key] = [] if key == "rule_findings" else None


def load_example(example_key: str) -> None:
    example = EXAMPLES[example_key]
    st.session_state.pr_title = example["title"]
    st.session_state.pr_description = example["desc"]
    st.session_state.change_type = example["change_type"]
    st.session_state.language = example["language"]
    st.session_state.test_status = example["tests"]
    st.session_state.code_input = example["diff"]
    clear_results()


def clear_results() -> None:
    for key in RESULT_KEYS:
        st.session_state[key] = [] if key == "rule_findings" else None


def make_agent(name: str, description: str, instructions: list[str], model_id: str, api_key: str) -> Agent:
    return Agent(
        name=name,
        model=OpenAIChat(
            id=model_id,
            api_key=api_key,
            base_url=BASE_URL,
            role_map={
                "system": "system",
                "user": "user",
                "assistant": "assistant",
                "tool": "tool",
            },
        ),
        description=description,
        instructions=instructions,
        markdown=True,
    )


def read_upload(uploaded_file) -> str:
    if uploaded_file is None:
        return ""
    raw = uploaded_file.read()
    for encoding in ("utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


def add_line_numbers(text: str, max_lines: int = 260) -> str:
    lines = text.splitlines()
    visible = lines[:max_lines]
    numbered = "\n".join(f"{idx:04d}: {line}" for idx, line in enumerate(visible, start=1))
    if len(lines) > max_lines:
        numbered += f"\n... 已截断，仅展示前 {max_lines} 行，共 {len(lines)} 行。"
    return numbered


def scan_rules(code_text: str) -> list[dict]:
    findings = []
    current_file = "未识别文件"
    for line_no, line in enumerate(code_text.splitlines(), start=1):
        file_match = re.search(r"(?:改动文件|file|diff --git).*?[:：]?\s+([^\s]+)", line, flags=re.I)
        if file_match:
            current_file = file_match.group(1).strip()
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append(
                    {
                        "严重级别": rule["severity"],
                        "类别": rule["category"],
                        "位置": f"{current_file}:{line_no}",
                        "问题": rule["title"],
                        "建议": rule["suggestion"],
                        "触发行": line.strip()[:160],
                    }
                )
    return findings


def severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {"Blocker": 0, "Major": 0, "Minor": 0}
    for finding in findings:
        severity = finding.get("严重级别")
        if severity in counts:
            counts[severity] += 1
    return counts


def findings_to_markdown(findings: list[dict]) -> str:
    if not findings:
        return "未命中确定性规则。"
    lines = ["| 严重级别 | 类别 | 位置 | 问题 | 建议 |", "| --- | --- | --- | --- | --- |"]
    for item in findings:
        lines.append(
            f"| {item['严重级别']} | {item['类别']} | {item['位置']} | "
            f"{item['问题']} | {item['建议']} |"
        )
    return "\n".join(lines)


def extract_decision(report: str | None, findings: list[dict]) -> str:
    report = report or ""
    match = re.search(r"最终结论[：:]\s*([A-Z_ ]+|Approve|Comment|Request Changes)", report, flags=re.I)
    if match:
        return match.group(1).strip().upper().replace(" ", "_")
    counts = severity_counts(findings)
    if counts["Blocker"] > 0:
        return "REQUEST_CHANGES"
    if counts["Major"] > 0:
        return "COMMENT"
    return "APPROVE"


def build_common_context(snapshot: dict, code_text: str, rule_findings: list[dict]) -> str:
    return f"""
PR 标题：{snapshot['title'] or '未填写'}
目标分支：{snapshot['target_branch']}
改动类型：{snapshot['change_type']}
语言/框架：{snapshot['language']}
测试情况：{snapshot['test_status']}

PR 描述：
{snapshot['description'] or '未填写'}

确定性规则扫描：
{findings_to_markdown(rule_findings)}

代码输入（带输入行号，行号只用于本次审查定位）：
```text
{add_line_numbers(code_text)}
```
"""


def run_review(
    api_key: str,
    model_id: str,
    code_text: str,
    snapshot: dict,
    enabled: dict,
) -> None:
    clear_results()
    st.session_state.input_snapshot = snapshot
    rule_findings = scan_rules(code_text)
    st.session_state.rule_findings = rule_findings

    progress = st.progress(0, text="准备审查上下文...")
    common_context = build_common_context(snapshot, code_text, rule_findings)

    try:
        req_agent = make_agent(
            "变更理解 Agent",
            "你是资深研发负责人，负责先理解 PR 的意图、影响面和审查重点。",
            [
                "输出四段：变更意图、影响范围、重点风险、建议优先审查点。",
                "只基于输入材料判断，不要编造不存在的业务背景。",
                "如果 PR 描述不足，要明确指出信息缺口。",
                "用中文回答，专业简洁。",
            ],
            model_id,
            api_key,
        )
        progress.progress(12, text="Step 1/6 理解 PR 意图...")
        req_res = req_agent.run(common_context)
        st.session_state.req_result = req_res.content

        if enabled["security"]:
            security_agent = make_agent(
                "安全风险 Agent",
                "你是应用安全审计专家，负责发现会阻塞合并的安全问题。",
                [
                    "重点检查 SQL 注入、命令执行、硬编码密钥、鉴权绕过、敏感日志、弱加密、反序列化风险。",
                    "输出 Markdown 表格，列为：严重级别、位置、问题、原因、建议。",
                    "严重级别只能使用 Blocker、Major、Minor。",
                    "必须尽量引用输入行号；没有问题时明确写“未发现安全阻塞问题”。",
                ],
                model_id,
                api_key,
            )
            progress.progress(28, text="Step 2/6 安全风险审查...")
            sec_res = security_agent.run(common_context)
            st.session_state.security_result = sec_res.content

        if enabled["reliability"]:
            reliability_agent = make_agent(
                "可靠性 Agent",
                "你是后端稳定性和线上故障治理专家，负责发现边界条件和运行风险。",
                [
                    "重点检查异常处理、空值边界、并发/幂等、数据一致性、兼容性、性能退化、可观测性。",
                    "输出 Markdown 表格，列为：严重级别、位置、问题、线上影响、建议。",
                    "严重级别只能使用 Blocker、Major、Minor。",
                    "不要泛泛而谈，必须贴合代码和 PR 描述。",
                ],
                model_id,
                api_key,
            )
            progress.progress(44, text="Step 3/6 可靠性审查...")
            rel_res = reliability_agent.run(common_context)
            st.session_state.reliability_result = rel_res.content

        if enabled["quality"]:
            quality_agent = make_agent(
                "可维护性 Agent",
                "你是代码质量专家，负责发现会影响长期维护的代码坏味道。",
                [
                    "重点检查命名、函数职责、复杂度、重复代码、魔法值、类型边界、注释质量。",
                    "输出 Markdown 表格，列为：严重级别、位置、问题、维护成本、建议。",
                    "严重级别只能使用 Blocker、Major、Minor。",
                    "优先指出真实影响，不要把风格偏好包装成严重问题。",
                ],
                model_id,
                api_key,
            )
            progress.progress(58, text="Step 4/6 可维护性审查...")
            quality_res = quality_agent.run(common_context)
            st.session_state.quality_result = quality_res.content

        if enabled["tests"]:
            test_agent = make_agent(
                "测试缺口 Agent",
                "你是测试策略专家，负责判断这次 PR 缺哪些关键测试。",
                [
                    "结合 PR 类型、代码改动和当前测试情况，提出最少但关键的测试建议。",
                    "输出 Markdown 表格，列为：优先级、测试场景、原因、建议用例。",
                    "优先级只能使用 必补、建议补、可选。",
                    "如果无需补充测试，要说明判断依据。",
                ],
                model_id,
                api_key,
            )
            progress.progress(70, text="Step 5/6 测试缺口分析...")
            test_res = test_agent.run(common_context)
            st.session_state.test_result = test_res.content

        report_agent = make_agent(
            "Review 汇总 Agent",
            "你是资深技术 Lead，负责把多方审查结论合并成可执行的 PR Review 意见。",
            [
                "必须以“最终结论：APPROVE / COMMENT / REQUEST_CHANGES”开头。",
                "如果存在 Blocker，最终结论必须是 REQUEST_CHANGES。",
                "输出结构：最终结论、改动摘要、阻塞问题、建议改进、测试建议、合并前检查清单。",
                "合并重复问题；每条问题尽量保留位置；不要新增前序审查没有依据的问题。",
                "用中文撰写，适合直接贴给开发者。",
            ],
            model_id,
            api_key,
        )
        aggregate_context = f"""
{common_context}

变更理解：
{st.session_state.req_result or '未执行'}

安全审查：
{st.session_state.security_result or '未执行'}

可靠性审查：
{st.session_state.reliability_result or '未执行'}

可维护性审查：
{st.session_state.quality_result or '未执行'}

测试缺口：
{st.session_state.test_result or '未执行'}
"""
        progress.progress(86, text="Step 6/6 生成综合 Review 结论...")
        report_res = report_agent.run(aggregate_context)
        st.session_state.report_result = report_res.content

        if enabled["fix"]:
            fix_agent = make_agent(
                "修复建议 Agent",
                "你是资深工程师，负责把阻塞合并的问题转成可执行修复建议。",
                [
                    "只针对 Blocker 和最关键的 Major 给建议，最多 3 条。",
                    "每条包含：问题、推荐修改、示例代码或伪代码、注意事项。",
                    "如果没有需要修复的问题，明确说明可以进入人工复核。",
                    "不要输出大段无关重写代码。",
                ],
                model_id,
                api_key,
            )
            fix_res = fix_agent.run(
                f"综合 Review：\n{st.session_state.report_result}\n\n原始输入：\n{common_context}"
            )
            st.session_state.fix_result = fix_res.content

        progress.progress(100, text="Code Review 完成")
    except Exception as exc:
        st.session_state.review_error = f"{exc}\n\n{traceback.format_exc()}"


def build_export_markdown() -> str:
    snapshot = st.session_state.input_snapshot or {}
    return f"""# Code Review 报告

## PR 信息

- 标题：{snapshot.get('title', '')}
- 目标分支：{snapshot.get('target_branch', '')}
- 改动类型：{snapshot.get('change_type', '')}
- 语言/框架：{snapshot.get('language', '')}
- 测试情况：{snapshot.get('test_status', '')}

## 综合结论

{st.session_state.report_result or '未生成'}

## 变更理解

{st.session_state.req_result or '未执行'}

## 确定性规则扫描

{findings_to_markdown(st.session_state.rule_findings or [])}

## 安全审查

{st.session_state.security_result or '未执行'}

## 可靠性审查

{st.session_state.reliability_result or '未执行'}

## 可维护性审查

{st.session_state.quality_result or '未执行'}

## 测试建议

{st.session_state.test_result or '未执行'}

## 修复建议

{st.session_state.fix_result or '无'}
"""


def build_github_comment() -> str:
    decision = extract_decision(st.session_state.report_result, st.session_state.rule_findings or [])
    return f"""## AI Code Review

**结论：{decision}**

{st.session_state.report_result or '未生成综合结论'}

### 规则扫描

{findings_to_markdown(st.session_state.rule_findings or [])}
"""


init_state()

st.markdown(
    """
    <div class="workspace-title">
      <div>
        <h1>AI Code Review 工作台</h1>
        <p>面向程序员的入门级多 Agent 案例：从 PR Diff 到风险审查、测试建议和可复制 Review 结论。</p>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("模型配置")
    api_key = st.text_input(
        "DashScope API Key",
        value=os.getenv("DASHSCOPE_API_KEY", ""),
        type="password",
        placeholder="sk-xxxxxxxx",
        help="可写入 codeview/.env：DASHSCOPE_API_KEY=你的 Key",
    )
    model_options = {
        "qwen3.6-plus": "qwen3.6-plus",
        "qwen3.6-flash": "qwen3.6-flash",
        "qwen-plus": "qwen-plus",
        "qwen-turbo": "qwen-turbo",
        "自定义模型 ID": "custom",
    }
    selected_model_label = st.selectbox("模型", list(model_options.keys()))
    custom_model_id = ""
    if model_options[selected_model_label] == "custom":
        custom_model_id = st.text_input("自定义模型 ID", placeholder="例如：qwen3.6-plus")
    model_id = custom_model_id.strip() if custom_model_id else model_options[selected_model_label]

    st.divider()
    st.header("审查范围")
    enable_security = st.checkbox("安全风险", value=True)
    enable_reliability = st.checkbox("可靠性/边界条件", value=True)
    enable_quality = st.checkbox("可维护性", value=True)
    enable_tests = st.checkbox("测试缺口", value=True)
    enable_fix = st.checkbox("生成修复建议", value=True)

    st.divider()
    st.header("示例 PR")
    for example_key, example in EXAMPLES.items():
        st.button(example["label"], key=f"example_{example_key}", on_click=load_example, args=(example_key,), use_container_width=True)

    st.divider()
    if st.button("清空结果", use_container_width=True):
        clear_results()

st.subheader("PR 输入")
meta_cols = st.columns([1.4, 1, 1, 1])
with meta_cols[0]:
    st.text_input("PR 标题", key="pr_title", placeholder="例如：修复登录接口 SQL 注入风险")
with meta_cols[1]:
    st.text_input("目标分支", key="target_branch")
with meta_cols[2]:
    st.selectbox(
        "改动类型",
        ["后端 API", "前端组件", "数据库变更", "安全敏感代码", "配置/CI", "业务逻辑", "其他"],
        key="change_type",
    )
with meta_cols[3]:
    st.text_input("语言/框架", key="language", placeholder="Python / FastAPI")

desc_col, test_col = st.columns([2, 1])
with desc_col:
    st.text_area("PR 描述（改动意图）", key="pr_description", height=120)
with test_col:
    st.text_area("测试情况", key="test_status", height=120, placeholder="例如：补充了单元测试；只做了手工验证")

input_mode = st.radio("代码输入方式", ["粘贴 Diff / 代码", "上传 .diff / .patch / .txt"], horizontal=True)
uploaded_text = ""
if input_mode == "上传 .diff / .patch / .txt":
    uploaded_file = st.file_uploader("上传代码改动文件", type=["diff", "patch", "txt", "py", "js", "ts", "tsx", "java", "go"])
    uploaded_text = read_upload(uploaded_file)
    if uploaded_text:
        st.code(uploaded_text[:5000], language="diff")
else:
    st.text_area(
        "代码改动（建议粘贴 git diff，也可以粘贴完整文件）",
        key="code_input",
        height=300,
        placeholder="粘贴 PR diff 或改动后的代码...",
    )

code_text = uploaded_text if uploaded_text else st.session_state.code_input

run_cols = st.columns([1, 3])
with run_cols[0]:
    run_btn = st.button("开始 Code Review", type="primary", use_container_width=True)
with run_cols[1]:
    st.markdown('<div class="small-note">建议先用示例 PR 体验，再替换成自己的 diff。大 PR 可以按文件分批审查。</div>', unsafe_allow_html=True)

if run_btn:
    if not api_key:
        st.error("请先配置 DashScope API Key。")
    elif not model_id:
        st.error("请选择模型或填写自定义模型 ID。")
    elif not code_text.strip():
        st.error("请粘贴或上传代码改动。")
    else:
        snapshot = {
            "title": st.session_state.pr_title,
            "description": st.session_state.pr_description,
            "target_branch": st.session_state.target_branch,
            "change_type": st.session_state.change_type,
            "language": st.session_state.language,
            "test_status": st.session_state.test_status,
        }
        enabled = {
            "security": enable_security,
            "reliability": enable_reliability,
            "quality": enable_quality,
            "tests": enable_tests,
            "fix": enable_fix,
        }
        run_review(api_key, model_id, code_text, snapshot, enabled)

if st.session_state.review_error:
    st.error(f"执行出错：{st.session_state.review_error.splitlines()[0]}")
    with st.expander("查看错误详情"):
        st.code(st.session_state.review_error)

if st.session_state.report_result:
    st.divider()
    st.subheader("Review 结果")

    counts = severity_counts(st.session_state.rule_findings or [])
    decision = extract_decision(st.session_state.report_result, st.session_state.rule_findings or [])
    st.markdown(
        f"""
        <div class="metric-strip">
          <div class="metric-card"><span>Review 结论</span><strong>{decision}</strong></div>
          <div class="metric-card"><span>规则 Blocker</span><strong>{counts['Blocker']}</strong></div>
          <div class="metric-card"><span>规则 Major</span><strong>{counts['Major']}</strong></div>
          <div class="metric-card"><span>规则 Minor</span><strong>{counts['Minor']}</strong></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tabs = st.tabs(["综合结论", "变更理解", "规则扫描", "安全", "可靠性", "可维护性", "测试建议", "修复建议", "导出"])
    with tabs[0]:
        st.markdown(st.session_state.report_result)
    with tabs[1]:
        st.markdown(st.session_state.req_result or "未执行")
    with tabs[2]:
        findings = st.session_state.rule_findings or []
        if findings:
            st.dataframe(pd.DataFrame(findings), use_container_width=True, hide_index=True)
        else:
            st.success("确定性规则未命中风险。")
    with tabs[3]:
        st.markdown(st.session_state.security_result or "未启用安全审查")
    with tabs[4]:
        st.markdown(st.session_state.reliability_result or "未启用可靠性审查")
    with tabs[5]:
        st.markdown(st.session_state.quality_result or "未启用可维护性审查")
    with tabs[6]:
        st.markdown(st.session_state.test_result or "未启用测试缺口审查")
    with tabs[7]:
        st.markdown(st.session_state.fix_result or "未生成修复建议")
    with tabs[8]:
        full_report = build_export_markdown()
        github_comment = build_github_comment()
        col_a, col_b = st.columns(2)
        with col_a:
            st.download_button(
                "下载完整 Markdown 报告",
                data=full_report,
                file_name="code_review_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with col_b:
            st.download_button(
                "下载 GitHub Review 评论",
                data=github_comment,
                file_name="github_review_comment.md",
                mime="text/markdown",
                use_container_width=True,
            )
        st.caption("GitHub Review 评论可直接复制到 PR Conversation，适合小团队人工复核后发布。")
        st.code(github_comment, language="markdown")
else:
    st.info("选择左侧示例或粘贴自己的 PR diff，点击「开始 Code Review」。")
