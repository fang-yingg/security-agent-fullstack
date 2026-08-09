"""LLM 适配层 - 基于 LangChain 统一接口, 兼容 OpenAI / DeepSeek / 千问 / 本地模型.

技术栈对齐项目书: 使用 LangChain 作为 LLM 编排框架,
LangChain 不可用时自动降级到 requests 直连, 保证兼容性.
"""
import os
import json
from backend.core import config
from backend.core.config import (
    LLM_API_KEY, LLM_BASE_URL, LLM_MODEL_NAME, LLM_PROVIDER_TYPE,
)

# LangChain 可选导入: 不可用时降级到 requests
try:
    from langchain_openai import ChatOpenAI
    from langchain_core.messages import HumanMessage, SystemMessage
    HAS_LANGCHAIN = True
except ImportError:
    HAS_LANGCHAIN = False

# === 仿真降级文本 (扩展至 20 种攻击类型) ===
FALLBACK_RESPONSES = {
    "attack_chain": {
        "暴力破解": "攻击源IP多次尝试SSH暴力枚举,目标存在弱口令,攻击链路:端口探测→暴力猜密→尝试登录",
        "端口扫描": "攻击者批量探测内网端口,搜集存活服务,攻击链路:ICMP探测→全端口扫描→服务识别",
        "恶意外联": "终端外联恶意C2,疑似木马远控,攻击链路:恶意程序落地→外联C2→指令下发",
        "异常登录": "管理员异地非常规时段登录,攻击链路:账号窃取→异地登录→内网横向准备",
        "漏洞扫描": "攻击者进行自动化漏洞扫描识别可利用漏洞,攻击链路:信息收集→漏洞扫描→漏洞验证",
        "钓鱼邮件": "伪装合法通知的钓鱼邮件诱导用户点击,攻击链路:社工信息收集→钓鱼邮件→恶意代码执行",
        "恶意脚本": "通过WebShell执行恶意脚本获取服务器控制权,攻击链路:漏洞利用→WebShell上传→命令执行",
        "C2通信": "受害主机主动连接C2服务器接收远程指令,攻击链路:恶意软件植入→外联C2→指令下发",
        "权限提升": "利用系统漏洞将普通权限提升为管理员,攻击链路:初始访问→漏洞利用→权限提升",
        "数据外传": "窃取敏感数据通过加密通道外传,攻击链路:数据定位→打包压缩→加密传输→外传C2",
        "凭证窃取": "从内存中提取明文密码或哈希值,攻击链路:权限提升→凭证转储→横向移动",
        "后门植入": "在目标系统植入持久化后门确保长期访问,攻击链路:初始访问→持久化机制→远程控制",
        "DNS隧道": "利用DNS协议封装恶意流量绕过防火墙,攻击链路:隧道建立→DNS编码→数据外传",
        "命令注入": "通过Web应用注入系统命令获取执行权限,攻击链路:注入点发现→命令拼接→反弹Shell",
        "横向移动": "从已攻陷主机向内网扩展,攻击链路:内网侦察→凭证窃取→横向扩散",
        "密码喷射": "使用少量常见密码对大量账号尝试登录,攻击链路:用户名收集→分布式尝试→成功登录",
        "服务探测": "对目标主机开放服务进行版本探测,攻击链路:端口扫描→服务识别→版本匹配",
        "日志清除": "清理系统日志隐藏入侵痕迹,攻击链路:权限获取→日志删除→审计绕过",
        "漏洞利用": "利用已知CVE漏洞获取初始访问权限,攻击链路:漏洞扫描→EXP匹配→Shell获取",
        "计划任务": "创建系统计划任务实现持久化,攻击链路:权限获取→任务创建→定时触发→持久控制",
    },
    "threat_report": "基于规则的安全威胁分析报告: 检测到异常行为, 建议加强监控和访问控制。",
}


class LLMAdapter:
    """LLM 适配器: 统一调用接口, 兼容任意 OpenAI 兼容 API.

    支持的 Provider:
      - openai:   OpenAI GPT-4o / GPT-3.5
      - deepseek: DeepSeek-V3 / DeepSeek-R1
      - qwen:     阿里千问系列
      - ollama:   本地 Ollama 模型
      - custom:   其他兼容 OpenAI 格式的 API
    """

    def __init__(self):
        # 动态读取 config.SIMULATE_LLM, 支持管理台热切换
        if config.SIMULATE_LLM:
            self.provider = "simulate"
        else:
            self.provider = LLM_PROVIDER_TYPE

    def chat(self, prompt: str, system_prompt: str = "") -> str:
        """发送对话请求, 自动降级.

        优先使用 LangChain 编排框架, 不可用时降级到 requests 直连.

        Args:
            prompt: 用户提示词
            system_prompt: 系统提示词 (可选)

        Returns:
            LLM 回复文本
        """
        if self.provider == "simulate":
            return self._simulate_response(prompt)

        # 优先: LangChain 编排框架
        if HAS_LANGCHAIN:
            try:
                return self._chat_langchain(prompt, system_prompt)
            except Exception as e:
                print(f"[LLM] LangChain 调用失败, 降级 requests: {e}")

        # 降级: requests 直连
        try:
            return self._chat_requests(prompt, system_prompt)
        except Exception as e:
            print(f"[LLM] requests 调用失败 ({LLM_PROVIDER_TYPE}/{LLM_MODEL_NAME}), 降级仿真: {e}")
            return self._simulate_response(prompt)

    def _chat_langchain(self, prompt: str, system_prompt: str = "") -> str:
        """使用 LangChain ChatOpenAI 调用 LLM."""
        llm = ChatOpenAI(
            model=LLM_MODEL_NAME,
            api_key=LLM_API_KEY,
            base_url=LLM_BASE_URL,
            temperature=0.3,
            max_tokens=3000,
            timeout=60,
        )
        messages = []
        if system_prompt:
            messages.append(SystemMessage(content=system_prompt))
        messages.append(HumanMessage(content=prompt))
        response = llm.invoke(messages)
        return response.content

    def _chat_requests(self, prompt: str, system_prompt: str = "") -> str:
        """使用 requests 直连 LLM API (LangChain 不可用时的降级路径)."""
        import requests
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        resp = requests.post(
            f"{LLM_BASE_URL}/chat/completions",
            headers={
                "Authorization": f"Bearer {LLM_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": LLM_MODEL_NAME,
                "messages": messages,
                "temperature": 0.3,
                "max_tokens": 3000,
            },
            timeout=60,
        )
        return resp.json()["choices"][0]["message"]["content"]

    def _simulate_response(self, prompt: str) -> str:
        """根据 prompt 关键词匹配仿真文本."""
        for key, resp in FALLBACK_RESPONSES["attack_chain"].items():
            if key in prompt:
                return resp
        return FALLBACK_RESPONSES["threat_report"]

    def analyze_attack(self, src_ip: str, dst_ip: str, event_type: str,
                       log_content: str) -> dict:
        """分析攻击事件, 返回结构化结果."""
        prompt = (
            f"安全日志: {log_content}\n"
            f"攻击源: {src_ip} 目标: {dst_ip}\n"
            f"事件类型: {event_type}\n"
            f"请分析攻击链路并给出 ATT&CK 映射。"
        )
        chain_text = self.chat(prompt)
        return {"chain_text": chain_text, "event_type": event_type}


_llm_instance = None

def get_llm() -> LLMAdapter:
    """获取 LLM 适配器单例."""
    global _llm_instance
    if _llm_instance is None:
        _llm_instance = LLMAdapter()
    return _llm_instance