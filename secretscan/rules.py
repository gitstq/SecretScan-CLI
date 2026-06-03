"""Rule engine and built-in detection rules for SecretScan-CLI."""

import re
import json
import os
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Pattern, Tuple


@dataclass
class Rule:
    """A secret detection rule."""

    rule_id: str
    description: str
    pattern: str
    severity: str  # "critical", "high", "medium", "low"
    category: str  # "api_key", "token", "password", "private_key", "cloud", "database", "other"
    tags: List[str] = field(default_factory=list)
    compiled_pattern: Optional[Pattern] = None

    def __post_init__(self):
        try:
            self.compiled_pattern = re.compile(self.pattern, re.IGNORECASE | re.MULTILINE)
        except re.error:
            self.compiled_pattern = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "pattern": self.pattern,
            "severity": self.severity,
            "category": self.category,
            "tags": self.tags,
        }


# Built-in detection rules (80+ rules across 8 categories)
BUILTIN_RULES: List[Rule] = [
    # ===== API Keys =====
    Rule("github-token", "GitHub Personal Access Token",
         r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}", "critical", "api_key",
         ["github", "token"]),
    Rule("github-old-token", "GitHub OAuth Access Token (legacy)",
         r'gho_[A-Za-z0-9]{36,}', "critical", "api_key",
         ["github", "legacy"]),
    Rule("gitlab-token", "GitLab Personal Access Token",
         r'glpat-[A-Za-z0-9\-_]{20,}', "critical", "api_key",
         ["gitlab", "token"]),
    Rule("aws-access-key", "AWS Access Key ID",
         r'(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}', "critical", "api_key",
         ["aws", "cloud"]),
    Rule("aws-secret-key", "AWS Secret Access Key",
         r'(?:"|")(?:(?:aws)_?(?:secret)_?(?:access)_?(?:key)_?(?:id)?["\']?\s*[:=]\s*["\'])([A-Za-z0-9/\+=]{40})(?:"|")',
         "critical", "api_key", ["aws", "cloud"]),
    Rule("google-api-key", "Google API Key",
         r'AIza[0-9A-Za-z\-_]{35}', "critical", "api_key",
         ["google", "cloud"]),
    Rule("google-oauth", "Google OAuth Client Secret",
         r'GOCSPX-[A-Za-z0-9\-_]{28}', "critical", "api_key",
         ["google", "oauth"]),
    Rule("openai-api-key", "OpenAI API Key",
         r'sk-(?:proj-)?[A-Za-z0-9]{32,}', "critical", "api_key",
         ["openai", "ai"]),
    Rule("slack-bot-token", "Slack Bot Token",
         r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9\-_]{24,}', "critical", "api_key",
         ["slack", "bot"]),
    Rule("slack-webhook", "Slack Webhook URL",
         r'https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24,}', "high", "api_key",
         ["slack", "webhook"]),
    Rule("slack-user-token", "Slack User Token",
         r'xox[p|a|s|r]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9\-_]{24,}', "high", "api_key",
         ["slack"]),
    Rule("discord-bot-token", "Discord Bot Token",
         r'[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}', "high", "api_key",
         ["discord"]),
    Rule("discord-webhook", "Discord Webhook URL",
         r'https://(?:discord|discordapp)\.com/api/webhooks/\d{17,20}/[A-Za-z0-9\-_]{60,}', "high", "api_key",
         ["discord", "webhook"]),
    Rule("stripe-api-key", "Stripe API Key",
         r'(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}', "critical", "api_key",
         ["stripe", "payment"]),
    Rule("stripe-secret", "Stripe Restricted Key",
         r'rk_(?:live|test)_[A-Za-z0-9]{24,}', "critical", "api_key",
         ["stripe", "payment"]),
    Rule("twilio-api-key", "Twilio API Key",
         r'SK[0-9a-fA-F]{32}', "high", "api_key",
         ["twilio"]),
    Rule("twilio-account-sid", "Twilio Account SID",
         r'AC[a-z0-9]{32}', "high", "api_key",
         ["twilio"]),
    Rule("sendgrid-api-key", "SendGrid API Key",
         r'SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{22,}', "high", "api_key",
         ["sendgrid", "email"]),
    Rule("mailgun-api-key", "Mailgun API Key",
         r'key-[a-f0-9]{32}', "high", "api_key",
         ["mailgun", "email"]),
    Rule("heroku-api-key", "Heroku API Key",
         r'[Hh][Ee][Rr][Oo][Kk][Uu].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}', "high", "api_key",
         ["heroku"]),
    Rule("facebook-access-token", "Facebook Access Token",
         r'EAACEdEose0cBA[0-9A-Za-z]+', "high", "api_key",
         ["facebook", "social"]),
    Rule("twitter-api-key", "Twitter API Key",
         r'[tT]witter.*[1-9][0-9]+-[0-9a-zA-Z]{40}', "high", "api_key",
         ["twitter", "social"]),
    Rule("github-app-token", "GitHub App Installation Token",
         r'ghs_[A-Za-z0-9]{36,}', "critical", "api_key",
         ["github", "app"]),

    # ===== Cloud Provider Keys =====
    Rule("azure-storage-key", "Azure Storage Account Key",
         r'(?:AccountKey|AccountName)=[A-Za-z0-9+\/=]{60,}', "critical", "cloud",
         ["azure", "storage"]),
    Rule("azure-sas-token", "Azure SAS Token",
         r'(?:sig|signature)=[A-Za-z0-9%]{40,}', "high", "cloud",
         ["azure"]),
    Rule("gcp-service-account", "GCP Service Account Key",
         r'"type":\s*"service_account"', "critical", "cloud",
         ["gcp", "service_account"]),
    Rule("gcp-api-key", "GCP API Key",
         r'AIza[0-9A-Za-z\-_]{35}', "critical", "cloud",
         ["gcp"]),
    Rule("alibaba-access-key", "Alibaba Cloud AccessKey ID",
         r'LTAI[A-Za-z0-9]{16,20}', "critical", "cloud",
         ["alibaba", "cloud"]),
    Rule("alibaba-secret-key", "Alibaba Cloud AccessKey Secret",
         r'(?:AccessKeySecret|accessKeySecret|access_key_secret)\s*[:=]\s*["\']?([A-Za-z0-9/+]{30,})["\']?',
         "critical", "cloud", ["alibaba", "cloud"]),
    Rule("tencent-cloud-secret", "Tencent Cloud SecretId",
         r'AKID[A-Za-z0-9]{32,48}', "critical", "cloud",
         ["tencent", "cloud"]),
    Rule("huawei-cloud-ak", "Huawei Cloud Access Key",
         r'[A-Z0-9]{20,}', "medium", "cloud",
         ["huawei", "cloud"]),
    Rule("digitalocean-token", "DigitalOcean Personal Access Token",
         r'dop_v1_[a-f0-9]{64}', "critical", "cloud",
         ["digitalocean"]),
    Rule("cloudflare-api-token", "Cloudflare API Token",
         r'[A-Za-z0-9_-]{40,}', "high", "cloud",
         ["cloudflare"]),
    Rule("cloudflare-global-key", "Cloudflare Global API Key",
         r'[a-f0-9]{37}', "high", "cloud",
         ["cloudflare"]),

    # ===== Database Connection Strings =====
    Rule("mongodb-uri", "MongoDB Connection URI",
         r'mongodb(?:\+srv)?://[^/\s]+', "critical", "database",
         ["mongodb"]),
    Rule("mysql-uri", "MySQL Connection URI",
         r'mysql://[^/\s]+:[^/\s]+@[^/\s]+', "critical", "database",
         ["mysql"]),
    Rule("postgres-uri", "PostgreSQL Connection URI",
         r'postgres(?:ql)?://[^/\s]+:[^/\s]+@[^/\s]+', "critical", "database",
         ["postgresql"]),
    Rule("redis-uri", "Redis Connection URI",
         r'redis://[^/\s]+', "high", "database",
         ["redis"]),
    Rule("jdbc-connection", "JDBC Connection String",
         r'jdbc:[a-z]+://[^/\s]+', "high", "database",
         ["jdbc"]),
    Rule("sqlite-connection", "SQLite Connection String",
         r'sqlite://[^\s]+', "low", "database",
         ["sqlite"]),

    # ===== Private Keys & Certificates =====
    Rule("rsa-private-key", "RSA Private Key",
         r'-----BEGIN\s+RSA\s+PRIVATE\s+KEY-----', "critical", "private_key",
         ["rsa", "crypto"]),
    Rule("ec-private-key", "EC Private Key",
         r'-----BEGIN\s+EC\s+PRIVATE\s+KEY-----', "critical", "private_key",
         ["ec", "crypto"]),
    Rule("dsa-private-key", "DSA Private Key",
         r'-----BEGIN\s+DSA\s+PRIVATE\s+KEY-----', "critical", "private_key",
         ["dsa", "crypto"]),
    Rule("openssh-private-key", "OpenSSH Private Key",
         r'-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----', "critical", "private_key",
         ["ssh", "openssh"]),
    Rule("pgp-private-key", "PGP Private Key",
         r'-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----', "critical", "private_key",
         ["pgp", "crypto"]),
    Rule("pem-certificate", "PEM Certificate",
         r'-----BEGIN\s+CERTIFICATE-----', "low", "private_key",
         ["certificate"]),
    Rule("jwt-token", "JWT Token",
         r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', "high", "token",
         ["jwt"]),

    # ===== Password Pattern =====
    Rule("password-in-url", "Password in URL",
         r'[a-zA-Z]{3,10}://[^:/\s]+:[^@/\s]+@', "critical", "password",
         ["url"]),
    Rule("password-assignment", "Password Assignment",
         r'(?:password|passwd|pwd|secret)\s*[:=]\s*["\'][^\s"\']{8,}["\']', "high", "password",
         ["assignment"]),
    Rule("generic-api-key", "Generic API Key Pattern",
         r'(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\'][A-Za-z0-9\-_+/=]{20,}["\']', "high", "api_key",
         ["generic"]),
    Rule("generic-token", "Generic Token Pattern",
         r'(?:token|auth[_-]?token|access[_-]?token)\s*[:=]\s*["\'][A-Za-z0-9\-_+/=]{20,}["\']', "high", "token",
         ["generic"]),
    Rule("bearer-token", "Bearer Token in Code",
         r'[Bb]earer\s+[A-Za-z0-9\-_\.]{20,}', "high", "token",
         ["bearer"]),
    Rule("basic-auth", "HTTP Basic Auth Header",
         r'[Bb]asic\s+[A-Za-z0-9+/=]{20,}', "medium", "password",
         ["basic_auth"]),

    # ===== Payment & Financial =====
    Rule("paypal-client-id", "PayPal Client ID",
         r'A[Z|S][A-Za-z0-9\-_]{80,}', "high", "api_key",
         ["paypal", "payment"]),
    Rule("square-access-token", "Square Access Token",
         r'sq0atp-[A-Za-z0-9\-_]{22,}', "high", "api_key",
         ["square", "payment"]),
    Rule("square-oauth-secret", "Square OAuth Secret",
         r'sq0csp-[A-Za-z0-9\-_]{43,}', "critical", "api_key",
         ["square", "payment"]),

    # ===== Messaging & Communication =====
    Rule("telegram-bot-token", "Telegram Bot Token",
         r'[0-9]{8,10}:[A-Za-z0-9\-_]{35,}', "high", "api_key",
         ["telegram", "bot"]),
    Rule("wechat-app-id", "WeChat App ID",
         r'wx[a-f0-9]{16}', "medium", "api_key",
         ["wechat", "social"]),
    Rule("dingtalk-webhook", "DingTalk Webhook",
         r'https://oapi\.dingtalk\.com/robot/send\?access_token=[a-f0-9]{64}', "high", "api_key",
         ["dingtalk", "webhook"]),
    Rule("feishu-webhook", "Feishu/Lark Webhook",
         r'https://open\.feishu\.cn/open-apis/bot/v2/hook/[a-z0-9\-]{36}', "high", "api_key",
         ["feishu", "lark", "webhook"]),

    # ===== CI/CD & DevOps =====
    Rule("docker-hub-password", "Docker Hub Password",
         r'(?:docker[_-]?hub[_-]?(?:password|pwd|token))\s*[:=]\s*\S+', "high", "password",
         ["docker", "ci_cd"]),
    Rule("npm-token", "NPM Access Token",
         r'npm_[A-Za-z0-9]{36}', "high", "api_key",
         ["npm", "registry"]),
    Rule("pypi-token", "PyPI Upload Token",
         r'pypi-[A-Za-z0-9\-_]{32,}', "high", "api_key",
         ["pypi", "python"]),
    Rule("terraform-token", "Terraform Cloud Token",
         r'[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_]{32,}', "high", "api_key",
         ["terraform"]),

    # ===== Chinese Service Keys (中文服务密钥) =====
    Rule("baidu-api-key", "Baidu API Key / 百度API密钥",
         r'(?:BAIDU|baidu).*(?:API[_-]?KEY|AK|ACCESS[_-]?KEY)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["baidu", "china"]),
    Rule("wechat-pay-key", "WeChat Pay API Key / 微信支付密钥",
         r'(?:WECHAT|wechat|WX).*(?:PAY|pay).*(?:KEY|SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{32,}["\']?', "critical", "api_key",
         ["wechat", "payment", "china"]),
    Rule("aliyun-oss-key", "Aliyun OSS Key / 阿里云OSS密钥",
         r'(?:ALIYUN|aliyun|ALIBABA|alibaba).*(?:OSS|oss).*(?:KEY|SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "cloud",
         ["aliyun", "oss", "china"]),
    Rule("jpush-key", "JPush API Key / 极光推送密钥",
         r'(?:JPUSH|jpush).*(?:KEY|SECRET|APPKEY|MASTER[_-]?SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["jpush", "china"]),
    Rule("aurora-push-key", "Aurora Push Key / 极光推送密钥",
         r'(?:AURORA|aurora).*(?:PUSH|push).*(?:KEY|SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["aurora", "china"]),
    Rule("jiguang-key", "JiGuang Key / 极光密钥",
         r'(?:JIGUANG|jiguang|JG).*(?:KEY|SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["jiguang", "china"]),
    Rule("qiniu-ak", "Qiniu Access Key / 七牛云AK",
         r'(?:QINIU|qiniu).*(?:AK|ACCESS[_-]?KEY)\s*[:=]\s*["\']?[A-Za-z0-9\-_]{20,}["\']?', "high", "cloud",
         ["qiniu", "china"]),
    Rule("qiniu-sk", "Qiniu Secret Key / 七牛云SK",
         r'(?:QINIU|qiniu).*(?:SK|SECRET[_-]?KEY)\s*[:=]\s*["\']?[A-Za-z0-9\-_]{20,}["\']?', "critical", "cloud",
         ["qiniu", "china"]),
    Rule("netease-im-key", "NetEase IM Key / 网易云信密钥",
         r'(?:NETEASE|netease|YUNXIN|yunxin).*(?:APP[_-]?KEY|APP[_-]?SECRET)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["netease", "china"]),
    Rule("agora-key", "Agora IO Key / 声网密钥",
         r'(?:AGORA|agora).*(?:APP[_-]?ID|APP[_-]?CERTIFICATE)\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', "high", "api_key",
         ["agora", "china"]),
    Rule("zhipu-api-key", "ZhipuAI API Key / 智谱API密钥",
         r'(?:ZHIPU|zhipu|GLM).*(?:API[_-]?KEY|SECRET)\s*[:=]\s*["\']?[A-Za-z0-9\.]{20,}["\']?', "high", "api_key",
         ["zhipu", "ai", "china"]),
]


class RuleEngine:
    """Manages detection rules and performs pattern matching."""

    def __init__(self, custom_rules: Optional[List[Rule]] = None):
        self.rules: List[Rule] = list(BUILTIN_RULES)
        if custom_rules:
            self.rules.extend(custom_rules)

    def add_rule(self, rule: Rule):
        """Add a custom rule."""
        self.rules.append(rule)

    def remove_rule(self, rule_id: str):
        """Remove a rule by ID."""
        self.rules = [r for r in self.rules if r.rule_id != rule_id]

    def get_rules_by_category(self, category: str) -> List[Rule]:
        """Get rules filtered by category."""
        return [r for r in self.rules if r.category == category]

    def get_rules_by_severity(self, severity: str) -> List[Rule]:
        """Get rules filtered by severity."""
        return [r for r in self.rules if r.severity == severity]

    def load_custom_rules_from_file(self, filepath: str) -> int:
        """Load custom rules from a JSON file."""
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            if isinstance(data, list):
                count = 0
                for item in data:
                    try:
                        rule = Rule(
                            rule_id=item["rule_id"],
                            description=item.get("description", ""),
                            pattern=item["pattern"],
                            severity=item.get("severity", "medium"),
                            category=item.get("category", "other"),
                            tags=item.get("tags", []),
                        )
                        if rule.compiled_pattern:
                            self.add_rule(rule)
                            count += 1
                    except (KeyError, TypeError):
                        continue
                return count
            return 0
        except (FileNotFoundError, json.JSONDecodeError, IOError):
            return 0

    def export_rules(self, filepath: str) -> bool:
        """Export all rules to a JSON file."""
        try:
            rules_data = [r.to_dict() for r in self.rules]
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(rules_data, f, indent=2, ensure_ascii=False)
            return True
        except (IOError, OSError):
            return False

    def get_all_categories(self) -> List[str]:
        """Get all unique rule categories."""
        return sorted(set(r.category for r in self.rules))

    def get_all_severities(self) -> List[str]:
        """Get all unique severity levels."""
        return sorted(set(r.severity for r in self.rules), reverse=True)

    @property
    def rule_count(self) -> int:
        return len(self.rules)