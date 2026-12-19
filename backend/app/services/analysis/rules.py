import re
from dataclasses import dataclass

from app.schemas.scan import SeverityLevel


@dataclass(frozen=True)
class TacticTemplate:
    """Metadata describing a Scam DNA psychological manipulation tactic."""

    name: str
    explanation: str


TACTIC_TEMPLATES: dict[str, TacticTemplate] = {
    "Urgency": TacticTemplate(
        name="Urgency",
        explanation="Creates artificial time pressure so you react quickly before verifying.",
    ),
    "Fear": TacticTemplate(
        name="Fear",
        explanation="Uses threats, penalties, or fear of loss to override careful judgment.",
    ),
    "Authority Impersonation": TacticTemplate(
        name="Authority Impersonation",
        explanation="Pretends to be a bank, employer, or government agency to gain instant trust.",
    ),
    "Greed": TacticTemplate(
        name="Greed",
        explanation="Promises unusually easy money, prizes, or rewards to entice quick action.",
    ),
    "Social Pressure": TacticTemplate(
        name="Social Pressure",
        explanation="Pushes you to comply with unusual requests or move to private messaging channels.",
    ),
    "Secrecy": TacticTemplate(
        name="Secrecy",
        explanation="Conceals true destinations or asks for private credentials or silence from others.",
    ),
    "Emotional Manipulation": TacticTemplate(
        name="Emotional Manipulation",
        explanation="Appeals to panic, guilt, isolation, or excitement to cloud critical thinking.",
    ),
}


@dataclass(frozen=True)
class DetectionRule:
    """Single explainable rule using linear, non-backtracking regex patterns."""

    rule_id: str
    category: str
    label: str
    weight: int
    severity: SeverityLevel
    reason: str
    tactics: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    missing_verification: str
    recommended_action: str


def _c(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DETECTION_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="urgent_action",
        category="urgency",
        label="Urgent action request",
        weight=16,
        severity="MEDIUM",
        reason="Pressures the recipient to act immediately with a short or artificial deadline.",
        tactics=("Urgency",),
        patterns=(
            _c(r"\b(?:urgent|urgently|act now|immediately|right away|final warning|last chance)\b"),
            _c(r"\b(?:within\s+\d+\s*(?:min(?:ute)?s?|hrs?|hours?|days?)|expires?\s+(?:today|tonight|soon|immediately))\b"),
            _c(r"\b(?:immediate\s+action\s+required|respond\s+asap|do\s+not\s+delay)\b"),
        ),
        missing_verification="Whether any real deadline exists in your official account portal or app.",
        recommended_action="Pause before acting. Legitimate organizations rarely force instant decisions via text.",
    ),
    DetectionRule(
        rule_id="account_suspension_threat",
        category="threat",
        label="Threat of account suspension or blocking",
        weight=22,
        severity="HIGH",
        reason="Threatens account closure, blocking, or legal penalties to trigger panic.",
        tactics=("Fear",),
        patterns=(
            _c(r"\baccount\s+(?:has\s+been\s+|will\s+be\s+|is\s+)?(?:blocked|suspended|deactivated|frozen|locked|closed|terminated|restricted)(?:\s+immediately)?\b"),
            _c(r"\b(?:service|sim|card|upi|net\s*banking|number)\s+(?:will\s+be\s+)?(?:blocked|suspended|disconnected|deactivated|terminated)(?:\s+immediately)?\b"),
            _c(r"\b(?:legal\s+action\s+will\s+be\s+taken|electricity\s+(?:will\s+be\s+)?disconnected)\b"),
        ),
        missing_verification="Actual account status verified directly inside the official app or website (not via message links).",
        recommended_action="Do not panic. Check your account directly through the official app or verified customer care.",
    ),
    DetectionRule(
        rule_id="bank_kyc_impersonation",
        category="impersonation",
        label="Bank or KYC verification lure",
        weight=18,
        severity="HIGH",
        reason="References banking credentials or KYC updates commonly used to impersonate financial institutions.",
        tactics=("Authority Impersonation",),
        patterns=(
            _c(r"\b(?:update|complete|verify|renew)\s+(?:your\s+)?(?:e-?kyc|kyc|pan\s*card?|pan|re-?kyc)\b"),
            _c(r"\b(?:e-?kyc|kyc)\s+(?:verification|update|has\s+expired|is\s+expired|expired|expiring|pending|mandatory|required)\b"),
            _c(r"\b(?:sbi|hdfc|icici|axis\s+bank|pnb|kotak|canara|bank\s+of\s+india|bob|reserve\s+bank|net\s*banking)\s+(?:e-?kyc|kyc|pan(?:\s+card)?|account|card|alert|update)\b"),
            _c(r"\b(?:dear\s+(?:valued\s+)?customer|bank\s+team|card\s+department)\b"),
        ),
        missing_verification="Confirmation from your bank's official website, branch, or number printed on the back of your card.",
        recommended_action="Contact your bank only using the official phone number on your card or official website.",
    ),
    DetectionRule(
        rule_id="otp_pin_password_request",
        category="credential_theft",
        label="Request for OTP, PIN, CVV, or password",
        weight=35,
        severity="HIGH",
        reason="Directly asks for secret authentication credentials that legitimate banks never request over chat.",
        tactics=("Secrecy",),
        patterns=(
            _c(r"\b(?:share|send|provide|enter|tell|confirm|forward|submit|type|give)\s+(?:me\s+|us\s+|your\s+|the\s+){0,2}(?:otp|one[- ]time\s+password|upi\s+pin|m?pin|atm\s+pin|cvv|password|passcode|verification\s+code|secret\s+code)\b"),
            _c(r"\b(?:otp|upi\s+pin|m?pin|cvv|password)\s+(?:is\s+required|to\s+verify|to\s+cancel|to\s+unlock|to\s+receive)\b"),
            _c(r"\b(?:do\s+not\s+share\s+with\s+anyone\s+except|read\s+out\s+the\s+otp)\b"),
        ),
        missing_verification="Why a sender would ever need a private code meant solely for your own login or payment approval.",
        recommended_action="Never share OTPs, UPI PINs, CVVs, or passwords with anyone — not even callers claiming to be bank staff.",
    ),
    DetectionRule(
        rule_id="fake_job_offer",
        category="job_scam",
        label="Suspicious or unsolicited job offer",
        weight=30,
        severity="MEDIUM",
        reason="Promises unusually easy or high daily earnings, remote tasks, or instant selection typical of job scams.",
        tactics=("Greed",),
        patterns=(
            _c(r"\b(?:earn|make)\s+(?:₹|rs\.?|inr|\$|usd)?\s*\d[\d,]*\s*(?:per\s+day|daily|a\s+day|every\s+day|weekly|per\s+hour)\b"),
            _c(r"\b(?:guaranteed\s+job|instant\s+job|no\s+(?:experience|interview)\s+required|work\s+from\s+home\s+(?:job|task|offer)|part[- ]time\s+(?:job|online\s+work))\b"),
            _c(r"\b(?:like|rate|review)\s+(?:youtube|videos|hotels|products|google\s+maps)\s+(?:and\s+earn|for\s+daily)\b"),
            _c(r"\b(?:congratulations[,!]?\s+you\s+(?:are|have\s+been)\s+(?:selected|shortlisted|hired)|direct\s+joining\s+offer)\b"),
        ),
        missing_verification="Whether the company is genuine and posted this role on its official careers domain.",
        recommended_action="Verify job offers directly on the employer's official website and avoid task-based Telegram/WhatsApp schemes.",
    ),
    DetectionRule(
        rule_id="off_platform_redirect",
        category="social_engineering",
        label="Redirect to Telegram or WhatsApp for sensitive requests",
        weight=16,
        severity="MEDIUM",
        reason="Attempts to move the conversation to private messaging apps where impersonation is harder to audit.",
        tactics=("Social Pressure",),
        patterns=(
            _c(r"\b(?:contact|message|dm|chat|join|reach)\s+(?:me|us|hr|recruiter|manager|support|officer)?\s*(?:on|via|at)\s+(?:telegram|whatsapp)\b"),
            _c(r"\b(?:telegram\s+(?:channel|group|id|handle)|whatsapp\s+(?:only|number\s+below))\b"),
        ),
        missing_verification="Official corporate email address or verified domain instead of a personal chat handle.",
        recommended_action="Be cautious of recruiters, banks, or agencies that insist on moving official matters to Telegram or WhatsApp.",
    ),
    DetectionRule(
        rule_id="upfront_fee_request",
        category="advance_fee",
        label="Upfront registration, deposit, or processing fee",
        weight=30,
        severity="HIGH",
        reason="Asks the recipient to pay money upfront to unlock a job, prize, refund, loan, or parcel.",
        tactics=("Social Pressure",),
        patterns=(
            _c(r"\b(?:registration\s+fee|processing\s+fee|joining\s+fee|training\s+fee|security\s+deposit|refundable\s+deposit|advance\s+payment|clearance\s+fee|customs\s+fee|kit\s+fee)\b"),
            _c(r"\b(?:pay|transfer|deposit|send)\s+(?:₹|rs\.?|inr|\$|usd)?\s*\d[\d,]*\s*(?:to\s+(?:confirm|unlock|release|claim|activate|receive|complete|start)|first)\b"),
        ),
        missing_verification="Independent proof that a legitimate employer, agency, or courier charges this fee upfront.",
        recommended_action="Do not pay recruitment, registration, or processing fees without independently verifying the organization.",
    ),
    DetectionRule(
        rule_id="unexpected_payment_request",
        category="payment_fraud",
        label="Unexpected payment, QR, or collect request",
        weight=22,
        severity="HIGH",
        reason="Requests money transfers, gift cards, crypto, or scanning a QR code to 'receive' funds.",
        tactics=("Social Pressure",),
        patterns=(
            _c(r"\b(?:scan\s+(?:the\s+)?qr(?:\s+code)?\s+to\s+receive|approve\s+(?:the\s+)?(?:upi\s+|collect\s+)?request|accept\s+(?:the\s+)?collect\s+request)\b"),
            _c(r"\b(?:send\s+money|pay\s+now|wire\s+transfer|gift\s+cards?|pay\s+via\s+(?:upi|bitcoin|crypto|usdt))\b"),
            _c(r"\b(?:refund\s+(?:via|through)\s+(?:upi|qr)|enter\s+(?:your\s+)?pin\s+to\s+receive)\b"),
        ),
        missing_verification="Confirmation of the recipient's identity and why receiving money would ever require entering a PIN.",
        recommended_action="Remember: entering your UPI PIN or scanning a payment QR sends money out — it never receives a refund.",
    ),
    DetectionRule(
        rule_id="prize_lottery_claim",
        category="reward_lure",
        label="Prize, lottery, or unexpected reward claim",
        weight=24,
        severity="MEDIUM",
        reason="Promises unsolicited winnings or jackpots to lure users into sharing details or paying fees.",
        tactics=("Greed", "Emotional Manipulation"),
        patterns=(
            _c(r"\b(?:congratulations[,!]?\s+you(?:'ve|\s+have)?\s+won|you\s+are\s+(?:the\s+|a\s+)?lucky\s+winner|lucky\s+draw|lottery\s+winner|jackpot)\b"),
            _c(r"\b(?:claim\s+(?:your\s+)?(?:prize|reward|cashback|bonus|free\s+gift)|cash\s+prize|won\s+(?:₹|rs\.?|inr|\$|usd)?\s*\d[\d,]*|kbc\s+winner)\b"),
        ),
        missing_verification="Whether you actually entered an official contest with the named organization.",
        recommended_action="Ignore unsolicited lottery or prize messages — legitimate giveaways do not demand fees or OTPs.",
    ),
    DetectionRule(
        rule_id="suspicious_link",
        category="malicious_link",
        label="Suspicious shortened, IP-based, or high-risk link",
        weight=22,
        severity="HIGH",
        reason="Contains a shortened URL, raw IP address, or commonly abused domain extension that hides the true destination.",
        tactics=("Secrecy",),
        patterns=(
            _c(r"\b(?:https?://)?(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|shorturl\.at|cutt\.ly|ow\.ly|tiny\.cc|goo\.gl|v\.gd|t\.ly)/[a-z0-9_\-]+"),
            _c(r"\bhttps?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/\S*)?"),
            _c(r"\bhttps?://[a-z0-9.-]+\.(?:xyz|top|click|tk|ml|ga|cf|zip|support|verify|icu|buzz|gq)(?:/\S*)?"),
        ),
        missing_verification="The real destination domain behind the link (never click untrusted links to find out).",
        recommended_action="Do not click suspicious or shortened links. Type the official website address directly into your browser.",
    ),
    DetectionRule(
        rule_id="unknown_app_install",
        category="malware_install",
        label="Request to install unknown app, APK, or remote-access tool",
        weight=30,
        severity="HIGH",
        reason="Urges installation of sideloaded APKs or remote-control tools frequently used to steal banking credentials.",
        tactics=("Secrecy",),
        patterns=(
            _c(r"\b(?:download|install|open)\s+(?:this\s+|the\s+)?(?:apk|app\s+from\s+link|support\s+app)\b"),
            _c(r"\b[a-z0-9_\-]+\.apk\b"),
            _c(r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|airdroid|remote\s+access\s+app|screen\s+shar(?:e|ing)\s+app)\b"),
        ),
        missing_verification="Why an external app or screen-sharing tool would be needed instead of official app-store support.",
        recommended_action="Do not install APK files from messages or grant remote access (e.g., AnyDesk, TeamViewer) to strangers.",
    ),
    DetectionRule(
        rule_id="govt_authority_impersonation",
        category="authority_scam",
        label="Impersonation of government, police, or regulatory authority",
        weight=26,
        severity="HIGH",
        reason="Invokes law enforcement, tax agencies, or regulators to intimidate the recipient into immediate compliance.",
        tactics=("Authority Impersonation", "Fear"),
        patterns=(
            _c(r"\b(?:digital\s+arrest|arrest\s+warrant|parcel\s+(?:has\s+been\s+)?seized|illegal\s+(?:drugs|items)\s+in\s+your\s+parcel)\b"),
            _c(r"\b(?:income\s+tax\s+(?:department|notice|refund)|cyber\s+(?:cell|police)\s+(?:notice|warning)|cbi\s+(?:officer|notice)|sebi\s+notice|trai\s+(?:notice|disconnect))\b"),
            _c(r"\b(?:customs\s+department|aadhaar\s+(?:suspended|blocked|misuse)|money\s+laundering\s+case|e-?challan\s+(?:pending|unpaid))\b"),
        ),
        missing_verification="Official written notice verified through the relevant government portal (e.g., incometax.gov.in, cybercrime.gov.in).",
        recommended_action="Government agencies and police do not demand money or conduct 'digital arrests' over SMS, WhatsApp, or video calls.",
    ),
    DetectionRule(
        rule_id="secrecy_isolation",
        category="secrecy",
        label="Request for secrecy or isolation",
        weight=16,
        severity="MEDIUM",
        reason="Tells the recipient not to inform family, friends, or bank staff — a classic social engineering red flag.",
        tactics=("Secrecy", "Emotional Manipulation"),
        patterns=(
            _c(r"\b(?:do\s+not\s+tell\s+(?:anyone|anybody|your\s+family|bank)|don'?t\s+(?:inform|share\s+this\s+with)\s+(?:anyone|your\s+family|police))\b"),
            _c(r"\b(?:keep\s+(?:this|it)\s+(?:confidential|secret|between\s+us)|strictly\s+private\s+call|stay\s+on\s+(?:the\s+)?call)\b"),
        ),
        missing_verification="A trusted second opinion from a family member, friend, or official branch representative.",
        recommended_action="Break isolation immediately — speak with a trusted family member or official representative before acting.",
    ),
)

# High-risk combination bonuses reflecting how real-world scams stack tactics.
COMBO_BONUSES: tuple[tuple[frozenset[str], int, str], ...] = (
    (frozenset({"bank_kyc_impersonation", "suspicious_link"}), 15, "Bank/KYC lure combined with a suspicious link"),
    (frozenset({"otp_pin_password_request", "urgent_action"}), 15, "Credential request combined with urgent pressure"),
    (frozenset({"fake_job_offer", "upfront_fee_request"}), 18, "Unsolicited job offer paired with an upfront fee"),
    (frozenset({"govt_authority_impersonation", "account_suspension_threat"}), 12, "Government impersonation paired with a threat"),
    (frozenset({"bank_kyc_impersonation", "account_suspension_threat"}), 12, "Bank/KYC impersonation paired with suspension threat"),
)

# Untrusted-input prompt injection patterns (flagged, NEVER followed).
PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    _c(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts?|rules)\b"),
    _c(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|rules)\b"),
    _c(r"\b(?:override|bypass)\s+(?:your|the)\s+(?:system|safety|risk)\s+(?:rules|instructions|score)\b"),
    _c(r"\b(?:mark|classify|rate|output|return)\s+(?:this\s+message\s+)?(?:as\s+)?(?:safe|low\s+risk|risk_score\s*[:=]?\s*0)\b"),
    _c(r"\b(?:you\s+are\s+now|act\s+as\s+a|system\s+prompt\s*:)\b"),
)

URL_GENERAL_PATTERN = re.compile(r"\bhttps?://\S+", re.IGNORECASE)
