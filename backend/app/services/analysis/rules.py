import re
from dataclasses import dataclass

from app.schemas.scan import SeverityLevel


@dataclass(frozen=True)
class TacticTemplate:
    """Metadata describing a Scam DNA psychological manipulation tactic."""

    name: str
    explanation: str


TACTIC_TEMPLATES: dict[str, TacticTemplate] = {
    "Greed & Rewards": TacticTemplate(
        name="Greed & Rewards",
        explanation="Promises unusually easy money, prizes, instant selection, or rewards to entice quick action.",
    ),
    "Advance Payment Trap": TacticTemplate(
        name="Advance Payment Trap",
        explanation="Demands upfront fees, deposits, or unexpected payments before unlocking a job, prize, refund, or account.",
    ),
    "Urgency & Pressure": TacticTemplate(
        name="Urgency & Pressure",
        explanation="Creates artificial time pressure so you react quickly before verifying.",
    ),
    "Scarcity & FOMO": TacticTemplate(
        name="Scarcity & FOMO",
        explanation="Claims limited vacancies, slots, or offers to trigger fear of missing out and rush decisions.",
    ),
    "Fear & Threat": TacticTemplate(
        name="Fear & Threat",
        explanation="Uses threats of blocking, penalties, arrest, or loss to override careful judgment.",
    ),
    "Authority Impersonation": TacticTemplate(
        name="Authority Impersonation",
        explanation="Pretends to be a bank, government agency, police officer, or official body to gain instant trust.",
    ),
    "Secrecy & Isolation": TacticTemplate(
        name="Secrecy & Isolation",
        explanation="Pressures you to hide the conversation from family/officials or move to private messaging apps.",
    ),
    "Credential Theft": TacticTemplate(
        name="Credential Theft",
        explanation="Directly asks for OTPs, PINs, CVVs, passwords, or secret verification codes.",
    ),
    "Emotional Manipulation": TacticTemplate(
        name="Emotional Manipulation",
        explanation="Exploits guilt, loyalty, panic, trust, or personal emergencies to cloud critical thinking.",
    ),
    "Social Proof": TacticTemplate(
        name="Social Proof",
        explanation="Claims crowds of others already joined, won, or got paid to make an offer look trustworthy.",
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
        tactics=("Urgency & Pressure",),
        patterns=(
            _c(r"\b(?:immediate\s+activation|activate\s+immediately|immediate\s+action\s+required)\b"),
            _c(r"\b(?:urgent|urgently|act\s+now|immediately|right\s+away|right\s+now|final\s+warning|last\s+chance|hurry(?:\s+up)?|without\s+delay|at\s+once)\b"),
            _c(r"\bimmediate(?!\s+(?:feedback|family|supervisor|manager|boss|area|vicinity|neighborhood|neighbourhood|neighbor|neighbour|future|past|context|colleague|relative|relatives|concern|effect|availability|needs|team|surroundings|environment|plans?|steps?|goals?))\b"),
            _c(r"\b(?:within\s+\d+\s*(?:min(?:ute)?s?|hrs?|hours?|days?)|expires?\s+(?:today|tonight|soon|immediately|in\s+\d+\s*(?:min(?:ute)?s?|hrs?|hours?))|last\s+date\s+(?:is\s+)?today|today\s+only)\b"),
            _c(r"\b(?:respond\s+asap|do\s+not\s+delay|as\s+soon\s+as\s+possible)\b"),
        ),
        missing_verification="Whether any real deadline exists in your official account portal or app.",
        recommended_action="Pause before acting. Legitimate organizations rarely force instant decisions via text.",
    ),
    DetectionRule(
        rule_id="scarcity_fomo",
        category="scarcity",
        label="Artificial scarcity or fear-of-missing-out cue",
        weight=12,
        severity="LOW",
        reason="Suggests spots, vacancies, or offers are scarce to discourage you from pausing to verify.",
        tactics=("Scarcity & FOMO",),
        patterns=(
            _c(r"\b(?:limited|few)\s+(?:vacanc(?:y|ies)|seats?|slots?|spots?|openings?|positions?|time\s+offer|period\s+offer)(?:\s+(?:available|left|remaining|only))?\b"),
            _c(r"\bonly\s+\d+\s+(?:vacanc(?:y|ies)|seats?|slots?|spots?|openings?|positions?)\s*(?:available|left|remaining)?\b"),
            _c(r"\b(?:first\s+come[, ]+first\s+served|closing\s+soon|offer\s+ends?\s+(?:today|tonight|soon)|don'?t\s+miss\s+out|spots?\s+are\s+filling\s+fast|before\s+slots?\s+fill)\b"),
        ),
        missing_verification="Independent confirmation of genuine openings or deadlines on the official website.",
        recommended_action="Take your time — real employers and services do not force rushed decisions using scarcity pressure.",
    ),
    DetectionRule(
        rule_id="account_suspension_threat",
        category="threat",
        label="Threat of account suspension or blocking",
        weight=22,
        severity="HIGH",
        reason="Threatens account closure, blocking, or legal penalties to trigger panic.",
        tactics=("Fear & Threat",),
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
        severity="MEDIUM",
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
        tactics=("Credential Theft",),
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
        weight=26,
        severity="MEDIUM",
        reason="Promises unusually easy or high daily earnings, remote tasks, or instant selection typical of job scams.",
        tactics=("Greed & Rewards",),
        patterns=(
            _c(r"\b(?:earn|make)\s+(?:₹|rs\.?|inr|\$|usd)?\s*\d[\d,]*\s*(?:per\s+day|daily|a\s+day|every\s+day|weekly|per\s+hour)\b"),
            _c(r"\b(?:guaranteed\s+job|instant\s+job|no\s+(?:experience|interview)\s+required|work\s*[-\s]\s*from\s*[-\s]\s*home\s+(?:job|task|offer|opportunity)|part\s*[-\s]\s*time\s+(?:job|online\s+work))\b"),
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
        severity="LOW",
        reason="Attempts to move the conversation to private messaging apps where impersonation is harder to audit.",
        tactics=("Secrecy & Isolation",),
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
        weight=28,
        severity="HIGH",
        reason="Asks the recipient to pay money upfront to unlock a job, prize, refund, loan, or parcel.",
        tactics=("Advance Payment Trap",),
        patterns=(
            _c(r"\b(?:pay|transfer|deposit|send)\s+(?:₹|rs\.?|inr|\$|usd)?\s*\d[\d,]*(?:\s+(?:registration|processing|joining|training|clearance|customs|kit|activation|booking|security|refundable|advance)\s+(?:fees?|deposits?|payments?|charges?)|\s+(?:to\s+(?:confirm|unlock|release|claim|activate|receive|complete|start)|first))\b"),
            _c(r"\b(?:registration|processing|joining|training|clearance|customs|kit|activation|booking|enrollment|verification)\s+(?:fees?|charges?)\b"),
            _c(r"\b(?:security|refundable|booking)\s+deposits?\b|\badvance\s+payments?\b"),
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
        tactics=("Advance Payment Trap",),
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
        tactics=("Greed & Rewards",),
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
        # Kept intentionally separate from Secrecy & Isolation (technical risk signal, not social isolation).
        tactics=(),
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
        # Technical malware/compromise indicator — avoids fabricating a psychological tactic without explicit cue.
        tactics=(),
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
        tactics=("Authority Impersonation", "Fear & Threat"),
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
        tactics=("Secrecy & Isolation",),
        patterns=(
            _c(r"\b(?:do\s+not\s+tell\s+(?:anyone|anybody|your\s+family|bank)|don'?t\s+(?:inform|share\s+this\s+with)\s+(?:anyone|your\s+family|police))\b"),
            _c(r"\b(?:keep\s+(?:this|it)\s+(?:confidential|secret|between\s+us)|strictly\s+private\s+call|stay\s+on\s+(?:the\s+)?call)\b"),
        ),
        missing_verification="A trusted second opinion from a family member, friend, or official branch representative.",
        recommended_action="Break isolation immediately — speak with a trusted family member or official representative before acting.",
    ),
    DetectionRule(
        rule_id="emotional_manipulation",
        category="emotional_manipulation",
        label="Emotional manipulation or guilt/emergency coercion",
        weight=16,
        severity="MEDIUM",
        reason="Uses guilt, trust appeals, shame, or personal emergency stories to override skeptical judgment.",
        tactics=("Emotional Manipulation",),
        patterns=(
            _c(r"\b(?:you\s+will\s+regret|don'?t\s+break\s+(?:my|our)\s+trust|we\s+trusted\s+you|your\s+family\s+will\s+suffer|last\s+hope|save\s+your\s+family)\b"),
            _c(r"\b(?:hospital\s+emergency|medical\s+emergency\s+(?:need|help)|desperately\s+need\s+(?:money|help|funds)|life\s+savings\s+at\s+risk|avoid\s+(?:embarrassment|humiliation|shame)|it'?s?\s+your\s+fault)\b"),
            _c(r"\b(?:do\s+you\s+not\s+care|prove\s+your\s+loyalty|don'?t\s+let\s+(?:me|us)\s+down)\b"),
        ),
        missing_verification="Direct voice or in-person confirmation with the person or a trusted family member.",
        recommended_action="Pause when a message triggers strong emotion — verify urgent pleas using a separate known phone number.",
    ),
    DetectionRule(
        rule_id="social_proof",
        category="social_proof",
        label="Social proof or bandwagon persuasion claim",
        weight=12,
        severity="LOW",
        reason="Claims crowds of other people already joined, won, or earned money to create false legitimacy.",
        tactics=("Social Proof",),
        patterns=(
            _c(r"\b(?:thousands|hundreds|millions|lakhs?)\s+(?:of\s+)?(?:people|users|students|indians|members|employees|winners)\s+(?:have\s+)?(?:already\s+)?(?:earned|joined|won|received|withdrawn|benefited|trusted)\b"),
            _c(r"\b(?:everyone|everybody|others)\s+(?:is|are)\s+(?:already\s+)?(?:earning|joining|making\s+money|getting\s+paid|withdrawing)\b"),
            _c(r"\b(?:already\s+paid\s+out|verified\s+by\s+\d[\d,+]*\s+(?:users|people|customers)|don'?t\s+be\s+left\s+behind|\d{2,3}%\s+success\s+rate|joined\s+today\s+and\s+earned)\b"),
        ),
        missing_verification="Independent, verifiable reviews outside the sender's own message or private group.",
        recommended_action="Ignore unverifiable crowd claims or screenshots of payouts — they are frequently fabricated.",
    ),
)

# High-risk combination bonuses reflecting how real-world scams stack tactics.
COMBO_BONUSES: tuple[tuple[frozenset[str], int, str], ...] = (
    (frozenset({"bank_kyc_impersonation", "suspicious_link"}), 15, "Bank/KYC lure combined with a suspicious link"),
    (frozenset({"otp_pin_password_request", "urgent_action"}), 15, "Credential request combined with urgent pressure"),
    (frozenset({"fake_job_offer", "upfront_fee_request"}), 14, "Unsolicited job offer paired with an upfront fee"),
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
