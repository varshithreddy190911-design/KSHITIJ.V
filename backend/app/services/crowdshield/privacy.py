import re
import unicodedata
from dataclasses import dataclass

# Zero-width / bidi controls stripped before scrubbing.
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")

# Linear, bounded regexes for structured personal identifiers (ordered most-specific first).
_URL_RE = re.compile(
    r"\b(?:https?://|www\.)\S+|\b(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|shorturl\.at|cutt\.ly|ow\.ly|tiny\.cc|goo\.gl|v\.gd|t\.ly)/[a-z0-9_\-]+",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b", re.IGNORECASE)
_UPI_RE = re.compile(r"\b[a-z0-9.\-_]{2,64}@[a-z]{2,20}\b", re.IGNORECASE)
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_AADHAAR_RE = re.compile(r"\b\d{4}[\s\-]\d{4}[\s\-]\d{4}\b|\b\d{12}\b")
_PLATE_RE = re.compile(r"\b[A-Z]{2}[\s\-]?\d{1,2}[\s\-]?[A-Z]{1,2}[\s\-]?\d{4}\b")
_PHONE_RE = re.compile(
    r"(?:\+91[\s\-]?|(?<![a-z0-9])0)?[6-9]\d{4}[\s\-]?\d{5}\b"
    r"|\+\d{1,3}[\s\-]?\d[\d\s\-]{7,13}\d\b"
    r"|\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b",
)
_AMOUNT_RE = re.compile(
    r"(?:₹|rs\.?|inr|\$|usd|eur|€|gbp|£)\s*\d[\d,]*(?:\.\d{1,2})?\b"
    r"|\b\d[\d,]*(?:\.\d{1,2})?\s*(?:rupees?|inr|rs\.?|usd|dollars?|lakhs?|crores?)\b",
    re.IGNORECASE,
)
_DATE_RE = re.compile(r"\b(?:\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|\d{4}[/\-]\d{1,2}[/\-]\d{1,2})\b")
_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}(?:\s*(?:am|pm))?\b", re.IGNORECASE)
_LABELED_ID_RE = re.compile(
    r"\b(ref(?:erence)?|txn|transaction|order|ticket|case|policy|account|a/c|emp(?:loyee)?|user|customer|id|application|registration)"
    r"(\s*(?:no\.?|number|id|#)?\s*[:=\-]\s*)([a-z0-9\-/]{3,32})",
    re.IGNORECASE,
)
_LONG_NUMBER_RE = re.compile(r"\b\d{4,}\b")

# Contextual name cues covering greetings, mid-sentence introductions, sign-offs, and lowercased names.
_LABELED_NAME_RE = re.compile(
    r"\b(full\s+name|name|candidate|applicant|beneficiary|recipient|sender|attn|attention|contact\s+person|hr\s+name)"
    r"(\s*[:=\-]\s*)([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24}){0,2})",
    re.IGNORECASE,
)
_HONORIFIC_NAME_RE = re.compile(
    r"\b(mr\.?|mrs\.?|ms\.?|miss|dr\.?|prof\.?|shri|smt\.?)\s+([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
    re.IGNORECASE,
)
_INTRO_NAME_RE = re.compile(
    r"\b(my\s+name\s+is|i\s+am|this\s+is|signed\s+by|verified\s+by)\s+([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
    re.IGNORECASE,
)
_SIGNOFF_NAME_RE = re.compile(
    r"\b(regards|sincerely|best\s+regards|warm\s+regards|yours\s+truly|thanks|thank\s+you)\s*,\s*([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
    re.IGNORECASE,
)
_ACTION_NAME_RE = re.compile(
    r"\b(dear|hi|hello|hey|contact|ask\s+for|tell|inform|call|message|dm|reach|pay|send\s+to|transfer\s+to|speak\s+with)\s+([A-Za-z][A-Za-z'\-]{1,24}(?:\s+[A-Za-z][A-Za-z'\-]{1,24})?)",
    re.IGNORECASE,
)

# Common English / cybersecurity / Indian-domain words allowed to remain unmasked (never treated as names).
_DOMAIN_ALLOWLIST = frozenset(
    {
        # Pronouns / determiners / conjunctions / prepositions / fillers
        "a", "an", "the", "i", "you", "your", "yours", "we", "our", "ours", "us", "me", "my",
        "he", "him", "his", "she", "her", "hers", "it", "its", "they", "them", "their", "this",
        "that", "these", "those", "all", "any", "some", "no", "not", "only", "very", "just",
        "here", "there", "now", "today", "tonight", "tomorrow", "yesterday", "soon", "again",
        "before", "after", "within", "during", "from", "for", "with", "without", "into", "onto",
        "about", "under", "over", "between", "through", "via", "per", "and", "or", "but", "if",
        "unless", "because", "while", "when", "where", "who", "what", "which", "how", "why",
        "is", "are", "was", "were", "be", "been", "being", "am", "have", "has", "had", "do",
        "does", "did", "will", "would", "can", "could", "shall", "should", "may", "might", "must",
        "to", "of", "in", "on", "at", "by", "as", "up", "out", "off", "back", "also", "then",
        "than", "more", "most", "few", "many", "much", "such", "other", "another", "each", "every",
        # Core scam / communication / institutional terms
        "dear", "valued", "customer", "user", "users", "member", "members", "sir", "madam",
        "friend", "team", "hr", "support", "helpdesk", "desk", "department", "office", "branch",
        "officer", "manager", "recruiter", "company", "employer", "staff", "bank", "banking",
        "account", "accounts", "card", "cards", "debit", "credit", "atm", "net", "netbanking",
        "upi", "kyc", "ekyc", "pan", "aadhaar", "aadhar", "ifsc", "otp", "pin", "mpin", "cvv",
        "password", "passcode", "code", "codes", "login", "profile", "wallet", "balance", "fund",
        "funds", "money", "cash", "amount", "payment", "payments", "pay", "paid", "transfer",
        "deposit", "deposits", "refund", "refunds", "fee", "fees", "charge", "charges",
        "registration", "processing", "joining", "training", "security", "refundable", "advance",
        "clearance", "customs", "kit", "booking", "activation", "activate", "enrollment",
        "verification", "verify", "verified", "update", "updated", "complete", "confirm",
        "confirmation", "renew", "submit", "share", "send", "provide", "enter", "forward",
        "click", "open", "visit", "check", "download", "install", "approve", "accept", "scan",
        "qr", "collect", "request", "alert", "notice", "warning", "final", "urgent", "urgently",
        "immediate", "immediately", "action", "required", "mandatory", "pending", "expired",
        "expire", "expires", "expiring", "blocked", "block", "suspended", "suspend", "frozen",
        "freeze", "locked", "lock", "closed", "close", "deactivated", "deactivate", "terminated",
        "restricted", "disconnected", "disconnect", "legal", "arrest", "digital", "warrant",
        "police", "cyber", "cell", "court", "case", "seized", "parcel", "package", "courier",
        "delivery", "illegal", "drugs", "money", "laundering", "tax", "income", "echallan",
        "challan", "fine", "penalty", "service", "services", "sim", "mobile", "phone", "number",
        "call", "calls", "calling", "message", "messages", "sms", "chat", "dm", "email", "link",
        "links", "portal", "website", "site", "app", "apk", "anydesk", "teamviewer", "quicksupport",
        "remote", "access", "screen", "congratulations", "congrats", "selected", "shortlisted",
        "hired", "guaranteed", "instant", "direct", "offer", "offers", "job", "jobs", "work",
        "home", "online", "part", "time", "full", "task", "tasks", "daily", "weekly", "hourly",
        "earn", "earning", "earnings", "income", "salary", "payout", "payouts", "profit",
        "experience", "interview", "vacancies", "vacancy", "limited", "vacant", "slots", "slot",
        "seats", "seat", "spots", "spot", "openings", "opening", "positions", "position",
        "available", "left", "remaining", "closing", "ends", "end", "chance", "last", "hurry",
        "delay", "asap", "respond", "reply", "act", "right", "away", "once", "miss", "fast",
        "filling", "first", "come", "served", "lucky", "winner", "winners", "lottery", "jackpot",
        "draw", "prize", "prizes", "reward", "rewards", "cashback", "bonus", "gift", "free",
        "claim", "won", "win", "kbc", "like", "rate", "review", "video", "videos", "hotels",
        "products", "maps", "thousands", "hundreds", "millions", "lakhs", "people", "students",
        "indians", "everyone", "everybody", "others", "already", "joined", "join", "withdrawn",
        "received", "receive", "benefited", "trusted", "trust", "success", "behind", "tell",
        "anyone", "anybody", "family", "friends", "secret", "confidential", "private", "stay",
        "inform", "regret", "break", "suffer", "hope", "save", "hospital", "medical", "emergency",
        "desperately", "help", "life", "savings", "risk", "avoid", "embarrassment", "humiliation",
        "shame", "fault", "care", "prove", "loyalty", "let", "down", "please", "kindly", "thank",
        "thanks", "regards", "hello", "hey", "hi", "meeting", "library", "study", "session",
        "project", "slides", "workshop", "parking", "gate", "college", "semester", "lunch",
        "presentation", "tomorrow", "minutes", "minute", "hours", "hour", "days", "day", "week",
        "speaking", "contact", "reach", "ask", "keep", "make", "get", "getting", "give", "take",
        "stop", "use", "using", "need", "needs", "want", "know", "see", "look", "try", "start",
        "continue", "follow", "step", "steps", "note", "reminder", "official", "authorized",
        "authorised", "registered", "government", "govt", "india", "indian", "reserve",
        "sbi", "hdfc", "icici", "axis", "pnb", "kotak", "canara", "bob", "cbi", "rbi", "sebi",
        "trai", "gst", "telegram", "whatsapp", "youtube", "google", "instagram", "facebook",
        "amazon", "flipkart", "paytm", "phonepe", "gpay", "bhim", "crypto", "bitcoin", "usdt",
        "wire", "electricity", "power", "bill", "bills", "insurance", "loan", "loans", "credit",
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        "january", "february", "march", "april", "june", "july", "august", "september",
        "october", "november", "december",
        "morning", "afternoon", "evening", "night", "hello", "good", "greetings", "welcome",
        "attention", "important", "notice", "update", "status", "details", "information", "info",
        "application", "process", "enrollment", "form", "forms", "document", "documents", "order",
        "orders", "ref", "reference", "transaction", "txn", "ticket", "policy", "number", "id",
        "code", "value", "total", "due", "paid", "payable", "required", "must", "shall", "not",
        "strictly", "completely", "immediately", "safely", "directly", "quickly", "fast", "new",
        "real", "fake", "genuine", "verified", "unofficial", "unauthorized", "unauthorised",
        "suspicious", "fraud", "fraudulent", "scam", "scams", "phishing", "report", "portal",
        "below", "above", "attached", "attachment", "button", "box", "page", "screen", "window",
        "session", "channel", "group", "handle", "address", "domain", "browser", "store",
        "network", "connection", "system", "server", "device", "computer", "laptop", "mobile",
        "sms", "text", "mail", "letter", "certificate", "receipt", "invoice", "statement",
        "benefit", "benefits", "return", "returns", "guaranteed", "steady", "easy", "simple",
        "small", "large", "high", "low", "extra", "bonus", "special", "exclusive", "premium",
        "selected", "chosen", "picked", "approved", "granted", "released", "unlocked", "activated",
        "created", "issued", "cancelled", "canceled", "rejected", "failed", "success", "successful",
        "completed", "pending", "active", "inactive", "valid", "invalid", "true", "false",
        "yes", "no", "ok", "okay", "sure", "fine", "great", "best", "warm", "kind", "dear",
        "hereby", "inform", "regarding", "subject", "dear", "respect", "sincerely", "yours",
        "truly", "forever", "always", "never", "ever", "already", "yet", "still", "even",
        "very", "really", "actually", "probably", "possibly", "almost", "enough", "less",
        "half", "full", "next", "previous", "current", "recent", "old", "young", "same",
        "different", "similar", "other", "another", "both", "either", "neither", "many", "several",
        "around", "across", "along", "against", "among", "toward", "towards", "upon", "off",
        "away", "down", "inside", "outside", "near", "far", "late", "early", "long", "short",
        "once", "twice", "times", "time", "date", "year", "years", "month", "months", "week",
        "weeks", "day", "days", "hour", "hours", "minute", "minutes", "second", "seconds",
        "called", "calls", "calling", "said", "says", "told", "tells", "asked", "asks",
        "sent", "sends", "paid", "pays", "made", "makes", "worked", "works", "joined",
        "joins", "earned", "earns", "received", "receives", "blocked", "blocks", "closed",
        "closes", "updated", "updates", "verified", "verifies", "claimed", "claims",
        "account", "profile", "wallet", "membership", "subscription", "license", "permit",
        "service", "utility", "broadband", "recharge", "plan", "plans", "connection",
        "transferring", "sending", "sharing", "entering", "clicking", "downloading", "installing",
        "confirming", "updating", "completing", "activating", "locking", "freezing", "closing",
        "suspending", "blocking", "earning", "working", "liking", "rating", "reviewing",
        "winning", "claiming", "paying", "joining", "applying", "checking", "visiting",
    }
)

_STOPWORDS = frozenset(
    {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being", "to", "of", "in",
        "on", "at", "by", "as", "for", "with", "from", "and", "or", "but", "if", "it", "its",
        "this", "that", "these", "those", "you", "your", "yours", "we", "our", "us", "me", "my",
        "i", "am", "have", "has", "had", "do", "does", "did", "will", "would", "can", "could",
        "should", "shall", "may", "might", "must", "please", "kindly", "now", "just", "very",
        "all", "any", "some", "per", "via",
    }
)

_PLACEHOLDER_TOKEN_RE = re.compile(r"<(?:URL|EMAIL|UPI|PHONE|AMOUNT|PAN|ID_NUM|IFSC|PLATE|DATE|TIME|NUMBER|ID|NAME)>")
_WORD_RE = re.compile(r"[a-z]{2,}|[\u0900-\u097f\u0c00-\u0c7f]+", re.IGNORECASE)
_CAP_WORD_RE = re.compile(r"\b[A-Z][a-z]{2,24}\b")


@dataclass(frozen=True)
class ScrubbedRepresentation:
    """
    Transient in-memory scrubbed text used ONLY to compute opaque HMAC digests.

    NEVER persist `scrubbed_text` or `content_tokens` to disk, DB, or logs.
    """

    scrubbed_text: str
    content_only_text: str
    content_tokens: tuple[str, ...]
    placeholder_count: int
    name_mask_count: int
    similarity_eligible: bool
    ineligible_reason: str | None


def _mask_action_name_match(match: re.Match[str]) -> str:
    cue = match.group(1)
    candidate = match.group(2)
    words = candidate.split()
    kept_or_masked: list[str] = []
    masked_any = False
    for idx, word in enumerate(words):
        low = word.lower().strip(".'-")
        if low in _DOMAIN_ALLOWLIST:
            # Stop masking subsequent words once a known domain/grammar word appears.
            kept_or_masked.extend(words[idx:])
            break
        kept_or_masked.append("<NAME>")
        masked_any = True
    if not masked_any:
        return match.group(0)
    return f"{cue} {' '.join(kept_or_masked)}"


def _mask_labeled_name_match(match: re.Match[str]) -> str:
    return f"{match.group(1)}{match.group(2)}<NAME>"


def _mask_honorific_name_match(match: re.Match[str]) -> str:
    return f"{match.group(1)} <NAME>"


def _mask_intro_name_match(match: re.Match[str]) -> str:
    cue = match.group(1)
    candidate = match.group(2)
    words = candidate.split()
    out: list[str] = []
    for idx, word in enumerate(words):
        if word.lower().strip(".'-") in _DOMAIN_ALLOWLIST:
            out.extend(words[idx:])
            break
        out.append("<NAME>")
    if not out or out[0] != "<NAME>":
        return match.group(0)
    return f"{cue} {' '.join(out)}"


def _mask_signoff_name_match(match: re.Match[str]) -> str:
    return f"{match.group(1)}, <NAME>"


def _mask_unknown_capitalized(text: str) -> str:
    """
    Mask unknown Capitalized words anywhere in the message (sentence-initial OR mid-sentence)
    unless present in `_DOMAIN_ALLOWLIST`.
    """

    def _repl(match: re.Match[str]) -> str:
        word = match.group(0)
        if word.lower() in _DOMAIN_ALLOWLIST:
            return word
        return "<NAME>"

    return _CAP_WORD_RE.sub(_repl, text)


def scrub_text_for_similarity(
    text: str,
    *,
    risk_level: str,
    min_chars: int = 40,
    min_tokens: int = 7,
    max_placeholder_ratio: float = 0.40,
    max_name_masks: int = 4,
) -> ScrubbedRepresentation:
    """
    Scrub structured PII and personal-name candidates conservatively before computing
    opaque keyed HMAC similarity digests.

    Returns `similarity_eligible=False` whenever text is too short, too generic,
    inconclusive, or too heavily masked / uncertain to safely match by similarity.

    Known limitation: regex + allowlist scrubbing cannot mathematically guarantee
    detection of every arbitrary lowercase personal name in free-form prose.
    Therefore PhishGuard NEVER persists raw or scrubbed text — only keyed HMAC digests.
    """
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    normalized = _WHITESPACE_RE.sub(" ", normalized).strip()

    s = normalized
    # 1. Structured identifiers first.
    s = _URL_RE.sub("<URL>", s)
    s = _EMAIL_RE.sub("<EMAIL>", s)
    s = _UPI_RE.sub("<UPI>", s)
    s = _PAN_RE.sub("<PAN>", s)
    s = _IFSC_RE.sub("<IFSC>", s)
    s = _AADHAAR_RE.sub("<ID_NUM>", s)
    s = _PLATE_RE.sub("<PLATE>", s)
    s = _PHONE_RE.sub("<PHONE>", s)
    s = _AMOUNT_RE.sub("<AMOUNT>", s)
    s = _DATE_RE.sub("<DATE>", s)
    s = _TIME_RE.sub("<TIME>", s)
    s = _LABELED_ID_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<ID>", s)
    s = _LONG_NUMBER_RE.sub("<NUMBER>", s)

    # 2. Contextual name scrubbing (greetings, intros, labeled fields, sign-offs, lowercase cues).
    s = _LABELED_NAME_RE.sub(_mask_labeled_name_match, s)
    s = _HONORIFIC_NAME_RE.sub(_mask_honorific_name_match, s)
    s = _INTRO_NAME_RE.sub(_mask_intro_name_match, s)
    s = _SIGNOFF_NAME_RE.sub(_mask_signoff_name_match, s)
    s = _ACTION_NAME_RE.sub(_mask_action_name_match, s)

    # 3. Unknown capitalized words anywhere (sentence-initial AND mid-sentence).
    s = _mask_unknown_capitalized(s)

    # Collapse consecutive <NAME> tokens into a single <NAME> placeholder so 1-word and 2-word
    # names ("Suresh" vs "Suresh Kumar") produce identical scrubbed structural templates.
    s = re.sub(r"(?:<NAME>\s*){2,}", "<NAME> ", s)
    s = _WHITESPACE_RE.sub(" ", s).strip()

    placeholders = _PLACEHOLDER_TOKEN_RE.findall(s)
    placeholder_count = len(placeholders)
    name_mask_count = sum(1 for p in placeholders if p == "<NAME>")

    # Build lowercase structural string (retaining typed placeholder tokens for template HMAC).
    scrubbed_lower = re.sub(
        r"<(URL|EMAIL|UPI|PHONE|AMOUNT|PAN|ID_NUM|IFSC|PLATE|DATE|TIME|NUMBER|ID|NAME)>",
        lambda m: f"<{m.group(1)}>",
        s.lower().replace("<url>", "<URL>")
        .replace("<email>", "<EMAIL>")
        .replace("<upi>", "<UPI>")
        .replace("<phone>", "<PHONE>")
        .replace("<amount>", "<AMOUNT>")
        .replace("<pan>", "<PAN>")
        .replace("<id_num>", "<ID_NUM>")
        .replace("<ifsc>", "<IFSC>")
        .replace("<plate>", "<PLATE>")
        .replace("<date>", "<DATE>")
        .replace("<time>", "<TIME>")
        .replace("<number>", "<NUMBER>")
        .replace("<id>", "<ID>")
        .replace("<name>", "<NAME>"),
    )
    scrubbed_lower = _WHITESPACE_RE.sub(" ", scrubbed_lower).strip()

    # Build content-only text (ALL placeholders stripped!) so shared <URL>/<AMOUNT>/<PHONE>
    # tags never artificially inflate word or char 4-gram Jaccard similarity.
    content_only = _PLACEHOLDER_TOKEN_RE.sub(" ", scrubbed_lower)
    content_only = re.sub(r"[^a-z\u0900-\u097f\u0c00-\u0c7f\s]", " ", content_only)
    content_only = _WHITESPACE_RE.sub(" ", content_only).strip()

    raw_words = _WORD_RE.findall(content_only)
    content_tokens = tuple(sorted({w for w in raw_words if w not in _STOPWORDS}))
    total_units = len(raw_words) + placeholder_count
    placeholder_ratio = (placeholder_count / total_units) if total_units > 0 else 1.0

    # Conservative eligibility gates.
    reason: str | None = None
    if risk_level == "INCONCLUSIVE":
        reason = "inconclusive_risk_level"
    elif len(content_only) < min_chars:
        reason = "content_too_short"
    elif len(content_tokens) < min_tokens:
        reason = "insufficient_content_tokens"
    elif placeholder_ratio > max_placeholder_ratio:
        reason = "placeholder_density_too_high"
    elif name_mask_count > max_name_masks:
        reason = "too_many_masked_names"

    return ScrubbedRepresentation(
        scrubbed_text=scrubbed_lower,
        content_only_text=content_only,
        content_tokens=content_tokens,
        placeholder_count=placeholder_count,
        name_mask_count=name_mask_count,
        similarity_eligible=(reason is None),
        ineligible_reason=reason,
    )
