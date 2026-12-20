import 'package:unorm_dart/unorm_dart.dart' as unorm;

final RegExp _zeroWidthRe = RegExp(
  r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]',
);
final RegExp _whitespaceRe = RegExp(r'\s+');

final RegExp _urlRe = RegExp(
  r'\b(?:https?://|www\.)\S+|\b(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|shorturl\.at|cutt\.ly|ow\.ly|tiny\.cc|goo\.gl|v\.gd|t\.ly)/[a-z0-9_\-]+',
  caseSensitive: false,
);
final RegExp _emailRe = RegExp(
  r'\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b',
  caseSensitive: false,
);
final RegExp _upiRe = RegExp(
  r'\b[a-z0-9.\-_]{2,64}@[a-z]{2,20}\b',
  caseSensitive: false,
);
final RegExp _panRe = RegExp(r'\b[A-Z]{5}\d{4}[A-Z]\b');
final RegExp _ifscRe = RegExp(r'\b[A-Z]{4}0[A-Z0-9]{6}\b');
final RegExp _aadhaarRe = RegExp(r'\b\d{4}[\s\-]\d{4}[\s\-]\d{4}\b|\b\d{12}\b');
final RegExp _plateRe =
    RegExp(r'\b[A-Z]{2}[\s\-]?\d{1,2}[\s\-]?[A-Z]{1,2}[\s\-]?\d{4}\b');
final RegExp _phoneRe = RegExp(
  r'(?:\+91[\s\-]?|(?<![a-z0-9])0)?[6-9]\d{4}[\s\-]?\d{5}\b'
  r'|\+\d{1,3}[\s\-]?\d[\d\s\-]{7,13}\d\b'
  r'|\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b',
  caseSensitive: false,
);
final RegExp _amountRe = RegExp(
  r'(?:₹|rs\.?|inr|\$|usd|eur|€|gbp|£)\s*\d[\d,]*(?:\.\d{1,2})?\b'
  r'|\b\d[\d,]*(?:\.\d{1,2})?\s*(?:rupees?|inr|rs\.?|usd|dollars?|lakhs?|crores?)\b',
  caseSensitive: false,
);
final RegExp _dateRe =
    RegExp(r'\b(?:\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}|\d{4}[/\-]\d{1,2}[/\-]\d{1,2})\b');
final RegExp _timeRe =
    RegExp(r'\b\d{1,2}:\d{2}(?:\s*(?:am|pm))?\b', caseSensitive: false);
final RegExp _labeledIdRe = RegExp(
  r'\b(ref(?:erence)?|txn|transaction|order|ticket|case|policy|account|a/c|emp(?:loyee)?|user|customer|id|application|registration)'
  r'(\s*(?:no\.?|number|id|#)?\s*[:=\-]\s*)([a-z0-9\-/]{3,32})',
  caseSensitive: false,
);
final RegExp _longNumberRe = RegExp(r'\b\d{4,}\b');
final RegExp _labeledNameRe = RegExp(
  r'\b(full\s+name|name|candidate|applicant|beneficiary|recipient|sender|attn|attention|contact\s+person|hr\s+name)'
  r"(\s*[:=\-]\s*)([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24}){0,2})",
  caseSensitive: false,
);
final RegExp _honorificNameRe = RegExp(
  r"\b(mr\.?|mrs\.?|ms\.?|miss|dr\.?|prof\.?|shri|smt\.?)\s+([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
  caseSensitive: false,
);
final RegExp _introNameRe = RegExp(
  r"\b(my\s+name\s+is|i\s+am|this\s+is|signed\s+by|verified\s+by)\s+([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
  caseSensitive: false,
);
final RegExp _signoffNameRe = RegExp(
  r"\b(regards|sincerely|best\s+regards|warm\s+regards|yours\s+truly|thanks|thank\s+you)\s*,\s*([A-Za-z][A-Za-z.'\-]{1,24}(?:\s+[A-Za-z][A-Za-z.'\-]{1,24})?)",
  caseSensitive: false,
);
final RegExp _actionNameRe = RegExp(
  r"\b(dear|hi|hello|hey|contact|ask\s+for|tell|inform|call|message|dm|reach|pay|send\s+to|transfer\s+to|speak\s+with)\s+([A-Za-z][A-Za-z'\-]{1,24}(?:\s+[A-Za-z][A-Za-z'\-]{1,24})?)",
  caseSensitive: false,
);
final RegExp _placeholderTokenRe = RegExp(
  r'<(?:URL|EMAIL|UPI|PHONE|AMOUNT|PAN|ID_NUM|IFSC|PLATE|DATE|TIME|NUMBER|ID|NAME)>',
);
final RegExp _wordRe =
    RegExp(r'[a-z]{2,}|[\u0900-\u097f\u0c00-\u0c7f]+', caseSensitive: false);
final RegExp _capWordRe = RegExp(r'\b[A-Z][a-z]{2,24}\b');

const Set<String> _domainAllowlist = {
  'a', 'an', 'the', 'i', 'you', 'your', 'yours', 'we', 'our', 'ours', 'us', 'me',
  'my', 'he', 'him', 'his', 'she', 'her', 'hers', 'it', 'its', 'they', 'them',
  'their', 'this', 'that', 'these', 'those', 'all', 'any', 'some', 'no', 'not',
  'only', 'very', 'just', 'here', 'there', 'now', 'today', 'tonight', 'tomorrow',
  'yesterday', 'soon', 'again', 'before', 'after', 'within', 'during', 'from',
  'for', 'with', 'without', 'into', 'onto', 'about', 'under', 'over', 'between',
  'through', 'via', 'per', 'and', 'or', 'but', 'if', 'unless', 'because', 'while',
  'when', 'where', 'who', 'what', 'which', 'how', 'why', 'is', 'are', 'was',
  'were', 'be', 'been', 'being', 'am', 'have', 'has', 'had', 'do', 'does', 'did',
  'will', 'would', 'can', 'could', 'shall', 'should', 'may', 'might', 'must',
  'to', 'of', 'in', 'on', 'at', 'by', 'as', 'up', 'out', 'off', 'back', 'also',
  'then', 'than', 'more', 'most', 'few', 'many', 'much', 'such', 'other',
  'another', 'each', 'every', 'dear', 'valued', 'customer', 'user', 'users',
  'member', 'members', 'sir', 'madam', 'friend', 'team', 'hr', 'support',
  'helpdesk', 'desk', 'department', 'office', 'branch', 'officer', 'manager',
  'recruiter', 'company', 'employer', 'staff', 'bank', 'banking', 'account',
  'accounts', 'card', 'cards', 'debit', 'credit', 'atm', 'net', 'netbanking',
  'upi', 'kyc', 'ekyc', 'pan', 'aadhaar', 'aadhar', 'ifsc', 'otp', 'pin', 'mpin',
  'cvv', 'password', 'passcode', 'code', 'codes', 'login', 'profile', 'wallet',
  'balance', 'fund', 'funds', 'money', 'cash', 'amount', 'payment', 'payments',
  'pay', 'paid', 'transfer', 'deposit', 'deposits', 'refund', 'refunds', 'fee',
  'fees', 'charge', 'charges', 'registration', 'processing', 'joining',
  'training', 'security', 'refundable', 'advance', 'clearance', 'customs', 'kit',
  'booking', 'activation', 'activate', 'enrollment', 'verification', 'verify',
  'verified', 'update', 'updated', 'complete', 'confirm', 'confirmation',
  'renew', 'submit', 'share', 'send', 'provide', 'enter', 'forward', 'click',
  'open', 'visit', 'check', 'download', 'install', 'approve', 'accept', 'scan',
  'qr', 'collect', 'request', 'alert', 'notice', 'warning', 'final', 'urgent',
  'urgently', 'immediate', 'immediately', 'action', 'required', 'mandatory',
  'pending', 'expired', 'expire', 'expires', 'expiring', 'blocked', 'block',
  'suspended', 'suspend', 'frozen', 'freeze', 'locked', 'lock', 'closed',
  'close', 'deactivated', 'deactivate', 'terminated', 'restricted',
  'disconnected', 'disconnect', 'legal', 'arrest', 'digital', 'warrant',
  'police', 'cyber', 'cell', 'court', 'case', 'seized', 'parcel', 'package',
  'courier', 'delivery', 'illegal', 'drugs', 'laundering', 'tax', 'income',
  'echallan', 'challan', 'fine', 'penalty', 'service', 'services', 'sim',
  'mobile', 'phone', 'number', 'call', 'calls', 'calling', 'message', 'messages',
  'sms', 'chat', 'dm', 'email', 'link', 'links', 'portal', 'website', 'site',
  'app', 'apk', 'anydesk', 'teamviewer', 'quicksupport', 'remote', 'access',
  'screen', 'congratulations', 'congrats', 'selected', 'shortlisted', 'hired',
  'guaranteed', 'instant', 'direct', 'offer', 'offers', 'job', 'jobs', 'work',
  'home', 'online', 'part', 'time', 'full', 'task', 'tasks', 'daily', 'weekly',
  'hourly', 'earn', 'earning', 'earnings', 'salary', 'payout', 'payouts',
  'profit', 'experience', 'interview', 'vacancies', 'vacancy', 'limited',
  'slots', 'slot', 'seats', 'seat', 'spots', 'spot', 'openings', 'opening',
  'positions', 'position', 'available', 'left', 'remaining', 'closing', 'ends',
  'end', 'chance', 'last', 'hurry', 'delay', 'asap', 'respond', 'reply', 'act',
  'right', 'away', 'once', 'miss', 'fast', 'filling', 'first', 'come', 'served',
  'lucky', 'winner', 'winners', 'lottery', 'jackpot', 'draw', 'prize', 'prizes',
  'reward', 'rewards', 'cashback', 'bonus', 'gift', 'free', 'claim', 'won',
  'win', 'kbc', 'like', 'rate', 'review', 'video', 'videos', 'hotels',
  'products', 'maps', 'thousands', 'hundreds', 'millions', 'lakhs', 'people',
  'students', 'indians', 'everyone', 'everybody', 'others', 'already', 'joined',
  'join', 'withdrawn', 'received', 'receive', 'benefited', 'trusted', 'trust',
  'success', 'behind', 'tell', 'anyone', 'anybody', 'family', 'friends',
  'secret', 'confidential', 'private', 'stay', 'inform', 'regret', 'break',
  'suffer', 'hope', 'save', 'hospital', 'medical', 'emergency', 'help', 'life',
  'savings', 'risk', 'avoid', 'embarrassment', 'humiliation', 'shame', 'fault',
  'care', 'prove', 'loyalty', 'let', 'down', 'please', 'kindly', 'thank',
  'thanks', 'regards', 'hello', 'hey', 'hi', 'meeting', 'library', 'study',
  'session', 'project', 'minutes', 'minute', 'hours', 'hour', 'days', 'day',
  'week', 'contact', 'reach', 'ask', 'keep', 'make', 'get', 'give', 'take',
  'stop', 'use', 'need', 'want', 'know', 'see', 'look', 'try', 'start',
  'continue', 'follow', 'step', 'steps', 'note', 'reminder', 'official',
  'authorized', 'authorised', 'registered', 'government', 'govt', 'india',
  'indian', 'reserve', 'sbi', 'hdfc', 'icici', 'axis', 'pnb', 'kotak', 'canara',
  'bob', 'cbi', 'rbi', 'sebi', 'trai', 'gst', 'telegram', 'whatsapp', 'youtube',
  'google', 'instagram', 'facebook', 'amazon', 'flipkart', 'paytm', 'phonepe',
  'gpay', 'bhim', 'crypto', 'bitcoin', 'usdt', 'wire', 'electricity', 'power',
  'bill', 'bills', 'insurance', 'loan', 'loans', 'morning', 'afternoon',
  'evening', 'night', 'good', 'greetings', 'welcome', 'attention', 'important',
  'status', 'details', 'information', 'info', 'application', 'process', 'form',
  'document', 'order', 'ref', 'reference', 'transaction', 'txn', 'ticket',
  'policy', 'id', 'value', 'total', 'due', 'payable', 'strictly', 'completely',
  'safely', 'directly', 'quickly', 'new', 'real', 'fake', 'genuine', 'scam',
  'fraud', 'phishing', 'report', 'below', 'above', 'attached', 'page', 'window',
  'channel', 'group', 'handle', 'address', 'domain', 'browser', 'store',
  'network', 'system', 'server', 'device', 'computer', 'laptop', 'text', 'mail',
  'letter', 'certificate', 'receipt', 'invoice', 'statement', 'benefit',
  'steady', 'easy', 'simple', 'small', 'large', 'high', 'low', 'extra',
  'special', 'exclusive', 'premium', 'chosen', 'approved', 'granted',
  'released', 'unlocked', 'activated', 'created', 'issued', 'cancelled',
  'rejected', 'failed', 'successful', 'completed', 'active', 'inactive',
  'valid', 'invalid', 'true', 'false', 'yes', 'ok', 'okay', 'sure',
  'great', 'best', 'warm', 'kind', 'hereby', 'regarding', 'subject', 'respect',
  'sincerely', 'truly', 'always', 'never', 'ever', 'yet', 'still',
  'even', 'really', 'actually', 'probably', 'possibly', 'almost', 'enough',
  'less', 'half', 'next', 'previous', 'current', 'recent', 'old', 'young',
  'same', 'different', 'similar', 'both', 'either', 'neither', 'several',
  'around', 'across', 'along', 'against', 'among', 'toward', 'towards', 'upon',
  'inside', 'outside', 'near', 'far', 'late', 'early', 'long', 'short', 'twice',
  'times', 'date', 'year', 'years', 'month', 'months', 'weeks', 'second',
  'seconds',
};

const Set<String> _stopwords = {
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'being', 'to',
  'of', 'in', 'on', 'at', 'by', 'as', 'for', 'with', 'from', 'and', 'or', 'but',
  'if', 'it', 'its', 'this', 'that', 'these', 'those', 'you', 'your', 'yours',
  'we', 'our', 'us', 'me', 'my', 'i', 'am', 'have', 'has', 'had', 'do', 'does',
  'did', 'will', 'would', 'can', 'could', 'should', 'shall', 'may', 'might',
  'must', 'please', 'kindly', 'now', 'just', 'very', 'all', 'any', 'some',
  'per', 'via',
};

/// Transient in-memory scrubbed text used ONLY to compute opaque HMAC digests.
/// NEVER persist [scrubbedText] or [contentTokens] to disk, DB, or logs.
class ScrubbedRepresentation {
  const ScrubbedRepresentation({
    required this.scrubbedText,
    required this.contentOnlyText,
    required this.contentTokens,
    required this.placeholderCount,
    required this.nameMaskCount,
    required this.similarityEligible,
    this.ineligibleReason,
  });

  final String scrubbedText;
  final String contentOnlyText;
  final List<String> contentTokens;
  final int placeholderCount;
  final int nameMaskCount;
  final bool similarityEligible;
  final String? ineligibleReason;
}

ScrubbedRepresentation scrubTextForSimilarity(
  String text, {
  required String riskLevel,
  int minChars = 40,
  int minTokens = 7,
  double maxPlaceholderRatio = 0.40,
  int maxNameMasks = 4,
}) {
  var s = unorm.nfkc(text).replaceAll(_zeroWidthRe, '');
  s = s.replaceAll(_whitespaceRe, ' ').trim();

  // 1. Structured PII identifiers first
  s = s.replaceAll(_urlRe, '<URL>');
  s = s.replaceAll(_emailRe, '<EMAIL>');
  s = s.replaceAll(_upiRe, '<UPI>');
  s = s.replaceAll(_panRe, '<PAN>');
  s = s.replaceAll(_ifscRe, '<IFSC>');
  s = s.replaceAll(_aadhaarRe, '<ID_NUM>');
  s = s.replaceAll(_plateRe, '<PLATE>');
  s = s.replaceAll(_phoneRe, '<PHONE>');
  s = s.replaceAll(_amountRe, '<AMOUNT>');
  s = s.replaceAll(_dateRe, '<DATE>');
  s = s.replaceAll(_timeRe, '<TIME>');
  s = s.replaceAllMapped(
    _labeledIdRe,
    (m) => '${m.group(1)}${m.group(2)}<ID>',
  );
  s = s.replaceAll(_longNumberRe, '<NUMBER>');

  // 2. Contextual name scrubbing
  s = s.replaceAllMapped(
    _labeledNameRe,
    (m) => '${m.group(1)}${m.group(2)}<NAME>',
  );
  s = s.replaceAllMapped(_honorificNameRe, (m) => '${m.group(1)} <NAME>');
  s = s.replaceAllMapped(_introNameRe, (m) => _maskCueWords(m));
  s = s.replaceAllMapped(_signoffNameRe, (m) => '${m.group(1)}, <NAME>');
  s = s.replaceAllMapped(_actionNameRe, (m) => _maskCueWords(m));

  // 3. Unknown capitalized words anywhere
  s = s.replaceAllMapped(_capWordRe, (m) {
    final word = m.group(0)!;
    return _domainAllowlist.contains(word.toLowerCase()) ? word : '<NAME>';
  });

  // Collapse consecutive <NAME> tokens
  s = s.replaceAll(RegExp(r'(?:<NAME>\s*){2,}'), '<NAME> ');
  s = s.replaceAll(_whitespaceRe, ' ').trim();

  final placeholders =
      _placeholderTokenRe.allMatches(s).map((m) => m.group(0)!).toList();
  final placeholderCount = placeholders.length;
  final nameMaskCount = placeholders.where((p) => p == '<NAME>').length;

  var scrubbedLower = s.toLowerCase();
  const restore = {
    '<url>': '<URL>',
    '<email>': '<EMAIL>',
    '<upi>': '<UPI>',
    '<phone>': '<PHONE>',
    '<amount>': '<AMOUNT>',
    '<pan>': '<PAN>',
    '<id_num>': '<ID_NUM>',
    '<ifsc>': '<IFSC>',
    '<plate>': '<PLATE>',
    '<date>': '<DATE>',
    '<time>': '<TIME>',
    '<number>': '<NUMBER>',
    '<id>': '<ID>',
    '<name>': '<NAME>',
  };
  for (final e in restore.entries) {
    scrubbedLower = scrubbedLower.replaceAll(e.key, e.value);
  }
  scrubbedLower = scrubbedLower.replaceAll(_whitespaceRe, ' ').trim();

  final contentOnly = scrubbedLower
      .replaceAll(_placeholderTokenRe, ' ')
      .replaceAll(RegExp(r'[^a-z\u0900-\u097f\u0c00-\u0c7f\s]'), ' ')
      .replaceAll(_whitespaceRe, ' ')
      .trim();

  final rawWords =
      _wordRe.allMatches(contentOnly).map((m) => m.group(0)!).toList();
  final contentTokens = rawWords
      .where((w) => !_stopwords.contains(w))
      .toSet()
      .toList()
    ..sort();
  final totalUnits = rawWords.length + placeholderCount;
  final placeholderRatio =
      totalUnits > 0 ? (placeholderCount / totalUnits) : 1.0;

  String? reason;
  if (riskLevel == 'INCONCLUSIVE') {
    reason = 'inconclusive_risk_level';
  } else if (contentOnly.length < minChars) {
    reason = 'content_too_short';
  } else if (contentTokens.length < minTokens) {
    reason = 'insufficient_content_tokens';
  } else if (placeholderRatio > maxPlaceholderRatio) {
    reason = 'placeholder_density_too_high';
  } else if (nameMaskCount > maxNameMasks) {
    reason = 'too_many_masked_names';
  }

  return ScrubbedRepresentation(
    scrubbedText: scrubbedLower,
    contentOnlyText: contentOnly,
    contentTokens: contentTokens,
    placeholderCount: placeholderCount,
    nameMaskCount: nameMaskCount,
    similarityEligible: reason == null,
    ineligibleReason: reason,
  );
}

String _maskCueWords(Match m) {
  final cue = m.group(1)!;
  final words = m.group(2)!.split(RegExp(r'\s+'));
  final out = <String>[];
  var maskedAny = false;
  for (var i = 0; i < words.length; i++) {
    final low =
        words[i].toLowerCase().replaceAll(RegExp(r"[.'\-]"), '');
    if (_domainAllowlist.contains(low)) {
      out.addAll(words.sublist(i));
      break;
    }
    out.add('<NAME>');
    maskedAny = true;
  }
  if (!maskedAny) return m.group(0)!;
  return "$cue ${out.join(' ')}";
}
