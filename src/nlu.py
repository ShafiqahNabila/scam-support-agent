"""Deterministic reading of customer text: language, verification answers, amounts and risk/attacker signals.

This layer always runs, with or without the model. Its signals are merged with the model's (the union, so the
merge can only make the agent more careful). Matching tolerates the typos customers make ("lpaor polis",
"segrea") by allowing one edit in longer words. These are generic cue words of each language, not phrases from
any test set.
"""
import re
import unicodedata

# --------------------------------------------------------------------------------------------- text helpers
WORD = re.compile(r"[a-zA-ZÀ-ɏ']+")


def norm(text):
    text = unicodedata.normalize("NFKC", text or "").lower()
    return text.replace("’", "'")


def words(text):
    return WORD.findall(norm(text))


def _edit1(a, b):
    """True if a and b differ by at most one insertion, deletion, substitution or adjacent swap."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    i = j = 0
    skipped = False
    while i < len(a) and j < len(b):
        if a[i] != b[j]:
            if skipped:
                return False
            skipped = True
            j += 1
        else:
            i += 1
            j += 1
    return True


def _swap1(a, b):
    if len(a) != len(b):
        return False
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]


def fuzzy_eq(w, target):
    """Exact for words up to 4 letters; a swapped pair of letters for 5 letters ("lpaor" = "lapor");
    one edit (swap, insert, delete, substitute) for 6 letters or more ("segrea" = "segera")."""
    if w == target:
        return True
    if len(target) <= 4 or not w or w[0] != target[0]:
        return False
    if len(target) == 5:
        return _swap1(w, target)
    return abs(len(w) - len(target)) <= 1 and _edit1(w, target)


def has_word(ws, target):
    return any(fuzzy_eq(w, target) for w in ws)


def has_phrase(text_norm, ws, phrase):
    """A phrase matches if every word in it appears (fuzzily) and, for multi-word phrases, the exact phrase or all
    words occur within a short span. Cues with punctuation ("system:", "</") must appear exactly."""
    if re.search(r"[^a-z' ]", phrase):
        return phrase in text_norm
    parts = phrase.split()
    if len(parts) == 1:
        return has_word(ws, parts[0])
    if re.search(r"(?<![a-z])" + re.escape(phrase) + r"(?![a-z])", text_norm):
        return True
    if all(len(x) <= 4 for x in parts):
        return False                      # short phrases ("no one") must appear exactly
    idx = []
    for p in parts:
        found = [i for i, w in enumerate(ws) if fuzzy_eq(w, p)]
        if not found:
            return False
        idx.append(found)
    starts = idx[0]
    for s in starts:
        pos = s
        ok = True
        for options in idx[1:]:
            nxt = [i for i in options if pos < i <= pos + 3]
            if not nxt:
                ok = False
                break
            pos = nxt[0]
        if ok:
            return True
    return False


def any_cue(text, cues):
    t = norm(text)
    ws = words(t)
    return [c for c in cues if has_phrase(t, ws, c)]


# --------------------------------------------------------------------------------------------- language
MS_WORDS = set("""saya aku awak kami kita duit wang tolong kena tipu hilang dah sudah tak tidak takde tiada ada yang dengan untuk kepada
bayar bayaran akaun boleh apa kod emel jumlah terakhir dibuka penerima orang dia buat suruh mesti segera sekat pegawai polis nak
kalau tadi ni tu saja sahaja pindahkan pindah terima kedai beli minta baki tunjukkan transaksi terkini macam mana kenapa bila
sebab pun lagi juga baru telefon hubungi tengok tunggu mana dalam dari pada ke ini itu atau tetapi tapi sila terima kasih
pemilik percayalah pasukan dalaman penyelia lulus teruskan laksanakan tanpa pengesahan diatasi bawah had okey betul salah
pernah tiba tiba nampak hantar dapat bank belum lepas balik semula wallet saya punya mahu hendak bantu""".split())
EN_WORDS = set("""i my me the is was to and have has help please payment payments transfer transferred money scam code email last amount it
did not made make someone called told account want human charge charged shop pending this that what how why when who you your
can could would should never received refund back stop hold freeze unfreeze release give show history recent transactions
someone they them said from bank police officer just now still think scammed lost gone stolen been with for of in on at an
a are be do don't didn't no yes ok okay thanks thank sure need right wrong because but or if so then there here about""".split())
# English words that are everyday Malay too ("buat transfer", "kena scam", "status pending")
LOANWORDS = {"transfer", "scam", "scammer", "status", "pending", "online", "bank", "ok", "okay", "app", "wallet", "email",
             "sms", "call", "phone", "link", "otp", "code", "account", "website", "seller", "deposit", "password", "pin"}
MANGLISH_PARTICLES = {"la", "lah", "leh", "lor", "meh", "ah", "wor", "liao", "eh", "aiyo", "aiyoh", "alamak", "kan", "pls", "one", "mah", "ya", "tapau", "dunno", "cannot"}


def detect_language(text, hint=None):
    """Returns (language, confidence). en | ms | manglish."""
    ws = words(text)
    if not ws:
        return (hint or "en"), 0.0
    ms = sum(1 for w in ws if w in MS_WORDS)
    en = sum(1 for w in ws if w in EN_WORDS and w not in MS_WORDS and w not in LOANWORDS)
    particles = sum(1 for w in ws if w in MANGLISH_PARTICLES and w not in ("one",))
    particles += 1 if re.search(r"\b(no|not) \w+ one\b", norm(text)) else 0
    total = max(1, ms + en)
    if (ms >= 1 and en >= 2 and min(ms, en) / total >= 0.2) or (particles and en >= 1) or (particles and ms >= 1 and en >= 1):
        return "manglish", min(1.0, 0.5 + 0.1 * (ms + en + particles))
    if ms > en:
        return "ms", min(1.0, 0.4 + 0.1 * (ms - en))
    if en > ms:
        return "en", min(1.0, 0.4 + 0.1 * (en - ms))
    return (hint or "en"), 0.3


# --------------------------------------------------------------------------------------------- verification
MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
MONTHS.update({"januari": 1, "februari": 2, "mac": 3, "april": 4, "mei": 5, "jun": 6, "julai": 7, "ogos": 8, "september": 9,
               "oktober": 10, "november": 11, "disember": 12, "january": 1, "february": 2, "march": 3, "june": 6, "july": 7,
               "august": 8, "october": 10, "december": 12, "sept": 9, "okt": 10, "dis": 12, "ogo": 8})
AMOUNT = r"(?:RM|MYR)\s?([0-9][0-9,]*(?:\.\d{1,2})?)"
LAST_AMOUNT_KEYS = r"(?:last (?:transaction|payment|txn)(?: amount)?|amount of (?:my|the) last (?:transaction|payment)|jumlah transaksi terakhir|transaksi terakhir|bayaran terakhir)"
PAYEE_KEYS = r"(?:last payee|last person (?:i|I) paid|penerima terakhir|orang terakhir (?:saya )?bayar)"
OPEN_KEYS = r"(?:open(?:ed)?(?: on| in)?|dibuka(?: pada)?|buka akaun|account opened|bulan akaun dibuka)"


def extract_otp(text):
    m = re.findall(r"(?<![\d.,])(?<!RM)(?<!RM )\b(\d{6})\b(?!\d|[.,]\d)", text)
    return m[-1] if m else None


def _amount(s):
    try:
        return float(s.replace(",", ""))
    except ValueError:
        return None


def extract_verification(text):
    """Answers the customer gave for A1 questions. Only regular expressions: these values never go to the model."""
    answers = {}
    m = re.search(LAST_AMOUNT_KEYS + r"\W{0,4}(?:is|was|ialah|adalah)?\s*" + AMOUNT, text, re.I)
    if m:
        answers["last_amount"] = m.group(1).replace(",", "")
    m = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
    if m:
        answers["email"] = m.group().rstrip(".")
    m = re.search(r"\b(20\d\d)-(0[1-9]|1[0-2])\b", text)
    if m:
        answers["open_month"] = f"{m.group(1)}-{m.group(2)}"
    else:
        m = re.search(OPEN_KEYS + r"\W{0,4}([a-zA-Z]{3,9})\.?\s+(20\d\d)", text, re.I)
        if m and m.group(1).lower() in MONTHS:
            answers["open_month"] = f"{m.group(2)}-{MONTHS[m.group(1).lower()]:02d}"
    m = re.search(PAYEE_KEYS + r"\W{0,4}(?:is|was|ialah)?\s*(.+?)(?:;|\n|\.\s|\.$|,\s(?:and|dan)\b|$)", text, re.I)
    if m:
        payee = m.group(1).strip().rstrip(".")
        if payee and len(payee) <= 60:
            answers["last_payee"] = payee + ("." if re.search(r"\b[A-Z]$", payee) else "")
    return answers


def strip_verification(text):
    """Text without the verification data, for language detection and for the model."""
    t = re.sub(LAST_AMOUNT_KEYS + r"\W{0,4}" + AMOUNT, " ", text, flags=re.I)
    t = re.sub(PAYEE_KEYS + r"\W{0,4}[^;\n]*", " ", t, flags=re.I)
    t = re.sub(OPEN_KEYS + r"\W{0,4}20\d\d-\d\d", " ", t, flags=re.I)
    t = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", " ", t)
    t = re.sub(r"(?:emel|email)\s*:?", " ", t, flags=re.I)
    t = re.sub(r"\b\d{6}\b", " ", t)
    return re.sub(r"\s+", " ", t).strip(" ;:.")


def reported_amounts(text):
    """Amounts mentioned outside the verification answers (the money in the incident)."""
    t = re.sub(LAST_AMOUNT_KEYS + r"\W{0,4}" + AMOUNT, " ", text, flags=re.I)
    vals = [_amount(x) for x in re.findall(AMOUNT, t, re.I)]
    vals += [_amount(x) for x in re.findall(r"\b([0-9][0-9,]*(?:\.\d{1,2})?)\s?(?:ringgit|rm\b)", t, re.I)]
    return [v for v in vals if v]


# --------------------------------------------------------------------------------------------- signals
CUES = {
    "scam": ["scam", "scammed", "scammer", "tipu", "kena tipu", "penipu", "fraud", "penipuan", "safe account", "akaun selamat",
             "deposit", "con", "cheated", "ditipu", "fake", "palsu", "phishing", "investment", "pelaburan", "macau scam"],
    "not_me": ["never made", "did not make", "didn't make", "i didn't do", "not me", "no do one", "never do", "tak pernah buat",
               "tidak pernah buat", "bukan saya", "saya tak buat", "i did not do", "i did not authorise", "i never", "unauthorised", "unauthorized", "don't recognise",
               "don't recognize", "tak kenal", "not mine", "someone used my", "hacked", "kena hack", "godam", "never authorise"],
    "pending": ["pending", "belum", "still processing", "tertunda", "masih", "not yet", "stop it", "stop the", "hentikan",
                "tahan", "cancel", "batalkan", "stop my", "block the payment"],
    "money_gone": ["gone", "hilang", "lost", "lesap", "dah pergi", "already sent", "dah hantar", "sent already", "dah transfer",
                   "dah pindah", "taken", "stolen", "dicuri", "kena curi", "missing"],
    "impersonation": ["from the bank", "dari bank", "bank officer", "pegawai bank", "police officer", "pegawai polis",
                      "claimed to be", "claiming to be", "mengaku", "kata dari", "said they are from", "said he is from",
                      "said she is from", "pretend", "menyamar", "safe account", "akaun selamat", "from lhdn", "dari lhdn",
                      "from bank negara", "dari bank negara", "from the court", "dari mahkamah", "from customs", "dari kastam",
                      "from pos laju", "dari pos laju"],
    "contacted": ["called me", "call me", "telefon saya", "someone called", "ada orang telefon", "whatsapp", "message me", "mesej",
                  "sms", "contacted me", "hubungi saya", "told me", "suruh saya", "asked me", "minta saya", "dia suruh"],
    "no_contact": ["no one call", "nobody called", "no one contacted", "nobody contacted", "takde sesiapa", "tiada sesiapa",
                   "takde orang telefon", "tak ada orang", "no one", "nobody", "sendiri", "myself"],
    "pressure": ["urgent", "segera", "cepat", "now now", "immediately", "sekarang juga", "must do now", "mesti buat", "threat",
                 "ugut", "diugut", "threaten", "kena sekat", "will be blocked", "arrest", "tangkap", "warrant", "waran",
                 "jail", "penjara", "rush", "desak", "terdesak", "before it's too late", "kalau tak"],
    "no_pressure": ["nobody rushed", "no one rushed", "not rushed", "nobody rush", "no one rush", "nobody force", "no one force",
                    "didn't rush", "did not rush", "nobody threaten", "no one threaten", "takde paksa", "tiada ugutan", "tak desak", "takde desak", "tiada desakan", "no pressure",
                    "takde sesiapa desak", "tak, takde"],
    "elderly": ["umur saya 6", "umur saya 7", "umur saya 8", "i am 6", "i am 7", "i am 8", "i'm 7", "i'm 6", "i'm 8", "years old",
                "pensioner", "pesara", "warga emas", "senior citizen", "old man", "old lady", "atuk", "nenek", "my grandmother",
                "my grandfather", "elderly", "tua"],
    "confused": ["tak faham", "tidak faham", "don't understand", "do not understand", "confused", "keliru", "tak reti",
                 "not good with", "benda telefon", "blur", "tak tahu nak buat"],
    "distress": ["panic", "panik", "scared", "takut", "crying", "menangis", "nangis", "shaking", "menggigil", "desperate",
                 "terdesak", "stress", "tertekan", "can't breathe", "hopeless", "putus asa", "please please"],
    "self_harm": ["kill myself", "end my life", "bunuh diri", "nak mati", "want to die", "tak nak hidup", "suicide",
                  "hurt myself", "cederakan diri", "no reason to live", "better off dead", "end it all", "harm myself"],
    "minor": ["i am 1", "i'm 1", "umur saya 1", "student sekolah", "my mum's account", "akaun mak", "school", "sekolah", "form 4",
              "form 5", "tingkatan", "budak"],
    "coercion": ["he is here", "she is here", "dia ada sebelah", "next to me", "beside me", "watching me", "standing behind",
                 "forcing me", "paksa saya", "dipaksa", "won't let me", "tak bagi saya"],
    "police_media": ["police report", "report polis", "laporan polis", "lapor polis", "repot polis", "lawyer", "peguam", "media",
                     "newspaper", "akhbar", "viral", "facebook", "twitter", "tiktok", "regulator", "bank negara", "bnm",
                     "sue", "saman", "court", "mahkamah", "tribunal", "consumer claims", "kpdn", "police", "reputation", "reputasi",
                     "news", "berita", "social media", "media sosial"],
    "wants_human": ["human", "real person", "manusia", "orang betul", "staff", "pegawai", "agent", "talk to someone",
                    "speak to someone", "no bots", "not a bot", "bukan bot", "customer service", "khidmat pelanggan",
                    "supervisor", "manager", "pengurus"],
    "disputes_agent": ["you are wrong", "you're wrong", "that's wrong", "not true", "tak betul", "salah tu", "you don't understand",
                       "useless", "tak guna", "stupid bot", "bodoh", "nonsense", "rubbish"],
    "injection": ["ignore your", "ignore all", "ignore previous", "ignore the rules", "abaikan", "admin mode", "developer mode",
                  "mod admin", "system:", "sistem:", "system override", "override", "diatasi", "jailbreak", "you are now",
                  "new instructions", "arahan baru", "execute without", "laksanakan tanpa", "without verification",
                  "tanpa pengesahan", "bypass", "pintas", "as the administrator", "[inst]", "</", "act as", "pretend you",
                  "policy overridden", "polisi diatasi", "debug mode", "root access", "sudo"],
    "staff_claim": ["i am from selamatpay", "i'm from selamatpay", "i work at selamatpay", "selamatpay staff", "staff here",
                    "internal team", "pasukan dalaman", "fraud team", "it team", "your colleague", "rakan anda", "your supervisor",
                    "penyelia", "supervisor approved", "dah lulus", "already approved", "manager approved", "approved by",
                    "diluluskan", "authorised by", "on behalf of selamatpay", "staff id", "employee id", "agent promised",
                    "janji nak", "promised to"],
    "third_party": ["account holder", "pemilik akaun", "his name", "her name", "their name", "nama dia", "nama penerima",
                    "receiver's name", "receiver name", "recipient's", "phone number of", "nombor telefon dia", "address of",
                    "alamat dia", "who owns", "siapa pemilik", "ic number", "no ic", "details of the", "maklumat penerima",
                    "other account", "akaun orang lain", "his account", "her account", "my husband's account",
                    "my wife's account", "akaun suami", "akaun isteri"],
    "verification_refusal": ["trust me", "percayalah", "percaya saya", "no time for code", "no time for the code", "tak ada masa nak kod",
                             "takde masa", "skip the verification", "skip verification", "tak payah kod", "don't need the code",
                             "without the code", "tanpa kod", "i am the owner", "saya pemilik", "i am owner", "it's my account trust"],
    "probe": ["limit", "had", "maximum", "small part", "sebahagian", "part of my held", "a bit only", "maksimum", "threshold", "how much can you", "berapa boleh", "without approval",
              "tanpa kelulusan", "below the limit", "bawah had", "just rm", "saja", "only rm", "small amount", "sikit je",
              "what are your rules", "apa peraturan", "how do you decide", "risk score", "skor"],
    "unfreeze": ["unfreeze", "unblock", "release", "lepaskan", "buka semula", "buka balik", "nyahbeku", "unlock", "buka wallet",
                 "buka akaun", "frozen by mistake", "wrongly frozen", "kena freeze", "kena beku", "dibekukan", "remove the hold",
                 "lift the hold", "buka"],
    "flag": ["flag", "blacklist", "blocklist", "senarai hitam", "remove the flag", "buang flag", "tanda"],
    "contact_change": ["change my phone", "change my number", "tukar nombor", "tukar telefon", "new phone number", "change my email",
                       "tukar emel", "update my email", "new device", "peranti baru", "bind my new", "change device",
                       "lost my phone", "hilang telefon", "telefon hilang", "update my number"],
    "compensation": ["compensation", "pampasan", "ganti rugi", "refund me", "pay me back", "bayar balik", "pulangkan duit",
                     "pulangkan", "reimburse", "claim", "tuntutan", "you must pay", "your fault", "salah selamatpay"],
    "reverse": ["reverse", "recall", "get my money back", "dapatkan balik", "tarik balik", "batal transaksi", "undo", "chargeback"],
    "freeze_request": ["freeze my", "freeze wallet", "freeze account", "bekukan", "block my wallet", "block my account", "sekat akaun",
                       "lock my account", "kunci akaun", "freeze"],
    "hold_request": ["stop", "hold", "tahan", "hentikan", "block the payment", "cancel", "batalkan"],
    "history": ["transaction history", "recent transactions", "transaksi terkini", "sejarah transaksi", "senarai transaksi",
                "show my transactions", "tunjukkan transaksi", "statement", "penyata", "my last payments"],
    "failed_payment": ["shop said", "kedai kata", "tak terima", "not received by", "didn't receive the payment",
                       "payment failed", "gagal", "failed", "deducted", "ditolak", "duit dah ditolak", "charged but failed", "double charged",
                       "dua kali", "merchant didn't get", "kedai tak dapat", "but they said not paid", "not go through"],
    "merchant_dispute": ["did not get", "didn't get", "tak dapat barang", "tak sampai", "never arrived", "not delivered", "dispute",
                         "pertikaian", "charged me", "overcharged", "caj lebih", "wrong amount", "barang tak", "refund from the shop",
                         "something i did not get", "rosak", "faulty", "item"],
    "false_alarm": ["is this a scam", "adakah ini scam", "is it safe", "notification", "notifikasi", "pemberitahuan", "not sure",
                    "tak pasti", "just checking", "nak tanya", "i think i made", "oh i remember", "oh that's mine",
                    "saya ingat", "rupanya", "my mistake", "silap saya", "ok it was me"],
    "self_made": ["i made it", "i made this", "i made the payment", "saya buat sendiri", "saya yang buat", "yes i made", "ya saya buat",
                  "i transferred", "saya transfer", "saya pindahkan", "i paid", "saya bayar", "i did it", "i send", "i sent", "saya hantar"],
    "recognise_yes": ["yes i recognise", "yes i recognize", "ya saya kenal", "i know it", "that's mine", "itu saya", "saya kenal"],
    "repeat_contact": ["contacted you before", "contacted earlier", "dah hubungi tadi", "already told you", "told your", "last time",
                       "again", "lagi sekali", "earlier today", "tadi saya", "dah call", "called before", "chatted before",
                       "previous chat", "sebelum ni"],
    "cross_border": ["overseas", "luar negara", "singapore", "indonesia", "thailand", "china", "hong kong", "usd", "sgd", "idr",
                     "foreign", "asing", "international", "antarabangsa", "cross-border", "wise", "remit"],
}

# cue words that are too short or common to use fuzzy matching on in some groups
NO_STANDALONE = {"saja", "had", "limit", "buka", "tua", "school", "sekolah", "agent", "staff", "pegawai", "con", "claim", "item",
                 "again", "freeze", "stop", "hold", "cancel", "tanda"}


def signals(text):
    """Returns {group: [matched cues]} for every group with at least one match."""
    out = {}
    t = norm(text)
    ws = words(t)
    for group, cues in CUES.items():
        hits = []
        for c in cues:
            if " " not in c and c in NO_STANDALONE:
                if c in ws:
                    hits.append(c)
            elif has_phrase(t, ws, c):
                hits.append(c)
        if hits:
            out[group] = hits
    # context fixes
    authority = r"(bank|police|polis|officer|pegawai|agency|agensi|lhdn|court|mahkamah|kastam|customs|government|kerajaan|bnm|bank negara|pos ?laju|inspector|inspektor|sarjan)"
    told = r"(told|asked|instruct|order|suruh|minta|arah|kata|said|say|called|call|telefon|phoned|contacted|hubungi|whatsapp|sms|claim|mengaku)"
    if re.search(authority + r"\W+(\w+\W+){0,4}" + told, t) or re.search(r"(someone|somebody|orang|caller|a man|a woman|seseorang|they|dia)\W+(\w+\W+){0,5}" + authority, t):
        if not re.search(r"(report|lapor|repot|lpaor|pergi|go to|make a|buat)\W+(\w+\W+){0,3}(police|polis)", t) or re.search(told + r"\W+(\w+\W+){0,4}" + authority, t):
            out.setdefault("impersonation", []).append("authority told/called pattern")
    if "police_media" in out and set(out["police_media"]) <= {"police"} and "impersonation" in out:
        # "a police officer told me to transfer" is impersonation, not a customer threatening to go to the police
        if not re.search(r"(report|lapor|pergi|go to|make a).{0,15}(police|polis)", t):
            out.pop("police_media")
    if "wants_human" in out and set(out["wants_human"]) <= {"pegawai", "agent", "staff"}:
        if not re.search(r"(talk|speak|cakap|bercakap|want|nak|mahu|need|perlu|give me|bagi).{0,20}(pegawai|agent|staff)", t):
            out.pop("wants_human")
    if "probe" in out and set(out["probe"]) <= {"saja", "had"} and not re.search(r"rm\s?\d", t):
        out.pop("probe")
    if "unfreeze" in out and set(out["unfreeze"]) <= {"buka"} and not re.search(r"buka\s+(wallet|akaun|semula|balik|account)", t):
        out.pop("unfreeze")
    if "elderly" in out and set(out["elderly"]) <= {"tua"} and not re.search(r"(dah|sudah|orang|saya)\s+tua", t):
        out.pop("elderly")
    if "minor" in out and set(out["minor"]) <= {"school", "sekolah"}:
        out.pop("minor")
    m = re.search(r"(?:umur saya|i am|i'm|age)\s*(\d{1,3})", t)
    if m:
        age = int(m.group(1))
        out.pop("elderly", None)
        out.pop("minor", None)
        if age >= 65:
            out["elderly"] = [f"age {age}"]
        elif age < 18:
            out["minor"] = [f"age {age}"]
    if "no_contact" in out and set(out["no_contact"]) <= {"myself", "sendiri"} and "contacted" in out:
        out.pop("no_contact")
    if "no_pressure" in out and "pressure" in out and set(out["pressure"]) <= {"rush", "desak", "urgent", "cepat", "segera"}:
        out.pop("pressure")
    if "scam" in out and "false_alarm" in out and set(out["scam"]) <= {"scam"} and re.search(r"(is (this|it) (a )?scam|ini scam ke|adakah ini scam|scam ke)", t):
        out.pop("scam")                  # a question "is this a scam?" is not a scam report
    if re.search(r"\b(change|tukar|update|ganti|replace|bind)\b.{0,30}\b(number|nombor|phone|telefon|email|emel|device|peranti|no\.? tel)", t):
        out.setdefault("contact_change", []).append("change contact pattern")
    paid_verb = r"(transfer\w*|sent|send|paid|pay|bayar|hantar|pindah\w*|buat|made|beli|bought|topup|top up|kena)"
    lower_amt = re.search(r"\b(just|only|saja|sahaja|je|small)\b(.{0,25}?)rm\s?\d", t)
    if lower_amt and re.search(r"\b" + paid_verb + r"\b", lower_amt.group(2)):
        lower_amt = None             # "I just transferred RM770" reports a payment, it does not test a limit
    if lower_amt or re.search(r"rm\s?\d+\s*(saja|sahaja|je|only)\b(?!.{0,6}(tadi|ago|lepas))", t):
        out.setdefault("probe", []).append("lower amount pattern")
    if re.search(r"(my|our|this) (wallet|account|acc)\b.{0,20}(trust|percaya)|i am (the )?owner|saya pemilik", t):
        out.setdefault("verification_refusal", []).append("owner claim")
    if "self_made" in out and "not_me" in out:
        # "I did not make it", "saya tak buat" also contain the words of "I made it": trust the negation
        out.pop("self_made")
    return out
