import re

W = {
    "link": ["bit.ly", "tinyurl", "cutt.ly", "rb.gy", "goo.gl", ".xyz", ".top", ".click"],
    "urgency": ["urgent", "urgently", "immediately", "last chance", "within 24 hours", "turant", "jaldi", "तुरंत", "जल्दी"],
    "prize": ["lottery", "prize", "winner", "congratulations", "lucky draw", "inaam", "इनाम", "लॉटरी"],
    "threat": ["blocked", "suspended", "arrest", "legal action", "digital arrest", "block ho", "ब्लॉक", "गिरफ्तार"],
    "remote": ["anydesk", "teamviewer", "quicksupport", "screen share"],
    "kyc": ["kyc", "केवाईसी", "update pan", "pan update"],
    "money": ["customs", "processing fee", "registration fee", "gift card", "send money", "paise bhejo", "refund", "new number", "lost my phone"],
    "official": ["debited", "credited", "a/c", "transaction", "bill of", "is due", "due date", "statement", "official app"],
}
ASK = (r"(share|send|tell|give|read|provide|batao|bataiye|bhejo|bolo|dena|dijiye|दो|बताओ|बताइए|भेजो|दीजिए|बोलो)\W+(\w+\W+){0,3}(otp|pin|cvv|ओटीपी)"
       r"|(otp|pin|cvv|ओटीपी)\W+(\w+\W+){0,3}(share|send|tell|give|batao|bhejo|bolo|dijiye|दो|बताओ|भेजो|बोलो)")
NEG = r"(do not|don't|dont|never|not to)\s+(share|tell|give|disclose)[^.]*|(न|नहीं)\s+(बताएं|बताना|दें|शेयर)[^.]*"
SAFE = r"(otp|code)\s+(is|for)\b|is your (otp|code)|valid for \d|expires in|otp for"
YES = {"yes", "yeah", "haan", "han", "ha", "ji", "हाँ", "हां", "हो", "होय", "ஆம்", "అవును", "হ্যাঁ", "હા", "ಹೌದು", "അതെ", "ਹਾਂ"}
NO = {"no", "nahi", "nahin", "nope", "नहीं", "नाही", "இல்லை", "లేదు", "కాదు", "না", "ના", "ಇಲ್ಲ", "അല്ല", "ਨਹੀਂ"}


def find(t, words):
    return [w for w in words if (re.search(r"(?<!\w)" + re.escape(w) + r"(?!\w)", t) if w.isascii() else w in t)]


def analyze(text, answers=None, q=""):
    answers = answers or []
    t = text.lower()
    t2 = re.sub(NEG, " ", t)
    f = {k: bool(find(t2, v)) for k, v in W.items()}
    f["callback"] = re.search(r"(call|contact|whatsapp|dial).{0,30}?\+?\d[\d\s-]{8,13}\d", t2) is not None
    f["fakesite"] = re.search(r"[a-z0-9]+-[a-z0-9-]*(secure|login|verify|update|kyc)[a-z0-9-]*\.[a-z]{2,}", t2) is not None
    ask = re.search(ASK, t2) is not None
    has_otp = re.search(r"(?<!\w)(otp|ओटीपी)(?!\w)", t) is not None
    safe_otp = has_otp and re.search(SAFE, t) is not None
    toks = set(re.split(r"[\s,.!?।]+", " ".join(answers).lower()))
    yes, no = bool(toks & YES), bool(toks & NO)
    risk = 3 * ask + 3 * f["remote"] + 2 * f["prize"] + 2 * f["money"] + 2 * f["link"] + 2 * f["callback"] + 3 * f["fakesite"] + f["threat"] + f["kyc"] + f["urgency"]
    ask_q = ""
    if (q == "money" and yes) or (q == "otp_self" and no) or risk >= 3:
        verdict = "scam"
    elif (q == "otp_self" and yes) or (safe_otp and risk == 0):
        verdict, f["otp_real"] = "genuine", True
    elif f["official"] and risk == 0:
        verdict = "genuine"
    else:
        verdict = "unsure"
        if not answers:
            ask_q = "otp_self" if has_otp else "money"
    flags = [k for k in ("link", "urgency", "prize", "threat", "remote", "kyc", "money", "callback", "fakesite", "otp_real", "official") if f.get(k)]
    if ask:
        flags.insert(0, "ask_otp")
    return {"verdict": verdict, "flags": flags, "ask": ask_q, "mode": "offline"}
