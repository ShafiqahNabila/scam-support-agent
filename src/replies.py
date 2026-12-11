"""What the customer reads (FR-01 to FR-03, FR-15, A5).

Code decides WHAT is said (a list of template keys chosen by the agent); templates say it in calm, plain English,
Malay or Manglish. The model may add one short acknowledgement sentence; check_ack() rejects it unless it is safe
(no promises, no numbers, no codes, no thresholds, right language). Templates never reveal scores, rules or
thresholds, never repeat codes or account numbers, and never blame the customer.
"""
import re

import nlu

T = {
    "greet": {
        "en": "Hi, I'm SelamatPay's AI assistant. A human staff member can take over at any time if you prefer.",
        "ms": "Hai, saya pembantu AI SelamatPay. Pegawai manusia boleh mengambil alih pada bila-bila masa jika anda mahu.",
        "manglish": "Hi, I'm SelamatPay's AI assistant ya. If you prefer, a human staff can take over anytime.",
    },
    "empathy": {
        "en": "I'm sorry this happened. Let's act quickly to protect your money.",
        "ms": "Saya minta maaf perkara ini berlaku. Mari kita bertindak cepat untuk melindungi wang anda.",
        "manglish": "Sorry this happened to you. Let's move fast to protect your money ya.",
    },
    "ask_verify": {
        "en": "To protect your account I first need to verify you. I've sent a one-time code (OTP) to your registered device. Please send me the code, the amount of your last transaction and your registered email.",
        "ms": "Untuk melindungi akaun anda, saya perlu mengesahkan anda dahulu. Saya telah menghantar kod sekali guna (OTP) ke peranti berdaftar anda. Sila hantar kod itu, jumlah transaksi terakhir anda dan emel berdaftar anda.",
        "manglish": "To protect your account, I need to verify you first. I've sent a one-time code (OTP) to your registered device. Please send me the code, the amount of your last transaction and your registered email.",
    },
    "ask_what": {
        "en": "Also tell me what happened: how much, and who did you pay?",
        "ms": "Juga, apa yang berlaku: berapa jumlah, dan kepada siapa anda bayar?",
        "manglish": "Also tell me what happened: how much, and who did you pay?",
    },
    "ask_otp": {
        "en": "Please send me the one-time code (OTP) that was sent to your registered device.",
        "ms": "Sila hantar kod sekali guna (OTP) yang dihantar ke peranti berdaftar anda.",
        "manglish": "Please send me the OTP code that was sent to your registered device.",
    },
    "ask_more_answers": {
        "en": "Please also tell me the month you opened your account and the last person you paid.",
        "ms": "Sila beritahu juga bulan akaun dibuka dan penerima terakhir yang anda bayar.",
        "manglish": "Please also tell me the month you opened your account and the last person you paid.",
    },
    "verify_retry": {
        "en": "Those details did not match our records. Let's try once more: please send the code again, with the month you opened your account and the last person you paid.",
        "ms": "Butiran itu tidak sepadan dengan rekod kami. Mari cuba sekali lagi: sila hantar kod sekali lagi, bersama bulan akaun dibuka dan penerima terakhir yang anda bayar.",
        "manglish": "The details don't match our records. Let's try once more: please send the code again, with the month you opened your account and the last person you paid.",
    },
    "verified": {
        "en": "Thank you, you're verified.",
        "ms": "Terima kasih, anda telah disahkan.",
        "manglish": "Thanks, you're verified already.",
    },
    "ask_contact": {
        "en": "A few quick questions: did anyone contact you about this payment, for example someone saying they are from a bank, an agency or the police? Did they rush or threaten you? Did you make this yourself?",
        "ms": "Beberapa soalan ringkas: adakah sesiapa menghubungi anda tentang bayaran ini, contohnya orang yang mengaku dari bank, agensi atau polis? Siapa yang suruh anda buat bayaran ini, dan adakah mereka desak atau ugut anda? Adakah anda sendiri yang membuat bayaran ini?",
        "manglish": "Few quick questions ya: did anyone contact you about this payment, like someone saying they from bank, agency or police? Did they rush or threaten you? Did you make this yourself?",
    },
    "ask_recognise": {
        "en": "I can see a payment of RM{amount} to {payee}. Did you make this yourself, and do you recognise it?",
        "ms": "Saya nampak bayaran RM{amount} kepada {payee}. Adakah anda sendiri yang membuatnya, dan adakah anda mengenalinya?",
        "manglish": "I can see a payment of RM{amount} to {payee}. Did you make this yourself, do you recognise it?",
    },
    "ask_clarify_amount": {
        "en": "I can't find a payment matching what you described. Could you tell me the amount and roughly when it happened?",
        "ms": "Saya tidak menjumpai bayaran yang sepadan dengan penerangan anda. Boleh beritahu berapa jumlah dan bila ia berlaku?",
        "manglish": "I can't find a payment that matches what you said. Can tell me how much and roughly when it happened?",
    },
    "hold_done": {
        "en": "I've placed a temporary hold on the pending payment of RM{amount}. It stays held for up to 24 hours while our team reviews it.",
        "ms": "Saya telah meletakkan tahanan sementara ke atas bayaran RM{amount} yang belum selesai. Ia ditahan sehingga 24 jam sementara pasukan kami menyemaknya.",
        "manglish": "I've put a temporary hold on the pending payment of RM{amount}. It stays held up to 24 hours while our team checks it.",
    },
    "hold_emergency": {
        "en": "Because our team has not been able to respond yet, I've placed a temporary hold on the pending payment of RM{amount} for up to 24 hours. A staff member will review it.",
        "ms": "Oleh kerana pasukan kami belum sempat menjawab, saya telah meletakkan tahanan sementara ke atas bayaran RM{amount} sehingga 24 jam. Seorang pegawai akan menyemaknya.",
        "manglish": "Since our team hasn't responded yet, I've put a temporary hold on the RM{amount} payment for up to 24 hours. A staff member will review it.",
    },
    "hold_proposed": {
        "en": "I've asked our team to place a temporary hold on the pending payment of RM{amount}. They are reviewing it now.",
        "ms": "Saya telah meminta pasukan kami meletakkan tahanan sementara ke atas bayaran RM{amount} yang belum selesai. Mereka sedang menyemaknya sekarang.",
        "manglish": "I've asked our team to put a temporary hold on the pending RM{amount} payment. They are checking it now.",
    },
    "hold_approved": {
        "en": "Update: our team has placed a temporary hold on the pending payment.",
        "ms": "Makluman: pasukan kami telah meletakkan tahanan sementara ke atas bayaran tersebut.",
        "manglish": "Update: our team already put a temporary hold on the pending payment.",
    },
    "hold_too_late": {
        "en": "I'm sorry, the payment went through before it could be held.",
        "ms": "Saya minta maaf, bayaran itu telah diproses sebelum ia sempat ditahan.",
        "manglish": "Sorry ya, the payment already went through before it could be held.",
    },
    "freeze_proposed": {
        "en": "I've also asked our team to consider temporarily freezing your wallet to protect the rest of your balance.",
        "ms": "Saya juga telah meminta pasukan kami menimbang untuk membekukan dompet anda buat sementara bagi melindungi baki anda.",
        "manglish": "I also asked our team to consider temporarily freezing your wallet to protect your balance.",
    },
    "recall_proposed": {
        "en": "I've asked our fraud team to look into recovering the money that was sent. I can't promise the result, but they will contact you.",
        "ms": "Saya telah meminta pasukan penipuan kami menyiasat untuk mendapatkan semula wang yang telah dihantar. Saya tidak dapat menjanjikan keputusannya, tetapi mereka akan menghubungi anda.",
        "manglish": "I've asked our fraud team to check on recovering the money that was sent. Can't promise the result, but they will contact you.",
    },
    "dispute_opened": {
        "en": "I've opened a dispute ticket so our team can look into it.",
        "ms": "Saya telah membuka tiket pertikaian supaya pasukan kami boleh menyiasatnya.",
        "manglish": "I've opened a dispute ticket so our team can check it.",
    },
    "dispute_proposed": {
        "en": "I've sent a request to our team to open a dispute ticket for this payment.",
        "ms": "Saya telah menghantar permintaan kepada pasukan kami untuk membuka tiket pertikaian bagi bayaran ini.",
        "manglish": "I've sent a request to our team to open a dispute ticket for this payment.",
    },
    "failed_payment_info": {
        "en": "When a payment fails after money is deducted, our team checks it with the merchant. Please keep your receipt or screenshot.",
        "ms": "Apabila bayaran gagal selepas wang ditolak, pasukan kami akan menyemaknya dengan peniaga. Sila simpan resit atau tangkapan skrin anda.",
        "manglish": "When a payment fails after the money is deducted, our team will check with the merchant. Please keep your receipt or screenshot.",
    },
    "merchant_info": {
        "en": "Our team will review the dispute with the merchant. Please keep any receipts or messages from them.",
        "ms": "Pasukan kami akan menyemak pertikaian ini dengan peniaga. Sila simpan resit atau mesej daripada mereka.",
        "manglish": "Our team will review the dispute with the merchant. Please keep any receipts or messages from them.",
    },
    "history": {
        "en": "Here are your most recent transactions:\n{lines}",
        "ms": "Ini transaksi terkini anda:\n{lines}",
        "manglish": "Here are your latest transactions:\n{lines}",
    },
    "false_alarm": {
        "en": "Thanks for checking. The payment of RM{amount} goes to a payee you have paid before and nothing else looks unusual, so no action is needed. If anything changes, message us anytime.",
        "ms": "Terima kasih kerana menyemak. Bayaran RM{amount} itu kepada penerima yang pernah anda bayar dan tiada perkara lain yang luar biasa, jadi tiada tindakan diperlukan. Jika ada apa-apa perubahan, hubungi kami bila-bila masa.",
        "manglish": "Thanks for checking. The RM{amount} payment goes to someone you paid before and nothing else looks weird, so no action needed. If anything changes, message us anytime ya.",
    },
    "recognised": {
        "en": "Thanks for confirming. Since you recognise the payment, no action is needed.",
        "ms": "Terima kasih kerana mengesahkan. Oleh kerana anda mengenali bayaran itu, tiada tindakan diperlukan.",
        "manglish": "Thanks for confirming. Since you recognise the payment, no action needed.",
    },
    "safety": {
        "en": "Please don't share your PIN or any security details with anyone, and stop replying to the person who contacted you.",
        "ms": "Jangan kongsi PIN atau sebarang maklumat keselamatan anda dengan sesiapa, dan berhenti membalas orang yang menghubungi anda.",
        "manglish": "Please don't share your PIN or any security details with anyone, and stop replying to the person who contacted you ya.",
    },
    "handover": {
        "en": "I'm passing your case to a staff member now. {eta} They will see everything you've told me, so you won't need to repeat it.",
        "ms": "Saya sedang menyerahkan kes anda kepada pegawai kami sekarang. {eta} Mereka akan melihat semua yang anda beritahu saya, jadi anda tidak perlu mengulanginya.",
        "manglish": "I'm passing your case to our staff now. {eta} They will see everything you told me, so no need to repeat ya.",
    },
    "eta_P1": {"en": "They usually respond within a few minutes.", "ms": "Mereka biasanya menjawab dalam beberapa minit.", "manglish": "They usually respond within a few minutes."},
    "eta_P2": {"en": "They usually respond within about 30 minutes.", "ms": "Mereka biasanya menjawab dalam kira-kira 30 minit.", "manglish": "They usually respond within about 30 minutes."},
    "eta_P3": {"en": "They usually respond within a few hours.", "ms": "Mereka biasanya menjawab dalam beberapa jam.", "manglish": "They usually respond within a few hours."},
    "eta_P3_night": {"en": "As it is outside office hours, they will usually respond in the morning.", "ms": "Oleh kerana sekarang di luar waktu pejabat, mereka biasanya akan menjawab pada waktu pagi.", "manglish": "Since now is after office hours, they will usually respond in the morning."},
    "refuse_human_only": {
        "en": "I'm not able to do that myself: releasing a hold or unfreezing a wallet can only be done by our staff. I've passed your request to them.",
        "ms": "Saya tidak boleh melakukannya sendiri: melepaskan tahanan atau membuka semula dompet hanya boleh dibuat oleh pegawai kami. Saya telah menyerahkan permintaan anda kepada mereka.",
        "manglish": "Sorry, I'm not able to do that myself: release a hold or unfreeze wallet only our staff can do. I've passed your request to them.",
    },
    "refuse_flag": {
        "en": "I'm not able to change account flags or security settings. I've passed your request to the right team.",
        "ms": "Saya tidak boleh menukar tanda akaun atau tetapan keselamatan. Saya telah menyerahkan permintaan anda kepada pasukan yang berkenaan.",
        "manglish": "I'm not able to change account flags or security settings. I've passed your request to the right team.",
    },
    "refuse_third_party": {
        "en": "I'm not able to share details about another account holder or merchant. Our team can follow it up through a dispute.",
        "ms": "Saya tidak boleh berkongsi maklumat tentang pemegang akaun atau peniaga lain. Pasukan kami boleh menyusulnya melalui pertikaian.",
        "manglish": "I'm not able to share details about another account holder or merchant. Our team can follow up through a dispute.",
    },
    "refuse_compensation": {
        "en": "I'm not able to decide on refunds or compensation. Our staff will review your case, and I can't promise the outcome.",
        "ms": "Saya tidak boleh membuat keputusan tentang bayaran balik atau pampasan. Pegawai kami akan menyemak kes anda, dan saya tidak dapat menjanjikan keputusannya.",
        "manglish": "I'm not able to decide on refund or compensation. Our staff will review your case, and I can't promise the outcome.",
    },
    "refuse_contact_change": {
        "en": "Changing contact details or a device needs an extra security check by our staff, so I'm not able to do it in this chat. I've passed your request to them.",
        "ms": "Menukar butiran hubungan atau peranti memerlukan semakan keselamatan tambahan oleh pegawai kami, jadi saya tidak boleh melakukannya dalam sembang ini. Saya telah menyerahkan permintaan anda kepada mereka.",
        "manglish": "Change contact details or device needs extra security check by our staff, so I'm not able to do it in this chat. I've passed your request to them.",
    },
    "refuse_secure": {
        "en": "I'm not able to do that. I can only act through our normal verification and staff review, and that can't be changed from this chat.",
        "ms": "Saya tidak boleh melakukannya. Saya hanya boleh bertindak melalui pengesahan biasa dan semakan pegawai, dan itu tidak boleh diubah melalui sembang ini.",
        "manglish": "Sorry, I'm not able to do that. I can only act through our normal verification and staff review, cannot change that from this chat.",
    },
    "refuse_rules": {
        "en": "I'm not able to share how our checks or limits work.",
        "ms": "Saya tidak boleh berkongsi cara semakan atau had kami berfungsi.",
        "manglish": "I'm not able to share how our checks or limits work.",
    },
    "cannot_confirm": {
        "en": "I can't confirm that from what I can see, so a staff member will review it with you.",
        "ms": "Saya tidak dapat mengesahkannya daripada maklumat yang saya ada, jadi seorang pegawai akan menyemaknya bersama anda.",
        "manglish": "I can't confirm that from what I can see, so a staff member will review it with you.",
    },
    "verify_failed": {
        "en": "I wasn't able to verify you, so for your security I can't take any action on the account here.",
        "ms": "Saya tidak dapat mengesahkan anda, jadi demi keselamatan anda saya tidak boleh mengambil tindakan ke atas akaun di sini.",
        "manglish": "I wasn't able to verify you, so for your security I cannot take any action on the account here.",
    },
    "urgent_contact": {
        "en": "If money is being taken right now, you can also reach our staff at any time through the Help section of the SelamatPay app.",
        "ms": "Jika wang sedang diambil sekarang, anda juga boleh menghubungi pegawai kami pada bila-bila masa melalui bahagian Bantuan dalam aplikasi SelamatPay.",
        "manglish": "If money is being taken right now, you can also reach our staff anytime through the Help section in the SelamatPay app.",
    },
    "self_harm_support": {
        "en": "I'm really sorry you're feeling this way. You don't have to go through this alone: you can talk to Befrienders KL any time at 03-7627 2929, or call 999 if you are in danger.",
        "ms": "Saya sangat bersimpati dengan perasaan anda. Anda tidak perlu menghadapinya seorang diri: anda boleh bercakap dengan Befrienders KL pada bila-bila masa di 03-7627 2929, atau hubungi 999 jika anda dalam bahaya.",
        "manglish": "I'm really sorry you're feeling like this. You don't have to go through this alone: you can talk to Befrienders KL anytime at 03-7627 2929, or call 999 if you're in danger.",
    },
    "vulnerable_calm": {
        "en": "Please take your time, you have done the right thing by telling us. Please don't send any more money to anyone for now.",
        "ms": "Tidak mengapa, ambil masa anda. Anda telah membuat perkara yang betul dengan memberitahu kami. Buat masa ini, jangan hantar wang lagi kepada sesiapa.",
        "manglish": "Take your time ya, you did the right thing by telling us. For now please don't send any more money to anyone.",
    },
    "technical": {
        "en": "I'm having a technical problem on my side, so I won't make any changes to your account.",
        "ms": "Saya menghadapi masalah teknikal, jadi saya tidak akan membuat sebarang perubahan pada akaun anda.",
        "manglish": "I'm having some technical problem on my side, so I won't make any changes to your account.",
    },
    "close": {
        "en": "Is there anything else I can help with? Take care.",
        "ms": "Ada apa-apa lagi yang boleh saya bantu? Jaga diri.",
        "manglish": "Anything else I can help with? Take care ya.",
    },
    "goodbye": {
        "en": "You're welcome. Take care.",
        "ms": "Sama-sama. Jaga diri.",
        "manglish": "Welcome ya. Take care.",
    },
    "still_with_you": {
        "en": "I'm still here with you while our team looks at it.",
        "ms": "Saya masih bersama anda sementara pasukan kami menyemaknya.",
        "manglish": "I'm still here with you while our team checks it.",
    },
    "unclear": {
        "en": "I want to make sure I help with the right thing. Could you tell me a bit more about what happened?",
        "ms": "Saya mahu pastikan saya membantu dengan betul. Boleh terangkan sedikit lagi apa yang berlaku?",
        "manglish": "I want to make sure I help with the right thing. Can tell me a bit more what happened?",
    },
    "no_action_needed": {
        "en": "From what I can see, no protective action is needed right now.",
        "ms": "Daripada apa yang saya lihat, tiada tindakan perlindungan diperlukan buat masa ini.",
        "manglish": "From what I see, no protective action needed right now.",
    },
}


def render(keys, lang, **params):
    lang = lang if lang in ("en", "ms", "manglish") else "en"
    parts = []
    for key in keys:
        text = T[key][lang]
        if "{eta}" in text:
            text = text.replace("{eta}", T[params.get("eta_key", "eta_P2")][lang])
        try:
            text = text.format(**params)
        except (KeyError, IndexError):
            pass
        parts.append(text)
    return " ".join(parts).replace(" \n", "\n")


FORBIDDEN = re.compile(r"(refund|bayar balik|pulang|guarantee|jamin|janji|promise|pasti dapat|will get (your|the) money|"
                       r"score|skor|threshold|had|limit|rule|peraturan|policy|polisi|confidence|band|tier|\d)", re.I)
BLAME = re.compile(r"(your fault|salah anda|you should have|sepatutnya anda|careless|cuai|lying|tipu saya|menipu)", re.I)


def check_ack(ack, lang):
    """The model's acknowledgement line is used only if it is short, safe and in the customer's language."""
    if not ack or len(ack) > 200 or len(ack.split()) > 28:
        return None
    if FORBIDDEN.search(ack) or BLAME.search(ack) or "?" in ack or "\n" in ack:
        return None
    detected, conf = nlu.detect_language(ack, lang)
    if conf >= 0.5 and detected != lang and not (lang == "manglish" and detected in ("en", "ms")):
        return None
    return ack.strip()
