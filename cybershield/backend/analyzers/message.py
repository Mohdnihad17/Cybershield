"""Scam message check. Rule-based, tuned for common Indian fraud patterns."""
import re
import requests
from . import message_ml
from .common import Result, advice
from . import url as url_check, intel, safenet

# (severity, title, description, weight, [patterns that must ALL match], recommendation)
RULES = [
 ('high', 'Traffic fine payment link', 'A traffic fine is paired with a payment demand and a threat or urgent deadline.', 30,
  [r'\b(challan|traffic fine|parking fine|vehicle fine)\b', r'\b(pay now|pay immediately|pay today|settle now)\b', r'https?://|www\.', r'\b(legal action|penalty|court|deadline|prosecution)\b'],
  'Check the notice independently through the transport authority.'),
 ('high', 'Parcel accusation and remote interview', 'A parcel accusation is paired with a request to contact an officer remotely.', 40,
  [r'\b(parcel|shipment|package)\b', r'\b(illegal items|contraband|narcotics|illegal goods)\b', r'\b(join|connect|call|contact|speak)\b.{0,70}\b(skype|video call|whatsapp|telegram)\b'],
  'Verify the claim through an independently obtained official contact.'),
 ('high', 'Paid review recruitment', 'A paid rating task directs you to a private messaging channel.', 30,
  [r'\b(rate|like|review)\b.{0,24}\b(hotels?|restaurants?|videos?|products?|listings?)\b', r'\b(earn|paid|commission|make rs|income)\b', r'\b(telegram|whatsapp)\b'],
  'Verify the recruiter independently before sharing information or paying a fee.'),
 ('medium', 'Urgency or pressure', 'Scammers rush you so you do not think.', 12,
  [r'\b(urgent(ly)?|immediately|right now|within \d+ ?(hours?|hrs|minutes?|mins)|last (chance|warning)|expires? (today|soon)|final notice)\b'], None),
 ('medium', 'Threat of account block', 'The message threatens to block or close something unless you act.', 15,
  [r'\b(account|card|sim|number|wallet|upi)\b.{0,40}\b(block(ed)?|suspend(ed)?|deactivat\w*|clos(ed|ure)|freez\w*|frozen)\b'], None),
 ('high', 'Fake KYC or document update', 'Banks do not ask you to update KYC, PAN or Aadhaar through links or messages.', 25,
  [r'\b(re-?kyc|kyc|pan\s*(card)?\s*(update|verif\w*|link\w*)|aadhaar\s*(update|verif\w*|link\w*))\b', r'\b(block\w*|suspend\w*|expired?|urgent\w*|immediately|abhi|otp|click|call now)\b|https?://|www\.'],
  'For KYC, open your bank app or visit the branch yourself.'),
 ('critical', 'Asks for OTP, PIN or password', 'No real bank or service asks you to share an OTP, PIN or password.', 35,
  [r'\b(otp|cvv|upi\s*pin|atm\s*pin|mpin|pin|password)\b', r'\b(share|send|tell|give|enter|provide|forward|reply)\b'],
  'Never share an OTP, PIN or CVV with anyone, even someone claiming to be bank staff.'),
 ('critical', 'Request for a verification or recovery code', 'The message asks you to disclose an authentication code.', 35,
  [r'\b(?:send|share|provide|forward|tell|read|give)\s+(?:(?:me|us|your|the|that|my|our|back|new|a)\s+){0,4}(?:one[- ]time|verification|recovery|backup|login|authentication)\s+(?:code|password)\b'],
  'Keep verification and recovery codes private.'),
 ('high', 'UPI collect-request trick', 'You never need to approve a request or enter a PIN to receive money.', 30,
  [r'\b(collect\s*request|approve (the |this )?(request|payment)|accept (the |this )?request|enter (your )?upi pin to (receive|get)|scan (the |this )?(qr|code).{0,30}(receive|get|refund|claim))\b'],
  'To receive money you never enter a UPI PIN. Decline unexpected requests.'),
 ('high', 'Courier or customs scam', 'A parcel is mentioned together with a fee, address or confirmation request.', 28,
  [r'\b(parcel|courier|package|consignment|customs|india post|fedex|dhl|bluedart|delhivery)\b', r'\b(held|seized|pending|fee|charges?|duty|pay|redeliver|address|confirm)\b'],
  'Track parcels only on the courier’s official app or website.'),
 ('critical', 'Digital arrest or fake officer', 'Callers posing as police or agencies and talking about arrest or cases are a known scam.', 40,
  [r'\b(digital arrest|cbi|narcotics|ncb|money laundering|enforcement directorate|ed officer|customs officer|trai|cyber ?crime branch)\b', r'\b(arrest|warrant|video call|skype|case|investigation|verification)\b'],
  'No agency arrests people over a video call or collects money this way. Hang up.'),
 ('high', 'Fake job or easy-income offer', 'Easy online work with high pay that moves to WhatsApp or Telegram is a common scam.', 28,
  [r'\b(work from home|part[- ]?time job|earn (rs\.?|₹|inr)?\s?\d[\d,]*|per day|daily income|task|like (and )?subscribe|data entry)\b', r'\b(whatsapp|telegram|registration|deposit|join|commission|apply)\b'],
  'Genuine employers do not charge a fee to hire you. Verify the company independently.'),
 ('high', 'Asks for an upfront fee', 'Fees paid before receiving something are a classic scam sign.', 25,
  [r'\b(registration fee|processing fee|refundable|security deposit|activation fee|customs fee|clearance fee|gift ?card)\b', r'\b(pay(ment|ing)?|transfer|buy|purchase|send|redeem|claim|jobs?|join|prize|selected|commission)\b'], None),
 ('high', 'Prize or lottery claim', 'You cannot win a contest you did not enter.', 28,
  [r'\b(lottery|lucky draw|you (have )?won|you are (the )?winner|prize|kbc|claim (your )?(reward|prize|gift))\b', r'\b(claim|redeem|pay|won|winner|selected|click|fee)\b'], None),
 ('high', 'Utility disconnection threat', 'Fake "your power will be cut tonight" messages are a common scam.', 25,
  [r'\b(electricity|power|current|gas|water|mobile)\b.{0,50}\b(disconnect\w*|cut off|terminat\w*)\b'],
  'Check bills only on your utility’s official app or website.'),
 ('medium', 'Reward points expiring', 'Fake "points expiring" messages are used to push you to a phishing link.', 20,
  [r'\b(reward points?|credit card points?).{0,30}(expir\w*|redeem)\b'], None),
 ('medium', 'Moves you to WhatsApp or Telegram', 'Scammers move chats to messaging apps to avoid detection.', 10,
  [r'\b(contact|message|chat|join|dm)\b.{0,25}\b(whatsapp|telegram|signal)\b'], None),
]
RULES = [(s, t, d, w, [re.compile(p, re.I | re.S) for p in ps], r) for s, t, d, w, ps, r in RULES]
URL_RE = re.compile(r'(?:https?://|www\.)[^\s<>"\']+|\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|t\.co|is\.gd|goo\.gl|shorturl\.at)/\S+', re.I)

# "Do not share your OTP" is a warning, not a request, so those phrases are ignored when matching rules.
NEGATED = re.compile(r"\b(do not|don['’]?t|never|not to)\s+(share|give|tell|disclose|reveal|forward|send|provide|read)(\s+\w+){0,6}", re.I)

def analyze(text, *, use_ml=True):
    res = Result('message', ' '.join(text.split())[:80])
    clean = NEGATED.sub(' ', text)
    for sev, title, desc, weight, pats, rec in RULES:
        matches = [p.search(clean) for p in pats]
        if all(matches):
            res.add(sev, title, f'{desc} Matched: "{matches[0].group(0).strip()[:60]}".', weight)
            res.findings[-1]['phrases'] = list(dict.fromkeys(
                m.group(0).strip()[:60] for m in matches
            ))
            if rec:
                res.rec(rec)
    to_check = []
    for raw in list(dict.fromkeys(u.rstrip('.,)!?;:') for u in URL_RE.findall(text)))[:5]:
        full = url_check.normalize(raw)
        flags, host, score = url_check.assess(raw)
        to_check.append(full)
        if not safenet.offline() and url_check.registered_domain(host) in url_check.SHORTENERS:
            try:                                 # unshorten, then judge the real destination
                final, hops = safenet.follow(full)
                if len(hops) > 1:
                    to_check.append(final)
                    flags = flags + [(s, f'Final destination: {t}', d, round(w * 0.8)) for s, t, d, w in url_check.assess(final)[0] if s != 'info']
                    score = min(100, sum(x[3] for x in flags))
            except (ValueError, requests.RequestException):
                pass
        if score >= 25:
            why = '; '.join(x[1] for x in flags)
            res.add('critical' if score >= 75 else 'high' if score >= 50 else 'medium', f'Suspicious link: {host}', why + '.', round(score * 0.6))
        else:
            res.add('low', 'Message contains a link', f'Link to {host}. Do not open links from unexpected messages.', 5)
    sources = intel.check_all(to_check)
    if sources:
        res.extra['sources'] = sources
        intel.apply(res, sources)
    if use_ml:
        message_ml.apply(res, text)
    if not res.findings:
        res.add('info', 'No known scam patterns found', 'This is a pattern check. It does not prove the message is safe.', 0)
    advice(res, min(100, sum(f['_w'] for f in res.findings)))
    res.rec('If unsure, contact the organisation using the number on its official website or your card.')
    return res
