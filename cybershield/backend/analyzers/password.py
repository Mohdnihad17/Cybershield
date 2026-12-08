"""Password check. The password is only used in memory for this call: it is never stored or logged."""
import math, re
from .common import Result

COMMON = {'password', '123456', '12345678', '123456789', 'qwerty', 'abc123', '111111', 'iloveyou', 'admin', 'welcome',
          'letmein', 'monkey', 'dragon', 'passw0rd', 'india', 'india123', 'sachin', 'krishna', 'qwerty123', '1q2w3e4r',
          '123123', '000000', 'admin123', 'login', 'princess', 'sunshine', 'football', 'cricket', 'whatever', 'master',
          'shadow', 'superman', 'hello', 'freedom', 'trustno1', 'bollywood', 'ganesh', 'laptop', 'mobile'}
SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm']

def _has_sequence(low):
    for s in SEQUENCES:
        for seq in (s, s[::-1]):
            if any(seq[i:i + 4] in low for i in range(len(seq) - 3)):
                return True
    return False

def analyze(pw):
    res = Result('password', 'Not stored')
    low, n = pw.lower(), len(pw)
    has = {'lower': bool(re.search('[a-z]', pw)), 'upper': bool(re.search('[A-Z]', pw)),
           'digit': bool(re.search(r'\d', pw)), 'symbol': bool(re.search(r'[^A-Za-z0-9]', pw))}
    pool = 26 * has['lower'] + 26 * has['upper'] + 10 * has['digit'] + 32 * has['symbol']
    entropy = n * math.log2(pool) if pool else 0
    common = low in COMMON or re.sub(r'[^a-z]+$', '', low) in COMMON
    repeated, seq = bool(re.search(r'(.)\1{2,}', pw)), _has_sequence(low)
    entropy = max(0, entropy - (10 if repeated else 0) - (10 if seq else 0))
    res.score = 100 if common else round(100 * (1 - min(entropy, 80) / 80))
    repeated_block = re.fullmatch(r'(.{1,12}?)\1{2,}', low, re.S)
    if repeated_block:
        res.score = max(res.score, 75)
        res.add('high', 'Repeated password pattern',
                f'The same {len(repeated_block[1])}-character block repeats throughout this password.')
    res.extra['criteria'] = [
        {'label': 'At least 12 characters', 'passed': n >= 12}, {'label': 'Contains lowercase letters', 'passed': has['lower']},
        {'label': 'Contains uppercase letters', 'passed': has['upper']}, {'label': 'Contains numbers', 'passed': has['digit']},
        {'label': 'Contains symbols', 'passed': has['symbol']}, {'label': 'Not a commonly used password', 'passed': not common},
        {'label': 'No repeated characters (aaa)', 'passed': not repeated}, {'label': 'No simple sequences (abcd, 1234)', 'passed': not seq}]
    if common:
        res.add('critical', 'Very common password', 'This password (or a close variation) is among the first ones attackers try.')
    if n < 8:
        res.add('high', 'Too short', f'Only {n} characters. Aim for 12 or more.')
    elif n < 12:
        res.add('medium', 'Could be longer', f'{n} characters. Longer passwords are much harder to guess.')
    if pool and sum(has.values()) < 3:
        res.add('low', 'Limited character variety', 'Mixing letters, numbers and symbols helps, but length matters most.')
    if repeated:
        res.add('medium', 'Repeated characters', 'Patterns like "aaa" make a password easier to guess.')
    if seq:
        res.add('medium', 'Simple sequence', 'Sequences like "abcd" or "1234" are guessed early.')
    res.add('info', 'Estimated strength', f'About {round(entropy)} bits of entropy. This is a rough estimate, not a guarantee.')
    res.rec('Use a long passphrase (4 or more random words) or a password manager.',
            'Use a different password for every account.', 'Turn on two-step verification where available.')
    return res
