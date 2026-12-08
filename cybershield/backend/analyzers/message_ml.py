"""Local inference for the JSON model exported by train_message_model.py."""
import json
import math
import os
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

MODEL = Path(__file__).with_name('message_model.json')
THRESHOLD = 0.5


def terms(text):
    words = re.findall(r'(?u)\b\w+\b', text.lower())
    return words + [' '.join(pair) for pair in zip(words, words[1:])]


@lru_cache(maxsize=1)
def load_model():
    if MODEL.is_file():
        return json.loads(MODEL.read_text(encoding='utf-8'))
    return None


def prediction_details(text, model):
    features = model['features']
    weights = {term: count * features[term][0]
               for term, count in Counter(terms(text)).items() if term in features}
    norm = math.sqrt(sum(weight ** 2 for weight in weights.values()))
    if not norm:
        return None, []
    contributions = {term: weight * features[term][1] / norm
                     for term, weight in weights.items()}
    logit = model['intercept'] + sum(contributions.values())
    ranked = sorted(contributions, key=contributions.get, reverse=True)
    evidence = [term for term in ranked if contributions[term] > 0][:3]
    return 1 / (1 + math.exp(-logit)), evidence


def predict(text, model):
    return prediction_details(text, model)[0]


def apply(result, text):
    model = load_model()
    if model is None:
        return
    score, evidence = prediction_details(text, model)
    flagged = score is not None and score >= THRESHOLD
    result.extra['message_ml'] = {'score': score, 'threshold': THRESHOLD, 'flagged': flagged,
                                  'supporting_terms': evidence if flagged else []}
    if os.getenv('CYBERSHIELD_ML_MODE', 'observe').lower() == 'hybrid' and flagged:
        rule_score = sum(item['_w'] for item in result.findings)
        result.add('medium', 'Experimental message classifier',
                   'Highlighted terms increased the model’s scam score based on its training examples.',
                   max(0, 25 - rule_score))
        result.findings[-1]['phrases'] = evidence
