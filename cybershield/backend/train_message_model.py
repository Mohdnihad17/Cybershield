"""Train on labeled messages and evaluate offline. Run from the backend directory."""
import argparse
import csv
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from analyzers import message_ml as ml


def read_examples(path):
    rows = {}
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        if not {'label', 'text'} <= set(reader.fieldnames or []):
            raise ValueError(f'{path} needs text and label columns')
        for row in reader:
            if row.get('kind', 'message') != 'message':
                continue
            text = ' '.join(row['text'].lower().split())
            label = row['label'].strip().lower()
            if not text or label not in {'legit','scam'}:
                raise ValueError(f'Invalid message or label at {path}:{reader.line_num}')
            if text in rows and rows[text] != label:
                raise ValueError(f'Conflicting labels at {path}:{reader.line_num}')
            rows[text] = label
    if set(rows.values()) != {'legit','scam'}:
        raise ValueError(f'{path} needs examples of both classes')
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--train', type=Path, default=Path('tests/dataset.csv'))
    parser.add_argument('--test', type=Path, default=Path('tests/holdout.csv'))
    args = parser.parse_args()
    train, test = read_examples(args.train), read_examples(args.test)
    if train.keys() & test.keys():
        raise ValueError('Remove duplicate messages shared by training and test files.')
    vectorizer = TfidfVectorizer(analyzer=ml.terms)
    vectors = vectorizer.fit_transform(train.keys())
    classifier = LogisticRegression(class_weight='balanced', max_iter=1000)
    classifier.fit(vectors, list(train.values()))
    model = {'intercept': float(classifier.intercept_[0]), 'training_messages': len(train),
             'features': {term: [float(vectorizer.idf_[i]), float(classifier.coef_[0,i])]
                          for term,i in vectorizer.vocabulary_.items()}}
    os.environ['INTEL_OFFLINE'] = '1'
    from analyzers.message import analyze
    counts = {name: [0,0,0,0] for name in ('rules','ml','hybrid')}
    for text, label in test.items():
        rules = analyze(text, use_ml=False).build()['risk_score'] >= 25
        score = ml.predict(text, model)
        expected = classifier.predict_proba(vectorizer.transform([text]))[0,1]
        if score is not None and abs(score - expected) > 1e-8:
            raise RuntimeError('Exported classifier differs from training pipeline')
        learned = score is not None and score >= ml.THRESHOLD
        for name, flagged in [('rules', rules), ('ml', learned), ('hybrid', rules or learned)]:
            idx = (0 if flagged else 1) if label == 'scam' else (2 if flagged else 3)
            counts[name][idx] += 1
    print('Training messages:',len(train),' Test messages:',len(test))
    for name, (tp,fn,fp,tn) in counts.items():
        print(f'{name:7} caught={tp} missed={fn} false_alarms={fp} correct_legit={tn}')
    with NamedTemporaryFile('w', dir=ml.MODEL.parent, delete=False, encoding='utf-8') as tmp:
        json.dump(model,tmp,ensure_ascii=False)
    os.replace(tmp.name, ml.MODEL)
    print('Saved',ml.MODEL)


if __name__ == '__main__':
    main()
