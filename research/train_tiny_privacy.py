#!/usr/bin/env python3
"""Synthetic-only token classifier experiment; not a privacy enforcement model."""
import argparse
import collections
import json
import math
import random
from pathlib import Path

DIM = 256
SEED = 7
LABELS = ('email', 'secret')
MASK = (1 << 64) - 1


def features(token):
    data = token.encode('utf-8')
    out = collections.Counter()
    for n in (1, 2, 3):
        for i in range(len(data) - n + 1):
            h = 1469598103934665603 ^ SEED
            for c in data[i:i+n]:
                h = ((h ^ c) * 1099511628211) & MASK
            out[h % DIM] += 1
    return out


def dataset(split, count):
    rng = random.Random({'train': 23, 'holdout': 79}[split])
    alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    def word(n):
        return ''.join(rng.choice(alphabet) for _ in range(n))
    records = []
    for i in range(count):
        a, b = word(6).lower(), word(9).lower()
        if split == 'train':
            cases = ((f'{a}.{b}@example.invalid', 'email'),
                     (f'{a}+{b}@mail.example.test', 'email'),
                     ('sk-fixture-' + word(24), 'secret'),
                     ('ghp_' + word(36), 'secret'),
                     (f'{a}_{b}', 'benign'),
                     (f'https://example.invalid/{a}', 'benign'),
                     (f'build-{word(24)}', 'benign'),
                     ('sha256:' + ''.join(rng.choice('0123456789abcdef') for _ in range(64)), 'benign'))
        else:
            cases = ((f'{a}-{b}@dept.example.org', 'email'),
                     (f'{a}{i}@sub.example.net', 'email'),
                     ('github_pat_fixture_' + word(32), 'secret'),
                     ('dummy_credential_' + word(40), 'secret'),
                     (f'{a}.{b}.json', 'benign'),
                     (f'http://example.net/{b}', 'benign'),
                     (f'job_{word(32)}', 'benign'),
                     ('trace:' + ''.join(rng.choice('0123456789abcdef') for _ in range(40)), 'benign'))
        records.extend(cases)
    rng.shuffle(records)
    return records


def sigmoid(x):
    return 1 / (1 + math.exp(-max(-30, min(30, x))))


def train(records):
    rng = random.Random(44)
    rows = [(features(token), label) for token, label in records]
    weights = [[0.0] * DIM for _ in LABELS]
    biases = [0.0] * len(LABELS)
    for epoch in range(24):
        rng.shuffle(rows)
        lr = 0.08 / (1 + epoch * 0.25)
        for x, label in rows:
            for k, target in enumerate(LABELS):
                w = weights[k]
                z = biases[k] + sum(w[i] * c for i, c in x.items())
                err = float(label == target) - sigmoid(z)
                step = lr * err
                for i, c in x.items():
                    w[i] += step * c
                biases[k] += step
    peak = max(abs(w) for row in weights for w in row)
    scale = 127 / max(peak, 1e-9)
    return {'version': 1, 'dimension': DIM, 'seed': SEED, 'labels': [
        {'name': label, 'bias': round(biases[k] * scale), 'threshold': 0,
         'replacement': f'[REDACTED:{label}]',
         'weights': [max(-127, min(127, round(w * scale))) for w in weights[k]]}
        for k, label in enumerate(LABELS)]}


def predict(model, token):
    x = features(token)
    best, score = 'benign', None
    for label in model['labels']:
        s = label['bias'] + sum(label['weights'][i] * c for i, c in x.items())
        if s >= label['threshold'] and (score is None or s > score):
            best, score = label['name'], s
    return best


def evaluate(model, rows):
    matrix = {a: {b: 0 for b in (*LABELS, 'benign')} for a in (*LABELS, 'benign')}
    for token, actual in rows:
        matrix[actual][predict(model, token)] += 1
    return {'samples': len(rows), 'confusion': matrix,
            'sensitive_missed': sum(matrix[a]['benign'] for a in LABELS),
            'benign_flagged': sum(matrix['benign'][a] for a in LABELS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    train_rows = dataset('train', 150)
    holdout = dataset('holdout', 100)
    assert not ({t for t, _ in train_rows} & {t for t, _ in holdout})
    model = train(train_rows)
    report = {'model_weight_bytes': DIM * len(LABELS), 'train_samples': len(train_rows),
              'holdout': evaluate(model, holdout), 'synthetic_only': True}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(model, separators=(',', ':')) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
