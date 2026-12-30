
from datetime import datetime, timezone, timedelta
from detection_engine import SentinelDetector

scenarios = [
    ("Normal HTTPS", False, [443] * 10, 1),
    ("Normal mixed traffic", False, [80, 443, 8080], 1),
    ("Legitimate multi-service traffic", False,
     [8000, 8001, 8002, 8003, 8004], 1),
    ("Rapid simulated scan", True,
     list(range(8000, 8010)), 1),
    ("Slow simulated scan", True,
     list(range(8000, 8010)), 15),
    ("Short simulated scan", True,
     list(range(8000, 8006)), 1)
]

tp = fp = tn = fn = 0

print("SENTINEL IDS - Performance Evaluation")
print("=" * 50)

for name, actual, ports, interval in scenarios:

    detector = SentinelDetector()
    start = datetime.now(timezone.utc)
    predicted = False

    for i, port in enumerate(ports):

        status, reason, count = detector.analyse(
            "192.0.2.10",
            "192.0.2.20",
            port,
            start + timedelta(seconds=i * interval)
        )

        if status == "REVIEW":
            predicted = True

    if actual and predicted:
        tp += 1
        result = "TRUE POSITIVE"
    elif not actual and predicted:
        fp += 1
        result = "FALSE POSITIVE"
    elif actual and not predicted:
        fn += 1
        result = "FALSE NEGATIVE"
    else:
        tn += 1
        result = "TRUE NEGATIVE"

    print(f"{name}: {result}")

accuracy = (tp + tn) / len(scenarios)
precision = tp / (tp + fp) if tp + fp else 0
recall = tp / (tp + fn) if tp + fn else 0

f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

print("\nPERFORMANCE METRICS")
print("=" * 50)
print(f"Accuracy: {accuracy:.2%}")
print(f"Precision: {precision:.2%}")
print(f"Recall: {recall:.2%}")
print(f"F1-score: {f1:.2%}")
print(f"False positive rate: {fp / (fp + tn):.2%}")
print(f"TP: {tp} | TN: {tn} | FP: {fp} | FN: {fn}")
