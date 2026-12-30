
import random
from datetime import datetime, timezone, timedelta
from detection_engine import SentinelDetector


def generate_dataset(seed):

    rng = random.Random(seed)
    dataset = []

    for _ in range(20):

        # Normal traffic
        dataset.append((
            False, [443] * 10, 1
        ))

        dataset.append((
            False,
            rng.choices([80, 443, 8080], k=10),
            1
        ))

        # Legitimate multi-service activity
        dataset.append((
            False,
            rng.sample(
                range(20000, 20100),
                rng.randint(4, 8)
            ),
            1
        ))

        # Simulated rapid scanning pattern
        dataset.append((
            True,
            rng.sample(
                range(20000, 20100),
                rng.randint(7, 12)
            ),
            rng.uniform(0.3, 2)
        ))

        # Simulated slow scanning pattern
        dataset.append((
            True,
            rng.sample(
                range(20000, 20100),
                rng.randint(6, 10)
            ),
            rng.randint(12, 20)
        ))

        # Simulated short scanning pattern
        dataset.append((
            True,
            rng.sample(
                range(20000, 20100),
                rng.randint(3, 6)
            ),
            1
        ))

    return dataset


def evaluate(dataset, window, threshold):

    tp = tn = fp = fn = 0

    for actual, ports, interval in dataset:

        detector = SentinelDetector(
            window=window,
            threshold=threshold
        )

        start = datetime.now(timezone.utc)
        predicted = False

        for i, port in enumerate(ports):

            status, _, _ = detector.analyse(
                "192.0.2.10",
                "192.0.2.20",
                port,
                start + timedelta(
                    seconds=i * interval
                )
            )

            if status == "REVIEW":
                predicted = True

        if actual and predicted:
            tp += 1
        elif not actual and predicted:
            fp += 1
        elif actual and not predicted:
            fn += 1
        else:
            tn += 1

    accuracy = (tp + tn) / len(dataset)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    fpr = fp / (fp + tn) if fp + tn else 0

    return {
        "window": window,
        "threshold": threshold,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr
    }


development = generate_dataset(seed=42)
holdout = generate_dataset(seed=84)

results = []

print("SENTINEL IDS - Parameter Optimization")
print("=" * 60)

for window in [5, 10, 30, 90]:
    for threshold in [3, 5, 7]:

        result = evaluate(
            development, window, threshold
        )

        results.append(result)

        print(
            f"Window: {window:2}s | "
            f"Threshold: {threshold} | "
            f"F1: {result['f1']:.2%} | "
            f"FPR: {result['fpr']:.2%}"
        )

best = max(
    results,
    key=lambda r: (r["f1"], -r["fpr"])
)

baseline = evaluate(holdout, 10, 5)

optimized = evaluate(
    holdout,
    best["window"],
    best["threshold"]
)

print("\nBEST CONFIGURATION")
print("=" * 60)
print(f"Window: {best['window']} seconds")
print(f"Threshold: {best['threshold']} ports")

print("\nHOLDOUT EVALUATION")
print("=" * 60)

for metric in [
    "accuracy", "precision", "recall", "f1", "fpr"
]:
    print(
        f"{metric.upper():10} | "
        f"Baseline: {baseline[metric]:.2%} | "
        f"Optimized: {optimized[metric]:.2%}"
    )
