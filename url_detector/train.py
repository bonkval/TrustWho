"""CLI for training and safely persisting the lexical classifier."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import sklearn
import skops.io as sio
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split

from .features import EXTRACTOR, FEATURE_NAMES, extract_feature_frame
from .url_utils import parse_url

POSITIVE_LABELS = {"1", "bad", "malicious", "malware", "phishing", "spam", "defacement"}
NEGATIVE_LABELS = {"0", "benign", "good", "legitimate", "safe"}
LABEL_MAP = {label: 1 for label in POSITIVE_LABELS} | {label: 0 for label in NEGATIVE_LABELS}


def normalize_label(value: object) -> int:
    label = str(value).strip().lower()
    if label in POSITIVE_LABELS:
        return 1
    if label in NEGATIVE_LABELS:
        return 0
    raise ValueError(f"Unsupported label: {value!r}")


def registrable_domain(url: str) -> str:
    host = parse_url(url).hostname
    parts = EXTRACTOR(host)
    return ".".join(part for part in (parts.domain, parts.suffix) if part) or host


def _clean_chunk(frame: pd.DataFrame, url_column: str, label_column: str) -> pd.DataFrame:
    frame = frame[[url_column, label_column]].dropna().copy()
    frame.columns = ["url", "raw_label"]
    labels = frame["raw_label"].astype(str).str.strip().str.lower()
    unknown = sorted(labels[~labels.isin(LABEL_MAP)].unique())
    if unknown:
        raise ValueError(f"Unsupported labels in dataset: {unknown[:10]}")
    frame["label"] = labels.map(LABEL_MAP).astype("int8")
    frame["url"] = frame["url"].astype(str)
    return frame[["url", "label"]].drop_duplicates(subset=["url"])


def load_dataset(
    path: Path,
    url_column: str,
    label_column: str,
    max_rows: int | None = None,
    chunk_size: int = 100_000,
    seed: int = 42,
) -> pd.DataFrame:
    columns = pd.read_csv(path, nrows=0).columns
    missing = {url_column, label_column}.difference(columns)
    if missing:
        raise ValueError(f"Dataset is missing columns: {sorted(missing)}")

    observed = {0: 0, 1: 0}
    retained: pd.DataFrame | None = None
    reader = pd.read_csv(path, usecols=[url_column, label_column], chunksize=chunk_size)
    for raw_chunk in reader:
        chunk = _clean_chunk(raw_chunk, url_column, label_column)
        counts = chunk["label"].value_counts()
        observed[0] += int(counts.get(0, 0))
        observed[1] += int(counts.get(1, 0))
        if max_rows:
            # Stable hash-priority sampling is uniform, deterministic, and bounded in RAM.
            chunk["_priority"] = pd.util.hash_pandas_object(
                chunk["url"] + f"|{seed}", index=False
            ).astype("uint64")
            retained = chunk if retained is None else pd.concat([retained, chunk], ignore_index=True)
            retained = retained.drop_duplicates(subset=["url"]).nsmallest(max_rows, "_priority")
        else:
            retained = chunk if retained is None else pd.concat([retained, chunk], ignore_index=True)

    if retained is None:
        raise ValueError("Dataset contains no usable rows")
    frame = retained.drop(columns=["_priority"], errors="ignore")
    frame = frame.drop_duplicates(subset=["url"]).reset_index(drop=True)
    print(
        "Observed labels before global deduplication: "
        f"benign={observed[0]:,}, malicious={observed[1]:,}; selected={len(frame):,}"
    )
    valid_rows: list[bool] = []
    for value in frame["url"].astype(str):
        try:
            parse_url(value)
            valid_rows.append(True)
        except ValueError:
            valid_rows.append(False)
    frame = frame.loc[valid_rows, ["url", "label"]].reset_index(drop=True)
    if frame["label"].nunique() != 2:
        raise ValueError("Training data must contain both malicious and benign samples")
    return frame


def split_data(frame: pd.DataFrame, test_size: float, seed: int):
    groups = frame["url"].map(registrable_domain)
    if groups.nunique() >= 10:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_idx, test_idx = next(splitter.split(frame, frame["label"], groups))
        train, test = frame.iloc[train_idx], frame.iloc[test_idx]
        if train["label"].nunique() == 2 and test["label"].nunique() == 2:
            return train, test
    return train_test_split(
        frame, test_size=test_size, random_state=seed, stratify=frame["label"]
    )


def train(args: argparse.Namespace) -> None:
    dataset_path = Path(args.dataset)
    frame = load_dataset(
        dataset_path,
        args.url_column,
        args.label_column,
        args.max_rows,
        args.chunk_size,
        args.seed,
    )
    train_rows, test_rows = split_data(frame, args.test_size, args.seed)
    x_train = extract_feature_frame(train_rows["url"].tolist())
    x_test = extract_feature_frame(test_rows["url"].tolist())
    y_train, y_test = train_rows["label"], test_rows["label"]

    model = RandomForestClassifier(
        n_estimators=args.trees,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=args.jobs,
        random_state=args.seed,
    )
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, list(model.classes_).index(1)]
    predictions = (probabilities >= args.threshold).astype("int8")
    report = classification_report(y_test, predictions, output_dict=True, zero_division=0)
    metrics = {
        "roc_auc": roc_auc_score(y_test, probabilities),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "classification_report": report,
        "training_rows": len(train_rows),
        "test_rows": len(test_rows),
        "decision_threshold": args.threshold,
    }
    digest = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
    metadata = {
        "model_version": datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ"),
        "trained_at": datetime.now(UTC).isoformat(),
        "feature_names": FEATURE_NAMES,
        "dataset_sha256": digest,
        "sklearn_version": sklearn.__version__,
        "metrics": metrics,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    sio.dump({"model": model, "metadata": metadata}, output)
    metrics_path = output.with_suffix(".json")
    metrics_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    print(f"Saved model to {output} and metadata to {metrics_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, help="Input CSV")
    parser.add_argument("--url-column", default="url")
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--output", default="models/url_classifier.skops")
    parser.add_argument(
        "--max-rows",
        type=int,
        help="Deterministically sample at most this many rows (recommended for large CSVs)",
    )
    parser.add_argument("--chunk-size", type=int, default=100_000)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.50,
        help="Malicious-probability cutoff used for evaluation (match the API setting)",
    )
    parser.add_argument("--trees", type=int, default=400)
    parser.add_argument("--jobs", type=int, default=-1, help="Random-forest parallel workers")
    parser.add_argument("--seed", type=int, default=42)
    return parser


def main() -> None:
    train(build_parser().parse_args())


if __name__ == "__main__":
    main()
