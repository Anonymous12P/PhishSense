"""Append and validate multimodal URL samples for the PhishSense training dataset."""

from collections import Counter
from collections.abc import Mapping
import csv
from dataclasses import dataclass
import json
import logging
import math
from numbers import Real
from pathlib import Path
from typing import Any

from app.core.logger import LOGGER_NAME
from app.dataset.constants import PROCESSED_DATA_DIR
from app.ml.feature_fusion import (
    DOM_FEATURE_ORDER,
    EMBEDDING_FEATURE_ORDER,
    EMBEDDING_SIZE,
    FEATURE_ORDER,
    FeatureFusion,
    URL_FEATURE_ORDER,
)


logger = logging.getLogger(LOGGER_NAME)
OUTPUT_DATASET_PATH = PROCESSED_DATA_DIR / "processed_dataset.csv"
METADATA_FIELDS = ("url", "label", "source")
DATASET_FIELDS = METADATA_FIELDS + FEATURE_ORDER
OUTPUT_FLUSH_INTERVAL = 500


@dataclass(frozen=True, slots=True)
class SampleQualityResult:
    """Usability verdict and optional rejection reason for one multimodal sample."""

    usable: bool
    reason: str | None = None


def _has_finite_mapping_values(
    features: Mapping[str, Any],
    names: tuple[str, ...],
) -> tuple[bool, bool]:
    """Return ``(all_valid_and_finite, any_nonzero)`` for named features."""
    any_nonzero = False
    for name in names:
        if name not in features:
            return False, False
        raw = features[name]
        if isinstance(raw, bool):
            if raw:
                any_nonzero = True
            continue
        if not isinstance(raw, Real):
            return False, False
        numeric = float(raw)
        if not math.isfinite(numeric):
            return False, False
        if numeric != 0.0:
            any_nonzero = True
    return True, any_nonzero


def assess_sample_quality(
    url_features: Mapping[str, Any],
    dom_features: Mapping[str, Any],
    visual_features: Mapping[str, Any],
) -> SampleQualityResult:
    """Verify that URL, DOM, and visual modalities are complete and usable."""
    url_valid, _ = _has_finite_mapping_values(url_features, URL_FEATURE_ORDER)
    if not url_valid:
        return SampleQualityResult(False, "invalid_url_features")

    dom_valid, dom_nonzero = _has_finite_mapping_values(dom_features, DOM_FEATURE_ORDER)
    if not dom_valid:
        return SampleQualityResult(False, "invalid_dom_features")

    embedding = visual_features.get("embedding")
    image_loaded = visual_features.get("image_loaded")
    visual_valid = (
        image_loaded is not False
        and isinstance(embedding, (list, tuple))
        and len(embedding) == EMBEDDING_SIZE
    )
    visual_nonzero = False
    if visual_valid and isinstance(embedding, (list, tuple)):
        for value in embedding:
            if isinstance(value, bool) or not isinstance(value, Real):
                visual_valid = False
                break
            numeric = float(value)
            if not math.isfinite(numeric):
                visual_valid = False
                break
            if numeric != 0.0:
                visual_nonzero = True

    if not dom_nonzero and (not visual_valid or not visual_nonzero):
        return SampleQualityResult(False, "zero_dom_and_visual")
    if not visual_valid or not visual_nonzero:
        return SampleQualityResult(False, "empty_or_invalid_visual_embedding")
    if not dom_nonzero:
        return SampleQualityResult(False, "empty_dom_features")
    return SampleQualityResult(True, None)


def assess_fused_row_quality(row: Mapping[str, str | None]) -> SampleQualityResult:
    """Assess completeness of a serialized CSV row from processed_dataset.csv."""
    try:
        url_values = {
            name: float(row[name]) if row.get(name) not in (None, "") else float("nan")
            for name in URL_FEATURE_ORDER
        }
        dom_values = {
            name: float(row[name]) if row.get(name) not in (None, "") else float("nan")
            for name in DOM_FEATURE_ORDER
        }
        embedding = [
            float(row[name]) if row.get(name) not in (None, "") else float("nan")
            for name in EMBEDDING_FEATURE_ORDER
        ]
    except (KeyError, TypeError, ValueError):
        return SampleQualityResult(False, "invalid_numeric_feature")

    return assess_sample_quality(
        url_values,
        dom_values,
        {"embedding": embedding, "image_loaded": True},
    )


def filter_usable_dataset(
    input_path: Path = OUTPUT_DATASET_PATH,
    output_path: Path | None = None,
    report_path: Path | None = None,
) -> dict[str, Any]:
    """Remove failed, duplicate, or zero-feature rows and write a quality report."""
    source_path = Path(input_path)
    target_path = Path(output_path) if output_path is not None else source_path
    quality_report_path = (
        Path(report_path)
        if report_path is not None
        else target_path.with_suffix(".quality.json")
    )
    if not source_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {source_path}")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = target_path.with_suffix(".csv.tmp")
    temporary_path.unlink(missing_ok=True)

    seen_urls: set[str] = set()
    dropped_by_reason: Counter[str] = Counter()
    class_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    total_rows = 0
    usable_rows = 0

    try:
        with source_path.open("r", encoding="utf-8-sig", newline="") as src_file:
            reader = csv.DictReader(src_file)
            if reader.fieldnames != list(DATASET_FIELDS):
                raise ValueError(
                    f"Dataset header does not match expected schema: {source_path}"
                )

            with temporary_path.open("w", encoding="utf-8", newline="") as dst_file:
                writer = csv.DictWriter(dst_file, fieldnames=DATASET_FIELDS)
                writer.writeheader()

                for row in reader:
                    total_rows += 1
                    url = (row.get("url") or "").strip()
                    label = (row.get("label") or "").strip()
                    source = (row.get("source") or "").strip()
                    if not url or label not in {"0", "1"} or not source:
                        dropped_by_reason["invalid_metadata"] += 1
                        continue
                    if url in seen_urls:
                        dropped_by_reason["duplicate_url"] += 1
                        continue

                    quality = assess_fused_row_quality(row)
                    if not quality.usable:
                        dropped_by_reason[quality.reason or "unusable"] += 1
                        continue

                    seen_urls.add(url)
                    writer.writerow(row)
                    usable_rows += 1
                    class_counts[label] += 1
                    source_counts[source] += 1

        temporary_path.replace(target_path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    report: dict[str, Any] = {
        "input_path": str(source_path),
        "output_path": str(target_path),
        "total_rows": total_rows,
        "usable_rows": usable_rows,
        "dropped_rows": total_rows - usable_rows,
        "completeness_rate": round(usable_rows / total_rows, 4) if total_rows else 0.0,
        "class_counts": {
            "legitimate": class_counts.get("0", 0),
            "phishing": class_counts.get("1", 0),
        },
        "source_counts": dict(source_counts),
        "dropped_by_reason": dict(dropped_by_reason),
    }
    quality_report_path.write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    logger.info(
        "Filtered dataset quality: kept %s/%s usable rows (dropped %s) -> %s",
        usable_rows,
        total_rows,
        total_rows - usable_rows,
        target_path,
    )
    return report


class DatasetBuilder:
    """Fuse features and append usable samples to the model-training CSV."""

    def __init__(
        self,
        output_path: Path = OUTPUT_DATASET_PATH,
        feature_fusion: FeatureFusion | None = None,
        require_usable: bool = True,
    ) -> None:
        self.output_path = Path(output_path)
        self.feature_fusion = feature_fusion or FeatureFusion()
        self.require_usable = require_usable
        self._buffer: list[dict[str, str | int | float]] = []
        self._known_urls: set[str] = set()
        self._initialized = False

    def start(self, resume: bool = False) -> None:
        """Prepare the output file for a new run or resume an existing one."""
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self._buffer.clear()
        self._known_urls.clear()

        if resume and self.output_path.is_file() and self.output_path.stat().st_size:
            if self._read_header() != list(DATASET_FIELDS):
                raise ValueError(
                    f"Dataset header does not match expected schema: {self.output_path}"
                )
            with self.output_path.open("r", encoding="utf-8", newline="") as dataset_file:
                for row in csv.DictReader(dataset_file):
                    url = (row.get("url") or "").strip()
                    if url:
                        self._known_urls.add(url)
        else:
            with self.output_path.open("w", encoding="utf-8", newline="") as output_file:
                csv.writer(output_file).writerow(DATASET_FIELDS)

        self._initialized = True

    def append_sample(
        self,
        url: str,
        label: int,
        source: str,
        url_features: Mapping[str, Any],
        dom_features: Mapping[str, Any],
        visual_features: Mapping[str, Any],
    ) -> None:
        """Append one URL and its fixed-order fused features to the CSV."""
        if not self._initialized:
            self.start(resume=True)
        if label not in (0, 1):
            raise ValueError("label must be either 0 or 1")
        if url in self._known_urls:
            return
        if self.require_usable:
            quality = assess_sample_quality(
                url_features,
                dom_features,
                visual_features,
            )
            if not quality.usable:
                raise ValueError(f"Unusable sample ({quality.reason}) for {url}")

        fused_features = self.feature_fusion.fuse(
            url_features,
            dom_features,
            visual_features,
        )
        row: dict[str, str | int | float] = {
            "url": url,
            "label": label,
            "source": source,
        }
        row.update(zip(FEATURE_ORDER, fused_features, strict=True))
        self._buffer.append(row)
        self._known_urls.add(url)
        if len(self._buffer) >= OUTPUT_FLUSH_INTERVAL:
            self.flush()

    def flush(self) -> None:
        """Write buffered samples to disk and flush them to the filesystem."""
        if not self._buffer:
            return
        if not self._initialized:
            self.start(resume=True)

        with self.output_path.open("a", encoding="utf-8", newline="") as output_file:
            writer = csv.DictWriter(output_file, fieldnames=DATASET_FIELDS)
            writer.writerows(self._buffer)
            output_file.flush()
        self._buffer.clear()

    @property
    def known_urls(self) -> set[str]:
        """Return the URLs already written or queued for output."""
        return self._known_urls

    def _read_header(self) -> list[str] | None:
        """Read the existing CSV header to prevent incompatible appends."""
        with self.output_path.open("r", encoding="utf-8", newline="") as dataset_file:
            return next(csv.reader(dataset_file), None)