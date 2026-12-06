"""Tests for dataset quality validation, capture resilience, and filtering."""

import asyncio
import csv
from pathlib import Path
from typing import Any

from app.feature_extraction.dom_features import DOMFeatureExtractor
from app.feature_extraction.url_features import URLFeatureExtractor
from app.ml.dataset_builder import (
    DATASET_FIELDS,
    DatasetBuilder,
    assess_sample_quality,
    filter_usable_dataset,
)
from app.ml.dataset_runner import DatasetRunner
from app.ml.feature_fusion import EMBEDDING_SIZE
from app.services.website_capture import WebsiteCaptureError


def _valid_visual_features() -> dict[str, Any]:
    return {
        "embedding": [0.1] * EMBEDDING_SIZE,
        "embedding_size": EMBEDDING_SIZE,
        "model": "ViT-B-32",
        "image_loaded": True,
    }


def _zero_visual_features() -> dict[str, Any]:
    return {
        "embedding": [0.0] * EMBEDDING_SIZE,
        "embedding_size": EMBEDDING_SIZE,
        "model": "ViT-B-32",
        "image_loaded": False,
    }


def test_assess_sample_quality_accepts_complete_and_rejects_partial() -> None:
    url_features = URLFeatureExtractor().extract("https://example.com/login")
    dom_extractor = DOMFeatureExtractor()
    rich_dom = dom_extractor.extract(
        "<html><body><form><input type='password'></form><a href='/a'>ok</a></body></html>",
        "https://example.com/login",
    )
    empty_dom = dom_extractor.extract("<html><body></body></html>", "https://example.com/")

    assert assess_sample_quality(url_features, rich_dom, _valid_visual_features()).usable is True

    empty_dom_res = assess_sample_quality(url_features, empty_dom, _valid_visual_features())
    assert empty_dom_res.usable is False
    assert empty_dom_res.reason == "empty_dom_features"

    zero_vis_res = assess_sample_quality(url_features, rich_dom, _zero_visual_features())
    assert zero_vis_res.usable is False
    assert zero_vis_res.reason == "empty_or_invalid_visual_embedding"

    both_zero_res = assess_sample_quality(url_features, empty_dom, _zero_visual_features())
    assert both_zero_res.usable is False
    assert both_zero_res.reason == "zero_dom_and_visual"


def test_filter_usable_dataset_removes_failed_and_duplicate_rows(tmp_path: Path) -> None:
    raw_csv = tmp_path / "raw_processed.csv"
    clean_csv = tmp_path / "clean_processed.csv"
    report_json = tmp_path / "clean_processed.quality.json"

    url_features = URLFeatureExtractor().extract("https://example.com/")
    dom_extractor = DOMFeatureExtractor()
    rich_dom = dom_extractor.extract(
        "<html><body><a href='/x'>x</a></body></html>", "https://example.com/"
    )
    empty_dom = dom_extractor.extract("<html></html>", "https://example.com/")

    builder = DatasetBuilder(output_path=raw_csv, require_usable=False)
    builder.start(resume=False)
    builder.append_sample(
        "https://good.example/", 0, "Tranco", url_features, rich_dom, _valid_visual_features()
    )
    builder.append_sample(
        "https://bad-zero.example/",
        1,
        "PhishTank",
        url_features,
        empty_dom,
        _zero_visual_features(),
    )
    builder.append_sample(
        "https://bad-dom.example/",
        1,
        "PhishTank",
        url_features,
        empty_dom,
        _valid_visual_features(),
    )
    builder.flush()

    report = filter_usable_dataset(raw_csv, clean_csv, report_json)
    assert report["total_rows"] == 3
    assert report["usable_rows"] == 1
    assert report["dropped_rows"] == 2
    assert report["dropped_by_reason"] == {
        "zero_dom_and_visual": 1,
        "empty_dom_features": 1,
    }

    with clean_csv.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["url"] == "https://good.example/"
    assert report_json.is_file()


class _FakeCaptureService:
    def __init__(self, tmp_dir: Path) -> None:
        self.tmp_dir = tmp_dir

    async def start(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def capture(self, url: str) -> dict[str, Any]:
        if "fail" in url:
            raise WebsiteCaptureError("HTTP error 403")
        screenshot = self.tmp_dir / "shot.png"
        screenshot.write_bytes(b"fake-png")
        html = (
            "<html><body></body></html>"
            if "blank" in url
            else "<html><body><form><a href='https://x.test'>x</a></form></body></html>"
        )
        return {
            "final_url": url,
            "title": "Test",
            "html": html,
            "status_code": 200,
            "response_headers": {},
            "favicon_url": None,
            "page_load_time": 0.1,
            "screenshot_path": str(screenshot),
        }


class _FakeVisualExtractor:
    def extract(self, screenshot_path: str) -> dict[str, Any]:
        return _valid_visual_features()


def test_dataset_runner_drops_failed_and_unusable_rows(tmp_path: Path) -> None:
    urls_csv = tmp_path / "urls.csv"
    out_csv = tmp_path / "processed.csv"
    with urls_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url", "label", "source"])
        writer.writerow(["https://good.example/", "0", "Tranco"])
        writer.writerow(["https://fail.example/", "1", "PhishTank"])
        writer.writerow(["https://blank.example/", "1", "PhishTank"])

    runner = DatasetRunner(
        input_path=urls_csv,
        dataset_builder=DatasetBuilder(output_path=out_csv, require_usable=True),
        website_capture_service=_FakeCaptureService(tmp_path),  # type: ignore[arg-type]
        visual_feature_extractor=_FakeVisualExtractor(),  # type: ignore[arg-type]
        drop_unusable=True,
    )
    stats = asyncio.run(runner.build_dataset())
    assert stats == {
        "processed": 3,
        "succeeded": 1,
        "failed": 1,
        "skipped_unusable": 1,
    }
    with out_csv.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0].keys()) == list(DATASET_FIELDS)
    assert [row["url"] for row in rows] == ["https://good.example/"]
