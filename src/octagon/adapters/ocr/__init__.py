from octagon.adapters.ocr.client import OcrAdapter, OcrNotFoundError
from octagon.adapters.ocr.normalize import normalize_ocr_comments
from octagon.adapters.ocr.offline import load_fixture_findings

__all__ = [
    "OcrAdapter",
    "OcrNotFoundError",
    "normalize_ocr_comments",
    "load_fixture_findings",
]
