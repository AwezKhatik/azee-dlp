import io
from pathlib import Path
import runpy
import unittest

worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "worker.py"))


class RegionsTests(unittest.TestCase):
    def test_duplicate_pdf_line_does_not_remove_region_fence(self):
        from documents import Document

        document = Document(None)
        document.segments = [
            {"text": "Account number", "_separator": ""},
            {"text": "Duplicate", "_separator": "\f"},
            {"text": "123456789", "_separator": "\n"},
        ]
        document.remove_duplicate_lines(0, {"duplicate"})
        self.assertEqual([segment["text"] for segment in document.segments],
                         ["Account number", "123456789"])
        self.assertEqual(document.segments[-1]["_separator"], "\f")

    def test_adjacent_lines_keep_context(self):
        blocks = [{"text": "Account number", "bbox": [0, 0, 150, 20]},
                  {"text": "123456789", "bbox": [0, 25, 120, 45]}]
        self.assertEqual(worker["join_regions"](blocks), "Account number\n123456789")

    def test_remote_columns_and_vertical_gaps_are_fenced(self):
        for box in ([500, 0, 600, 20], [0, 200, 100, 220]):
            blocks = [{"text": "Account number", "bbox": [0, 0, 150, 20]},
                      {"text": "123456789", "bbox": box}]
            self.assertIn("\f", worker["join_regions"](blocks))


try:
    from PIL import Image
    import numpy
except ImportError:
    Image = None


@unittest.skipUnless(Image, "Requires reviewed OCR runtime's Pillow and numpy")
class ImageTests(unittest.TestCase):
    def encode(self, image, format="PNG", **kwargs):
        stream = io.BytesIO()
        image.save(stream, format=format, **kwargs)
        return stream.getvalue()

    def test_multiframe_rejected(self):
        image = Image.new("RGB", (10, 10))
        for format in ("TIFF", "PNG"):
            data = self.encode(image, format, save_all=True, append_images=[image])
            with self.assertRaises(ValueError):
                worker["inspect"](data, None)

    def test_oversized_pixels_rejected(self):
        data = self.encode(Image.new("1", (4000, 3001)))
        with self.assertRaises(ValueError):
            worker["inspect"](data, None)

    def test_empty_and_low_confidence_fail(self):
        class Engine:
            def __init__(self, scores):
                self.scores = scores
            def readtext(self, image, **options):
                return [([[0, 0], [5, 0], [5, 5], [0, 5]], "synthetic", score)
                        for score in self.scores]
        data = self.encode(Image.new("RGB", (10, 10)))
        for scores in ([], [.59]):
            with self.assertRaises(ValueError):
                worker["inspect"](data, Engine(scores))
        self.assertEqual(worker["inspect"](data, Engine([.99]))["inspection_status"], "inspected")

    def test_mixed_confidence_keeps_safe_evidence_and_fences_gap(self):
        from documents import extract_document

        class Engine:
            def readtext(self, image, **options):
                assert options["rotation_info"] is None
                return [
                    ([[0, 0], [90, 0], [90, 20], [0, 20]], "Account number", .99),
                    ([[0, 5], [90, 5], [90, 23], [0, 23]], "untrusted text", .59),
                    ([[0, 22], [90, 22], [90, 42], [0, 42]], "123456789", .98),
                ]

        report = extract_document(self.encode(Image.new("RGB", (100, 50))), "synthetic.png",
                                  lambda image: worker["recognize_image"](image, Engine()))
        self.assertEqual(report["inspection_status"], "partial")
        self.assertEqual(report["coverage"]["frames_scanned"], 0)
        self.assertEqual(report["failures"][0]["code"], "uncertain_recognition")
        self.assertEqual(report["text"], "Account number\f123456789")
        self.assertEqual([segment["confidence"] for segment in report["segments"]], [.99, .98])


if __name__ == "__main__":
    unittest.main()
