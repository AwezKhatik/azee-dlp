"""Benchmark the configured OCR worker with generated, temporary fixtures."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time


PROJECT = Path(__file__).resolve().parents[1]
PAYMENT = '4111 1111 1111 1111'  # Public Luhn test number.
EXPECTED = 'Synthetic payment card ' + PAYMENT
BENIGN = 'Public meeting agenda'
NEGATIVE_NUMBER = '4111 1111 1111 1112'
CUSTOMERS = b'name,account\nAlex Example,00123456789\nBlair Sample,00987654321\n'
EDM_FIELDS = [{'name': 'name', 'normalizer': 'name'}, {'name': 'account', 'normalizer': 'digits'}]


def generate(folder):
    from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont, ImageOps
    import random
    from docx import Document
    from docx.shared import Inches
    from pptx import Presentation
    from pptx.util import Inches as SlideInches
    from reportlab.pdfgen.canvas import Canvas

    font_path = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'Fonts' / 'arial.ttf'
    cases = []

    def image(text, size=50, color=0, background=255):
        page = Image.new('L', (1100, 160), background)
        ImageDraw.Draw(page).text((22, 38), text, fill=color, font=ImageFont.truetype(str(font_path), size))
        return page.convert('RGB')

    def case(name, target, outcome, *, source=None, group='standard', candidate=None, detector='payment_card'):
        cases.append(dict(name=name, target=target, outcome=outcome, source=source, group=group, candidate=candidate, detector=detector))

    card = image(EXPECTED, size=45)
    benign = image(BENIGN)
    for ext in ('png', 'jpeg', 'bmp', 'webp'):
        name = f'clean.{ext}'
        card.save(folder / name)
        case(name, EXPECTED, True)

    for ext in ('tiff', 'gif'):
        name = f'late-frame.{ext}'
        benign.save(folder / name, save_all=True, append_images=[card], duration=400, loop=0)
        case(name, EXPECTED, True, source={'frame': 2})

    for mixed in (False, True):
        name = 'mixed.pdf' if mixed else 'scanned.pdf'
        pdf = Canvas(str(folder / name), pagesize=(570, 220))
        if mixed:
            pdf.drawString(20, 180, BENIGN)
            pdf.showPage()
            pdf.drawString(20, 180, 'Native heading')
        pdf.drawImage(str(folder / 'clean.png'), 10, 40, width=550, height=80)
        pdf.showPage()
        pdf.save()
        case(name, EXPECTED, True, source={'page': 2 if mixed else 1})

    doc = Document()
    doc.add_paragraph(BENIGN)
    doc.add_picture(str(folder / 'clean.png'), width=Inches(6))
    doc.save(folder / 'embedded.docx')
    case('embedded.docx', EXPECTED, True)

    slides = Presentation()
    slides.slides.add_slide(slides.slide_layouts[6])
    slide = slides.slides.add_slide(slides.slide_layouts[6])
    slide.shapes.add_picture(str(folder / 'clean.png'), SlideInches(.3), SlideInches(1), width=SlideInches(9))
    slides.save(folder / 'embedded.pptx')
    case('embedded.pptx', EXPECTED, True, source={'slide': 2})

    table = Image.new("RGB", (1100, 300), "white")
    grid = ImageDraw.Draw(table)
    font = ImageFont.truetype(str(font_path), 44)
    for y in (20, 100, 180, 260):
        grid.line((20, y, 1080, y), fill="black", width=2)
    for x in (20, 460, 1080):
        grid.line((x, 20, x, 260), fill="black", width=2)
    for x, y, cell in ((40, 35, "Reference"), (480, 35, "Value"),
                       (40, 115, "Test payment"), (480, 115, PAYMENT),
                       (40, 195, "Test status"), (480, 195, "Synthetic")):
        grid.text((x, y), cell, fill="black", font=font)
    table.save(folder / "scanned-table.png")
    case("scanned-table.png", PAYMENT, True, group="challenge")

    hard = {
        'low-contrast': image(EXPECTED, size=36, color=162, background=187),
        'low-resolution': card.resize((385, 56), Image.Resampling.LANCZOS),
        'blur': card.filter(ImageFilter.GaussianBlur(2.5)),
        'rotate-90': card.rotate(90, expand=True),
        'rotate-180': card.rotate(180, expand=True),
    }
    for label, original in hard.items():
        name = f'{label}.png'
        original.save(folder / name)
        candidate = None
        if label in {'low-contrast', 'low-resolution', 'blur'}:
            candidate = f'prepared-{name}'
            prepared = ImageOps.autocontrast(original.convert('L'))
            if label == 'low-resolution':
                prepared = prepared.resize((prepared.width * 3, prepared.height * 3), Image.Resampling.LANCZOS)
            if label == 'blur':
                prepared = ImageEnhance.Sharpness(prepared).enhance(2)
            prepared.convert('RGB').save(folder / candidate)
        case(name, EXPECTED, True, group='challenge', candidate=candidate)

    benign.save(folder / 'benign.png')
    case('benign.png', BENIGN, False)
    negative_text = 'Synthetic payment card ' + NEGATIVE_NUMBER
    negative_image = image(negative_text, size=45, color=162, background=187)
    negative_image.save(folder / 'invalid-checksum.png')
    ImageOps.autocontrast(negative_image.convert('L')).convert('RGB').save(folder / 'prepared-invalid-checksum.png')
    case('invalid-checksum.png', negative_text, False, group='challenge', candidate='prepared-invalid-checksum.png')
    (folder / 'corrupt.pdf').write_bytes(b'%PDF-1.7\ncorrupt synthetic input')
    case('corrupt.pdf', '', None, group='failure')
    # Synthetic identifiers deliberately exercise different validators and exact matching.
    samples = {
        "ssn": [("Synthetic SSN 123-45-6789", True), ("Test subject 321-54-9876", True),
                ("Invalid SSN 666-45-6789", False), ("Public ref 123-00-6789", False),
                ("Nonmatching 123-45-678", False), ("Employee 010-12-1234", True)],
        "employee": [("Employee ID EMP-123456", True), ("Synthetic EMP-984632", True),
                     ("Template EMP-12345", False), ("Invoice INV-123456", False),
                     ("Fixture EMP-999090", True), ("Public handbook", False)],
        "passport": [("Synthetic passport P12345678", True), ("Passport P87654321", True),
                     ("Reference Q12345678", False), ("Passport P1234567", False),
                     ("Sample document P11223344", True), ("Passport sample only", False)],
        "keyword": [("Project Juniper", True), ("Archive Project Juniper approved", True),
                    ("Project Junipers", False), ("Project Jupiter", False),
                    ("Confidential Project Juniper", True), ("Juniper tree", False)],
        "edm": [("Alex Example 00123456789", True), ("Blair Sample 00987654321", True),
                ("Alex Example 00987654321", False), ("Blair Sample 00123456789", False),
                ("Alex Example 00123456788", False), ("Public Person 00123456789", False),
                ("Blair Sample 00987654320", False), ("Alex Example 00987654320", False)],
    }
    formats = ("png", "jpeg", "tiff", "pdf", "docx", "pptx", "gif", "png")

    def write_sample(page, name, ext):
        path = folder / name
        if ext == "pdf":
            pdf = Canvas(str(path), pagesize=(570, 220))
            pdf.drawImage(str(folder / "clean.png"), 10, 40, width=550, height=80)
            pdf.showPage()
            from reportlab.lib.utils import ImageReader
            pdf.drawImage(ImageReader(page), 10, 40, width=550, height=80)
            pdf.save()
            return {"page": 2}
        if ext in {"docx", "pptx"}:
            picture = folder / "embedded-fixture.png"
            page.save(picture)
            if ext == "docx":
                file = Document()
                file.add_picture(str(picture), width=Inches(6))
            else:
                file = Presentation()
                slide = file.slides.add_slide(file.slide_layouts[6])
                slide.shapes.add_picture(str(picture), SlideInches(.3), SlideInches(1), width=SlideInches(9))
            file.save(path)
            return {"slide": 1} if ext == "pptx" else None
        if ext in {"gif", "tiff"}:
            benign.save(path, save_all=True, append_images=[page], duration=400, loop=0)
            return {"frame": 2}
        page.save(path)
        return None

    for detector, examples in samples.items():
        for index, (line, outcome) in enumerate(examples):
            ext = formats[index]
            name = f"{detector}-{index + 1:02}.{ext}"
            page = image(line, size=39 if index % 2 else 46)
            if index == 3:
                page = page.rotate(2, resample=Image.Resampling.BICUBIC, fillcolor="white")
            if index == 4:
                noise = random.Random(407)
                noisy = page.convert("L")
                noisy.putdata([max(0, min(255, pixel + noise.randrange(-16, 17))) for pixel in noisy.tobytes()])
                page = noisy.convert("RGB")
            if index == 5:
                page = image(line, size=29)
                ImageDraw.Draw(page).text((22, 4), "Lab record", font=ImageFont.truetype(str(font_path), 20), fill="black")
            source = write_sample(page, name, ext)
            case(name, line, outcome, source=source if outcome else None, group="expanded", detector=detector)

    for label, first, second, expected in (
        ("matching", "Alex Example", "00123456789", True),
        ("cross-record", "Alex Example", "00987654321", False),
        ("rotated", "Blair Sample", "00987654321", True),
        ("split", "Alex Example", "00123 456789", False),
    ):
        page = Image.new("RGB", (1100, 320), "white")
        draw = ImageDraw.Draw(page)
        table_font = ImageFont.truetype(str(font_path), 35)
        for x, y, cell in ((30, 35, "Name"), (525, 35, "Account"), (30, 120, first),
                           (525, 120, second), (30, 200, "Unrelated Person"), (525, 200, "00123456780")):
            draw.text((x, y), cell, font=table_font, fill="black")
        if label == "rotated":
            page = page.rotate(90, expand=True)
        name = f"edm-table-{label}.png"
        page.save(folder / name)
        case(name, second, expected, group="layout", detector="edm")
    (folder / 'cases.json').write_text(json.dumps(cases), encoding='utf-8')


def normalize(value):
    return ' '.join(value.casefold().split())


def edit_distance(left, right):
    previous = list(range(len(right) + 1))
    for index, left_value in enumerate(left, start=1):
        current = [index]
        for column, right_value in enumerate(right, start=1):
            current.append(min(current[-1] + 1, previous[column] + 1, previous[column - 1] + (left_value != right_value)))
        previous = current
    return previous[-1]


def worker_cpu_seconds(process):
    """Windows worker process CPU time (main process, not child processes)."""
    if process is None or os.name != "nt":
        return None
    import ctypes

    times = [ctypes.c_uint64() for _ in range(4)]
    ok = ctypes.windll.kernel32.GetProcessTimes(
        ctypes.c_void_p(int(process._handle)), *(ctypes.byref(value) for value in times))
    return (times[2].value + times[3].value) / 10**7 if ok else None


def measure(folder, cases):
    sys.path[:0] = [str(PROJECT / 'ocr/client'), str(PROJECT / 'backend')]
    from azee.detection import evaluate, prepare_policy
    from azee.edm import build_dataset
    import azee_ocr
    from azee.schemas import PolicyInput
    from azee_ocr import OCRError, extract_document
    from azee_ocr.report import report_for_event

    key = b'synthetic-ocr-benchmark-only'
    edm_id = "00000000-0000-4000-8000-000000000001"
    configurations = {
        "payment_card": {"conditions": {"detectors": ["payment_card"]}},
        "ssn": {"conditions": {"detectors": ["ssn"]}},
        "employee": {"custom_patterns": [{"name": "employee", "pattern": r"\bEMP-[0-9]{6}\b"}]},
        "passport": {"custom_patterns": [{"name": "passport", "pattern": r"\bP[0-9]{8}\b"}]},
        "keyword": {"keywords": ["Project Juniper"], "keyword_match": "whole_term"},
        "edm": {"edm_rules": [{"dataset_id": edm_id, "primary_field": "account",
                               "supporting_fields": ["name"], "min_supporting_fields": 1, "proximity": 100}]},
    }
    policies = {
        detector: prepare_policy(PolicyInput.model_validate({
            "name": f"Synthetic benchmark {detector}", "mode": "enforce", "action": "block", **config,
        }).model_dump(), key)
        for detector, config in configurations.items()
    }
    policies["edm"]["_edm_datasets"] = [build_dataset(CUSTOMERS, EDM_FIELDS, key, edm_id)]
    rows = []
    for variant in ('baseline', 'prepared'):
        for case in cases:
            if variant == 'prepared' and not case['candidate']:
                continue
            filename = case['name'] if variant == 'baseline' else case['candidate']
            data = (folder / filename).read_bytes()
            previous_worker = azee_ocr._process
            cpu_before = worker_cpu_seconds(previous_worker)
            started = time.perf_counter()
            try:
                report = extract_document(data, filename)
            except OCRError as error:
                report = {'inspection_status': 'failed', 'failures': [{'code': error.code}]}
            seconds = time.perf_counter() - started
            worker = azee_ocr._process
            cpu_after = worker_cpu_seconds(worker)
            worker_cpu = (cpu_after - (cpu_before or 0) if worker is previous_worker else cpu_after) if cpu_after is not None else None
            detector = case["detector"]
            finding_type = "custom" if detector in {"passport", "employee"} else detector
            text, metadata = report_for_event(report)
            outcome = evaluate([policies[detector]], {'text': text, 'filename': filename, 'file_size': len(data),
                               'channel': 'managed_transfer', 'extraction': metadata}, key)
            locations = [location for finding in outcome['findings'] if finding['detector'] == finding_type
                         for location in finding.get('locations', [])]
            source = case['source']
            ocr_lines = [normalize(segment['text']) for segment in report.get('segments', [])
                         if segment.get('method') == 'ocr' and segment.get('text')]
            reference = normalize(case['target'])
            if reference:
                possibilities = ocr_lines + [' '.join(ocr_lines)]
                observed = min(possibilities, key=lambda line: edit_distance(reference, line))
                char_errors = edit_distance(reference, observed)
                word_errors = edit_distance(reference.split(), observed.split())
            else:
                char_errors = word_errors = None
            rows.append({'case': case['name'], 'variant': variant, 'group': case['group'],
                         'detector': detector, 'format': Path(filename).suffix[1:],
                         'worker_cpu_seconds': worker_cpu,
                         'worker_working_set_bytes': azee_ocr._memory(worker) if worker else None,
                         'expected_detection': case['outcome'], 'detected': any(f['detector'] == finding_type for f in outcome['findings']),
                         'inspection_status': report['inspection_status'], 'decision': outcome['action'],
                         'inspection_complete': outcome['inspection_complete'],
                         'source_ok': None if source is None else any(
                             location['method'] == 'ocr' and all(location['source'].get(k) == v for k, v in source.items())
                             for location in locations),
                         'exact_target': char_errors == 0 if reference else None,
                         'character_errors': char_errors, 'reference_characters': len(reference),
                         'word_errors': word_errors, 'reference_words': len(reference.split()),
                         'seconds': round(seconds, 3), 'coverage': metadata['coverage'],
                         'failure_codes': [failure['code'] for failure in metadata['failures']]})
    return rows


def metrics(rows):
    positives = [row for row in rows if row['expected_detection'] is True]
    negatives = [row for row in rows if row['expected_detection'] is False]
    tp = sum(row['detected'] for row in positives)
    fp = sum(row['detected'] for row in negatives)
    targets = [row for row in rows if row['reference_characters']]
    count = len(targets)
    times = sorted(row['seconds'] for row in rows)
    cpu_values = [row['worker_cpu_seconds'] for row in rows if row['worker_cpu_seconds'] is not None]
    rss_values = [row['worker_working_set_bytes'] for row in rows if row['worker_working_set_bytes']]
    return {'cases': len(rows), 'detection_accuracy': (tp + len(negatives) - fp) / (len(positives) + len(negatives)) if positives or negatives else None,
            'false_negative_rate': (len(positives) - tp) / len(positives) if positives else None,
            'worker_cpu_seconds_total': round(sum(cpu_values), 3) if cpu_values else None,
            'worker_mean_core_utilization': sum(cpu_values) / sum(row['seconds'] for row in rows if row['worker_cpu_seconds'] is not None) if cpu_values else None,
            'worker_max_sampled_working_set_mib': round(max(rss_values) / 2**20, 2) if rss_values else None, 'tp': tp, 'fp': fp, 'fn': len(positives) - tp, 'tn': len(negatives) - fp,
            'recall': tp / len(positives) if positives else None, 'precision': tp / (tp + fp) if tp + fp else None,
            'false_positive_rate': fp / len(negatives) if negatives else None,
            'exact_targets': sum(row['exact_target'] for row in targets), 'target_count': count,
            'character_error_rate': sum(row['character_errors'] for row in targets) / sum(row['reference_characters'] for row in targets) if targets else None,
            'word_error_rate': sum(row['word_errors'] for row in targets) / sum(row['reference_words'] for row in targets) if targets else None,
            'incomplete_inspections': sum(not row['inspection_complete'] for row in rows),
            'incomplete_rate': sum(not row['inspection_complete'] for row in rows) / len(rows),
            'runtime_failures': sum(any(code in {'ocr_timeout', 'ocr_runtime_unavailable', 'ocr_resource_limit', 'ocr_worker_busy', 'extraction_failed'}
                                        for code in row['failure_codes']) for row in rows),
            'median_seconds': statistics.median(times), 'max_seconds': times[-1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=PROJECT / '.local/ocr.json')
    parser.add_argument('--fixture-python', type=Path, default=Path.home() / '.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe')
    parser.add_argument('--generate', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.generate:
        generate(args.generate)
        return 0
    os.environ['AZEE_OCR_CONFIG'] = str(args.config.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix='azee-ocr-benchmark-', ignore_cleanup_errors=True) as temporary:
        folder = Path(temporary)
        subprocess.run([str(args.fixture_python), str(Path(__file__).resolve()), '--generate', str(folder)], check=True, timeout=60)
        cases = json.loads((folder / 'cases.json').read_text(encoding='utf-8'))
        rows = measure(folder, cases)
    baseline = [row for row in rows if row['variant'] == 'baseline']
    standard = [row for row in baseline if row['group'] == 'standard']
    paired_names = {row['case'] for row in rows if row['variant'] == 'prepared'}
    paired_baseline = [row for row in baseline if row['case'] in paired_names]
    prepared = [row for row in rows if row['variant'] == 'prepared']
    summary = {'baseline': metrics(baseline), 'standard': metrics(standard),
               'paired_baseline': metrics(paired_baseline), 'paired_prepared': metrics(prepared)}
    for dimension in ("format", "detector"):
        summary[f"by_{dimension}"] = {
            value: metrics([row for row in baseline if row[dimension] == value])
            for value in sorted({row[dimension] for row in baseline})
        }
    summary["cold_start_plus_first_document_seconds"] = baseline[0]["seconds"]
    summary["warm_extraction_median_seconds"] = statistics.median(row["seconds"] for row in baseline[1:])
    gates = {
        'standard_recall_at_least_95_percent': summary['standard']['recall'] >= .95,
        'baseline_false_positive_rate_zero': summary['baseline']['false_positive_rate'] == 0,
        'expected_sources_preserved': all(row['source_ok'] is not False for row in standard),
        'corrupt_pdf_fails_closed': all(row['inspection_complete'] is False and row['decision'] == 'block' for row in baseline if row['group'] == 'failure'),
        'prepared_no_false_positives': summary['paired_prepared']['false_positive_rate'] == 0,
        'prepared_no_recall_loss': summary['paired_prepared']['recall'] >= summary['paired_baseline']['recall'],
    }
    print(json.dumps({'synthetic_only': True, 'summary': summary, 'gates': gates, 'cases': rows}, indent=2))
    return 0 if all(gates.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
