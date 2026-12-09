import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from azee_agent.core import Agent, AgentError, enroll, extract, iter_files, read_file, validate_server, write_private, private


def pdf_fixture(image=False, form=False):
    from pypdf import PdfWriter
    from pypdf.generic import NameObject, NumberObject, DictionaryObject, ArrayObject, DecodedStreamObject, TextStringObject
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"), NameObject("/BaseFont"): NameObject("/Helvetica")})
    resources = DictionaryObject({NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})})
    stream = DecodedStreamObject()
    content = b"BT /F1 12 Tf 20 100 Td (Synthetic extractable text) Tj ET"
    if image:
        bitmap = DecodedStreamObject()
        bitmap.set_data(b"\xff\x00\x00")
        bitmap.update({NameObject("/Type"): NameObject("/XObject"), NameObject("/Subtype"): NameObject("/Image"), NameObject("/Width"): NumberObject(1), NameObject("/Height"): NumberObject(1), NameObject("/ColorSpace"): NameObject("/DeviceRGB"), NameObject("/BitsPerComponent"): NumberObject(8)})
        resources[NameObject("/XObject")] = DictionaryObject({NameObject("/Im0"): writer._add_object(bitmap)})
        content += b" q 10 0 0 10 20 20 cm /Im0 Do Q"
    if form:
        field = DictionaryObject({NameObject("/FT"): NameObject("/Tx"), NameObject("/T"): TextStringObject("synthetic-field"), NameObject("/V"): TextStringObject("Sensitive form value")})
        writer._root_object[NameObject("/AcroForm")] = DictionaryObject({NameObject("/Fields"): ArrayObject([writer._add_object(field)])})
    stream.set_data(content)
    page[NameObject("/Resources")] = resources
    page[NameObject("/Contents")] = writer._add_object(stream)
    result = io.BytesIO()
    writer.write(result)
    return result.getvalue()


class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.action = "allow"
        cls.requests = []
        cls.fail_events = False
        cls.on_evaluate = None
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.reply({"version": 7, "policies": [], "detectors": []})

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                cls.requests.append((self.path, data))
                if self.path.endswith("/enroll"):
                    self.reply({"endpoint_id": "device-1", "token": "private-device-token", "policy_version": 0})
                elif self.path.endswith("/evaluate"):
                    if cls.on_evaluate:
                        cls.on_evaluate()
                    self.reply({"action": cls.action, "risk_score": 50, "reasons": ["test policy"]})
                elif self.path.endswith("/events"):
                    self.reply({"event_id": data["client_event_id"], "action": cls.action}, 503 if cls.fail_events else 200)
                elif self.path.endswith("/heartbeat"):
                    self.reply({"server_time": "2026-10-18T12:00:00Z", "policy_version": 7})
                else:
                    self.reply({}, 404)

            def reply(self, payload, code=200):
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        type(self).action = "allow"
        type(self).fail_events = False
        type(self).on_evaluate = None
        type(self).requests.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "authorized"
        self.root.mkdir()
        self.source = self.root / "sample.txt"
        self.source.write_text("A synthetic confidential test document.", encoding="utf-8")
        self.destination = self.base / "result.txt"
        self.config = self.base / "private" / "agent.json"
        enroll(self.config, self.url, "single-use-test-token", [str(self.root)])
        self.agent = Agent(self.config)

    def tearDown(self):
        self.temp.cleanup()

    def test_allow_copies_exact_inspected_bytes_and_reports(self):
        result = self.agent.controlled_copy(self.source, self.destination)
        self.assertTrue(result["copied"])
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())
        event = self.requests[-1][1]
        self.assertEqual(event["enforcement"], "allowed")
        self.assertEqual(event["file_sha256"], hashlib.sha256(self.destination.read_bytes()).hexdigest())

    def test_image_ocr_discovery_and_copy_use_inspected_snapshot(self):
        source = self.root / "card.png"
        original = b"\x89PNG\r\n\x1a\nsynthetic-image-snapshot"
        source.write_bytes(original)
        result = {"text": "4111 1111 1111 1111", "engine": "PaddleOCR", "inspection_status": "inspected"}
        with patch("azee_ocr.extract_document", create=True, return_value=result) as ocr:
            self.agent.observe(source, channel="discovery", operation="scan")
            event = self.requests[-1][1]
            self.assertEqual(event["text"], result["text"])
            self.assertEqual(event["extraction"]["method"], "ocr")
            type(self).on_evaluate = lambda: source.write_bytes(b"changed-after-inspection")
            self.assertTrue(self.agent.controlled_copy(source, self.destination)["copied"])
            self.assertEqual(self.destination.read_bytes(), original)
            ocr.assert_called_with(original, "card.png")

    def test_image_ocr_failure_does_not_copy_or_report_clean(self):
        from azee_ocr import OCRError
        source = self.root / "unreadable.png"
        source.write_bytes(b"\x89PNG\r\n\x1a\nsynthetic-image")
        with patch("azee_ocr.extract_document", create=True, side_effect=OCRError("uncertain recognition")):
            with self.assertRaises(AgentError):
                self.agent.controlled_copy(source, self.destination)
            self.agent.observe(source, channel="discovery", operation="scan")
            self.assertEqual(self.requests[-1][1]["extraction"]["inspection_status"], "failed")
        self.assertFalse(self.destination.exists())
        self.assertTrue(any(path.endswith("/events") for path, _ in self.requests))

    def test_block_never_creates_destination(self):
        type(self).action = "block"
        self.assertFalse(self.agent.controlled_copy(self.source, self.destination)["copied"])
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.requests[-1][1]["enforcement"], "blocked")

    def test_warning_requires_explicit_acknowledgement(self):
        type(self).action = "warn"
        self.assertFalse(self.agent.controlled_copy(self.source, self.destination)["copied"])
        self.assertFalse(self.destination.exists())
        self.assertTrue(self.agent.controlled_copy(self.source, self.destination, True)["copied"])
        self.assertEqual(self.requests[-1][1]["enforcement"], "warned")

    def test_offline_fails_closed_and_spools_encrypted(self):
        with patch.object(self.agent.api, "call", side_effect=AgentError("offline")):
            with self.assertRaises(AgentError):
                self.agent.controlled_copy(self.source, self.destination)
        self.assertFalse(self.destination.exists())
        pending = list(self.agent.spool.glob("*.enc"))
        self.assertEqual(len(pending), 1)
        self.assertNotIn(b"synthetic confidential", pending[0].read_bytes())
        self.assertEqual(self.agent.flush(), 1)
        self.assertEqual(self.requests[-1][1]["enforcement"], "failed")

    def test_bounded_flush_keeps_remaining_events_for_later(self):
        type(self).fail_events = True
        for _ in range(3):
            self.assertTrue(self.agent.observe(self.source)["queued"])
        type(self).fail_events = False
        self.assertEqual(self.agent.flush(limit=2), 2)
        self.assertEqual(len(list(self.agent.spool.glob("*.enc"))), 1)
        self.assertEqual(self.agent.flush(), 1)

    def test_retry_keeps_original_event_id(self):
        type(self).fail_events = True
        self.assertTrue(self.agent.observe(self.source)["queued"])
        first_id = self.requests[-1][1]["client_event_id"]
        type(self).fail_events = False
        self.agent.flush()
        self.assertEqual(self.requests[-1][1]["client_event_id"], first_id)

    def test_does_not_reopen_source_after_policy_evaluation(self):
        original = self.source.read_bytes()
        type(self).on_evaluate = lambda: self.source.write_text("Changed after inspection")
        self.agent.controlled_copy(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), original)

    def test_existing_destination_is_never_overwritten(self):
        self.destination.write_text("Keep me")
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(self.source, self.destination)
        self.assertEqual(self.destination.read_text(), "Keep me")

    def test_destination_created_during_evaluation_is_not_overwritten(self):
        type(self).on_evaluate = lambda: self.destination.write_text("Race winner")
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(self.source, self.destination)
        self.assertEqual(self.destination.read_text(), "Race winner")

    def test_outside_root_and_parent_traversal_rejected(self):
        outside = self.base / "outside.txt"
        outside.write_text("outside")
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(self.root / ".." / "outside.txt", self.destination)
        self.assertFalse(self.destination.exists())

    def test_symlink_traversal_rejected_when_os_permits_creation(self):
        link = self.root / "linked.txt"
        try:
            link.symlink_to(self.source)
        except OSError:
            self.skipTest("This host does not allow unprivileged symbolic link creation")
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(link, self.destination)
        self.assertNotIn(link, list(iter_files([str(self.root)])))

    def test_unsupported_and_oversized_files_fail_closed(self):
        binary = self.root / "unknown.bin"
        binary.write_bytes(b"\x00\xffunknown")
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(binary, self.destination)
        self.agent.config["max_file_bytes"] = 3
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_state_directory_excluded_even_if_under_authorized_root(self):
        self.agent.config["roots"] = [str(self.base)]
        with self.assertRaises(AgentError):
            self.agent.event(self.config, "discovery", "scan")

    def test_heartbeat_updates_synced_version(self):
        result = self.agent.heartbeat()
        self.assertEqual(self.agent.config["policy_version"], 7)
        self.assertEqual(result["policy_sync_status"], "current")
        self.assertEqual(self.requests[-1][1]["policy_version"], 7)
        self.assertTrue((self.config.parent / "policies.enc").exists())

    def test_unchanged_policy_uses_only_one_heartbeat_and_no_cache_writes(self):
        self.agent.heartbeat()
        with patch.object(self.agent.api, "call", return_value={"policy_version": 7}) as api, \
             patch("azee_agent.core.write_private") as write:
            self.assertEqual(self.agent.heartbeat()["policy_sync_status"], "current")
        self.assertEqual([call.args[0] for call in api.call_args_list], ["/agent/heartbeat"])
        write.assert_not_called()

    def test_changed_policy_is_acknowledged_only_after_refresh(self):
        self.agent.heartbeat()
        with patch.object(self.agent.api, "call", side_effect=[
            {"policy_version": 8}, {"version": 8, "policies": []}, {"policy_version": 8},
        ]) as api:
            self.assertEqual(self.agent.heartbeat()["cached_policy_version"], 8)
        self.assertEqual([call.args[0] for call in api.call_args_list],
                         ["/agent/heartbeat", "/agent/policies", "/agent/heartbeat"])
        self.assertEqual(api.call_args_list[0].args[1]["policy_version"], 7)
        self.assertEqual(api.call_args_list[2].args[1]["policy_version"], 8)

    def test_failed_refresh_keeps_last_synced_version(self):
        self.agent.heartbeat()
        with patch.object(self.agent.api, "call", side_effect=[
            {"policy_version": 8}, {"version": 8, "policies": []},
        ]) as api, patch("azee_agent.core.write_private", side_effect=OSError("synthetic write failure")):
            with self.assertRaisesRegex(AgentError, "not acknowledged"):
                self.agent.heartbeat()
        self.assertEqual(api.call_count, 2)
        self.assertEqual(self.agent.config["policy_version"], 7)

    def test_failed_cache_write_does_not_acknowledge_new_version(self):
        with patch("azee_agent.core.write_private", side_effect=OSError("synthetic write failure")):
            with self.assertRaisesRegex(AgentError, "not acknowledged"):
                self.agent.heartbeat()
        self.assertEqual(self.agent.config["policy_version"], 0)
        self.assertFalse(any(path.endswith("/heartbeat") for path, _ in self.requests))

    def test_policy_change_during_sync_is_reported_as_outdated(self):
        with patch.object(self.agent.api, "call", side_effect=[
            {"version": 7, "policies": []}, {"policy_version": 8},
        ]) as api:
            result = self.agent.heartbeat()
        self.assertEqual(result["policy_sync_status"], "outdated")
        self.assertEqual(result["cached_policy_version"], 7)
        self.assertEqual(api.call_args.args[1]["policy_version"], 7)

    def test_native_watchdog_observes_generated_file(self):
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        observed = threading.Event()
        fixture = self.root / "native-notification.txt"
        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if Path(event.src_path) == fixture:
                    observed.set()
        observer = Observer()
        observer.schedule(Handler(), str(self.root), recursive=True)
        observer.start()
        try:
            fixture.write_text("generated native observation fixture")
            self.assertTrue(observed.wait(5), "Native OS watcher did not observe generated file")
            self.agent.observe(fixture)
            self.assertEqual(self.requests[-1][1]["channel"], "file_watch")
            self.assertEqual(self.requests[-1][1]["enforcement"], "observed")
        finally:
            observer.stop()
            observer.join(timeout=5)

    def test_https_required_for_remote_server(self):
        with self.assertRaises(AgentError):
            validate_server("http://example.com")
        with self.assertRaises(AgentError):
            validate_server("https://user:password@example.com")

    def test_docx_extracts_headers_and_tables(self):
        from docx import Document
        doc = Document()
        doc.add_paragraph("Body")
        doc.sections[0].header.paragraphs[0].text = "Header secret"
        doc.add_table(rows=1, cols=1).cell(0, 0).text = "Table secret"
        stream = io.BytesIO()
        doc.save(stream)
        text = extract(stream.getvalue(), "sample.docx")
        self.assertIn("Header secret", text)
        self.assertIn("Table secret", text)

    def test_docx_adjacent_runs_do_not_split_sensitive_values(self):
        from docx import Document
        doc = Document()
        paragraph = doc.add_paragraph()
        paragraph.add_run("api_key=ABCDEFGH")
        paragraph.add_run("IJKLMNOPQRST")
        footer = doc.sections[0].footer.paragraphs[0]
        footer.add_run("41111111")
        footer.add_run("11111111")
        stream = io.BytesIO()
        doc.save(stream)
        text = extract(stream.getvalue(), "sample.docx")
        self.assertIn("api_key=ABCDEFGHIJKLMNOPQRST", text)
        self.assertIn("4111111111111111", text)

    def test_docx_media_denied_even_when_body_has_text(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
            archive.writestr("word/document.xml", '<w:document xmlns:w="http://example.com"><w:p><w:r><w:t>benign</w:t></w:r></w:p></w:document>')
            archive.writestr("word/media/image1.png", b"synthetic-image-placeholder")
        with self.assertRaisesRegex(AgentError, "incomplete"):
            extract(stream.getvalue(), "sample.docx")

    def test_pdf_plain_text_is_extractable(self):
        self.assertIn("Synthetic extractable text", extract(pdf_fixture(), "sample.pdf"))

    def test_pdf_with_text_and_image_is_denied(self):
        with self.assertRaisesRegex(AgentError, "incomplete"):
            extract(pdf_fixture(image=True), "sample.pdf")

    def test_pdf_with_text_and_form_is_denied(self):
        with self.assertRaisesRegex(AgentError, "incomplete"):
            extract(pdf_fixture(form=True), "sample.pdf")

    def test_controlled_copy_closes_descriptor_when_acl_fails(self):
        actual_mkstemp = tempfile.mkstemp
        handles = []
        def record_temp(*args, **kwargs):
            result = actual_mkstemp(*args, **kwargs)
            if kwargs.get("prefix") == ".azee-transfer-":
                handles.append(result)
            return result
        def fail_transfer_acl(path, directory=False):
            if Path(path).name.startswith(".azee-transfer-"):
                raise AgentError("Synthetic ACL failure")
            return private(path, directory)
        with patch("azee_agent.core.tempfile.mkstemp", side_effect=record_temp), patch("azee_agent.core.private", side_effect=fail_transfer_acl):
            with self.assertRaises(AgentError):
                self.agent.controlled_copy(self.source, self.destination)
        self.assertFalse(self.destination.exists())
        self.assertEqual(len(handles), 1)
        with self.assertRaises(OSError):
            os.fstat(handles[0][0])
        self.assertFalse(Path(handles[0][1]).exists())

    def test_private_write_closes_descriptor_when_acl_fails(self):
        actual_mkstemp = tempfile.mkstemp
        handles = []
        def record_temp(*args, **kwargs):
            result = actual_mkstemp(*args, **kwargs)
            handles.append(result)
            return result
        def fail_file_acl(path, directory=False):
            if not directory:
                raise AgentError("Synthetic ACL failure")
            return private(path, directory)
        with patch("azee_agent.core.tempfile.mkstemp", side_effect=record_temp), patch("azee_agent.core.private", side_effect=fail_file_acl):
            with self.assertRaises(AgentError):
                write_private(self.base / "private" / "failed.json", b"must not persist")
        self.assertEqual(len(handles), 1)
        with self.assertRaises(OSError):
            os.fstat(handles[0][0])
        self.assertFalse(Path(handles[0][1]).exists())

    def test_docx_embedded_document_denied(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("word/embeddings/test.bin", b"hidden")
        with self.assertRaises(AgentError):
            extract(stream.getvalue(), "sample.docx")

    def test_docx_altchunk_denied(self):
        for part in ("word/secret.html", "word/secret.xml"):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                archive.writestr("word/document.xml", '<w:document xmlns:w="http://example.com"><w:altChunk/></w:document>')
                archive.writestr(part, "4111111111111111")
            with self.assertRaises(AgentError):
                extract(stream.getvalue(), "sample.docx")


if __name__ == "__main__":
    unittest.main()
