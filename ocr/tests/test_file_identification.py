import io
import zipfile

from azee_ocr.file_identification import identify_file


def test_content_first_binary_and_text_routing():
    assert identify_file(b'%PDF-1.7\n', 'renamed.jpg')['extension'] == '.pdf'
    assert identify_file(b'\x89PNG\r\n\x1a\n'+b'fixture', 'renamed.txt')['extension'] == '.png'
    text = identify_file(b'SELECT * FROM customers;', 'renamed.jpg')
    assert text['mime'] == 'text/plain' and text['extension_mismatch']
    assert not identify_file(b'MZ'+b'\x00'*100, 'pretend.txt')['supported']


def test_corrupt_and_unsupported_archives_are_not_plain_text():
    assert not identify_file(b'PK\x03\x04broken', 'pretend.txt')['supported']
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive: archive.writestr('a.txt', 'synthetic')
    assert not identify_file(stream.getvalue(), 'pretend.docx')['supported']


def test_valid_renamed_office_container_routes_by_contents():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr('word/document.xml', '<document/>')
        archive.writestr('[Content_Types].xml', '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
    result = identify_file(stream.getvalue(), 'renamed.bin')
    assert result['supported'] and result['extension'] == '.docx' and result['extension_mismatch']
