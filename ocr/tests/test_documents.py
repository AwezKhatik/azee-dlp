"""Synthetic decomposition tests. OCR mocked independently of document parsing."""
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from documents import extract_document
try:
    from PIL import Image
except ImportError:
    Image=None

def recognize(image):
    return {'text':'Account number\n123456789','blocks':[
        {'text':'Account number','confidence':.99,'bbox':[0,0,100,20]},
        {'text':'123456789','confidence':.98,'bbox':[0,22,100,40]}]}

def package(parts):
    from xml.etree import ElementTree as ET
    parts=dict(parts)
    for prefix,main,namespace,content_type in [('word','document','wordprocessingml','wordprocessingml.document'),('ppt','presentation','presentationml','presentationml.presentation')]:
        key=f'{prefix}/{main}.xml'
        if key in parts:
            root=ET.fromstring(parts[key]);root.tag='{http://schemas.openxmlformats.org/'+namespace+'/2006/main}'+main
            parts[key]=ET.tostring(root)
            parts['[Content_Types].xml']=f'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/{key}" ContentType="application/vnd.openxmlformats-officedocument.{content_type}.main+xml"/></Types>'
    target=io.BytesIO()
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in parts.items(): z.writestr(name,data)
    return target.getvalue()

def pdf(pages):
    # Minimal synthetic PDF with native text and optional colored path objects.
    objects=[b'<< /Type /Catalog /Pages 2 0 R >>',b'']
    kids=[]
    for text,path in pages:
        pageid=len(objects)+1; contentid=pageid+1
        kids.append(f'{pageid} 0 R')
        stream=('BT /F1 18 Tf 20 150 Td ('+text+') Tj ET '+('0 0 50 50 re S' if path else '')).encode()
        objects.append(f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 200] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents {contentid} 0 R >>'.encode())
        objects.append(b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream')
    objects[1]=f'<< /Type /Pages /Count {len(kids)} /Kids [{" ".join(kids)}] >>'.encode()
    out=b'%PDF-1.4\n';offsets=[]
    for i,obj in enumerate(objects,1):
        offsets.append(len(out));out+=f'{i} 0 obj\n'.encode()+obj+b'\nendobj\n'
    xref=len(out);out+=f'xref\n0 {len(objects)+1}\n0000000000 65535 f \n'.encode()
    out+=b''.join(f'{x:010} 00000 n \n'.encode() for x in offsets)
    out+=f'trailer << /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF'.encode()
    return out

@unittest.skipUnless(Image,'Pillow runtime required')
class DocumentsTests(unittest.TestCase):
    def image(self,fmt='PNG',frames=1):
        images=[Image.new('RGB',(120,50),(i*30,20,30)) for i in range(frames)]
        target=io.BytesIO(); images[0].save(target,format=fmt,save_all=frames>1,append_images=images[1:])
        return target.getvalue()
    def test_all_image_formats_and_frames(self):
        for ext,fmt in [('png','PNG'),('jpg','JPEG'),('bmp','BMP'),('webp','WEBP'),('tiff','TIFF'),('gif','GIF')]:
            n=3 if ext in {'tiff','gif','webp'} else 1
            result=extract_document(self.image(fmt,n),'sample.'+ext,recognize)
            self.assertEqual(result['inspection_status'],'inspected',result)
            self.assertEqual(result['coverage']['frames_scanned'],n)
            for s in result['segments']: self.assertEqual(result['text'][s['start']:s['end']],s['text'])
            self.assertIn('Account number\n123456789',result['text'])
    def test_limits_and_failures_never_clean(self):
        with patch.dict(os.environ,{'AZEE_OCR_MAX_FRAMES':'1'}):
            result=extract_document(self.image('TIFF',3),'x.tif',recognize)
            self.assertEqual(result['inspection_status'],'partial')
            self.assertEqual(result['coverage']['frames_total'],3)
        for data,name in [(b'%PDF-1.7\ncorrupt','x.pdf'),(b'PK\x03\x04bad','x.docx')]:
            self.assertEqual(extract_document(data,name,recognize)['inspection_status'],'failed')
        self.assertEqual(extract_document(self.image(),'renamed.jpg',recognize)['inspection_status'],'inspected')
    def test_ocr_failure_preserves_native(self):
        def fail(image): raise TimeoutError()
        result=extract_document(pdf([('public',True)]),'x.pdf',fail)
        self.assertEqual(result['inspection_status'],'partial')
        self.assertEqual(result['coverage']['pages_scanned'],0)
        self.assertIn('public',result['text'])
    def test_pdf_native_mixed_and_later_pages(self):
        for pages,expected_calls in [([('public',False)],0),([('public',True)],1),([('public',False),('',True)],1)]:
            calls=[]
            def ocr(image): calls.append(1);return recognize(image)
            result=extract_document(pdf(pages),'x.pdf',ocr)
            self.assertEqual(result['inspection_status'],'inspected',result)
            self.assertEqual(result['coverage']['pages_scanned'],len(pages))
            self.assertEqual(len(calls),expected_calls)
            if expected_calls:self.assertIn('123456789',result['text'])
    def test_pdf_page_limit(self):
        with patch.dict(os.environ,{'AZEE_OCR_MAX_PAGES':'1'}):
            result=extract_document(pdf([('a',False),('b',False)]),'x.pdf',recognize)
            self.assertEqual(result['inspection_status'],'partial')
            self.assertEqual(result['coverage']['pages_total'],2)
    def test_docx_all_text_parts_and_image(self):
        parts={'[Content_Types].xml':'<Types/>','word/document.xml':'<doc><p><t>body</t></p><table><p><t>table</t></p></table></doc>',
               'word/header1.xml':'<header><p><t>header</t></p></header>','word/footer1.xml':'<footer><p><t>footer</t></p></footer>',
               'word/media/image1.png':self.image()}
        result=extract_document(package(parts),'x.docx',recognize)
        self.assertEqual(result['inspection_status'],'inspected',result)
        for text in ['body','table','header','footer','123456789']:self.assertIn(text,result['text'])
    def test_pptx_groups_notes_image_sources(self):
        parts={'[Content_Types].xml':'<Types/>','ppt/presentation.xml':'<presentation/>',
               'ppt/slides/slide2.xml':'<slide><group><shape><p><t>group text</t></p></shape></group><table><p><t>table</t></p></table></slide>',
               'ppt/notesSlides/notesSlide2.xml':'<notes><p><t>speaker notes</t></p></notes>',
               'ppt/media/image1.png':self.image(),
               'ppt/slides/_rels/slide2.xml.rels':'<Relationships><Relationship Id="rId1" Type="http://x/image" Target="../media/image1.png"/></Relationships>'}
        result=extract_document(package(parts),'x.pptx',recognize)
        self.assertEqual(result['inspection_status'],'inspected',result)
        for text in ['group text','table','speaker notes','123456789']:self.assertIn(text,result['text'])
        self.assertTrue(any(s['source'].get('slide')==2 and s['method']=='ocr' for s in result['segments']))
    def test_external_and_embedded_objects_incomplete(self):
        for extra in [{'word/embeddings/object.bin':b'unknown'}, {'word/_rels/document.xml.rels':'<Relationships><Relationship Id="rId1" Type="http://x/image" TargetMode="External" Target="https://example.com/x.png"/></Relationships>'}]:
            parts={'[Content_Types].xml':'<Types/>','word/document.xml':'<doc><p><t>public</t></p></doc>',**extra}
            result=extract_document(package(parts),'x.docx',recognize)
            self.assertEqual(result['inspection_status'],'partial')
    def test_zip_path_and_entities_rejected(self):
        for extra in [{'../secret':b'x'}, {'word/header.xml':'<!DOCTYPE a [<!ENTITY x "bad">]><x>&x;</x>'}]:
            parts={'[Content_Types].xml':'<Types/>','word/document.xml':'<doc/>',**extra}
            self.assertNotEqual(extract_document(package(parts),'x.docx',recognize)['inspection_status'],'inspected')

    def test_office_context_and_wordart_and_unknown_part(self):
        parts={'[Content_Types].xml':'<Types/>','word/document.xml':'<doc><p><t>Account number</t></p><p><t>123456789</t></p><shape><textpath string="secret WordArt"/></shape></doc>'}
        result=extract_document(package(parts),'x.docx',recognize)
        self.assertEqual(result['inspection_status'],'inspected')
        self.assertIn('Account number\n123456789',result['text'])
        self.assertIn('secret WordArt',result['text'])
        self.assertTrue(all(s['source'].get('object') for s in result['segments']))
        parts['word/secret.html']=b'not silently skipped'
        self.assertEqual(extract_document(package(parts),'x.docx',recognize)['inspection_status'],'partial')

    def test_presentation_order_and_notes_owner(self):
        parts={'[Content_Types].xml':'<Types/>','ppt/presentation.xml':'<p xmlns:r="urn:relationships"><sldIdLst><sldId id="256" r:id="r2"/><sldId id="257" r:id="r1"/></sldIdLst></p>',
               'ppt/_rels/presentation.xml.rels':'<Relationships><Relationship Id="r1" Target="slides/slide1.xml"/><Relationship Id="r2" Target="slides/slide2.xml"/></Relationships>',
               'ppt/slides/slide1.xml':'<p><t>second slide</t></p>','ppt/slides/slide2.xml':'<p><t>first slide</t></p>',
               'ppt/slides/_rels/slide2.xml.rels':'<Relationships><Relationship Type="http://x/notesSlide" Target="../notesSlides/notesSlide9.xml"/></Relationships>',
               'ppt/notesSlides/notesSlide9.xml':'<p><t>first notes</t></p>'}
        result=extract_document(package(parts),'x.pptx',recognize)
        self.assertEqual(result['inspection_status'],'inspected',result)
        mapped={s['text']:s['source']['slide'] for s in result['segments']}
        self.assertEqual(mapped,{'first notes':1,'first slide':1,'second slide':2})

    def test_frame_failures_and_cumulative_pixels_reported(self):
        calls=[]
        def fails_second(image):
            calls.append(1)
            if len(calls)==2: raise ValueError('uncertain_recognition')
            return recognize(image)
        result=extract_document(self.image('TIFF',3),'x.tif',fails_second)
        self.assertEqual(result['inspection_status'],'partial')
        self.assertEqual(result['coverage']['frames_scanned'],2)
        self.assertEqual(result['coverage']['images_scanned'],0)
        with patch.dict(os.environ,{'AZEE_OCR_MAX_TOTAL_PIXELS':'10000'}):
            result=extract_document(self.image('TIFF',3),'x.tif',recognize)
            self.assertEqual(result['inspection_status'],'partial')
            self.assertIn('total_pixel_limit',[f['code'] for f in result['failures']])

    def test_native_ocr_deduplication(self):
        def same(image):return {'text':'public','blocks':[{'text':'public','confidence':.99,'bbox':[0,0,100,20]}]}
        report=extract_document(pdf([('public',True)]),'x.pdf',same)
        self.assertEqual(report['inspection_status'],'inspected')
        self.assertEqual(report['text'].count('public'),1)

    def test_image_cache_includes_dimensions(self):
        from documents import Document
        calls=[]
        document=Document(lambda image: (calls.append(image.size) or recognize(image)))
        document.image(Image.new('RGB',(100,200)),{})
        document.image(Image.new('RGB',(200,100)),{})
        self.assertEqual(len(calls),2)

    def test_invalid_office_root_and_content_type_rejected(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as archive:
            archive.writestr('[Content_Types].xml','<Types/>')
            archive.writestr('word/document.xml','<doc/>')
        report=extract_document(stream.getvalue(),'x.docx',recognize)
        self.assertEqual(report['inspection_status'],'failed')
        self.assertEqual(report['failures'][0]['code'],'signature_mismatch')

    def test_unsupported_office_part_not_counted_complete(self):
        parts={'[Content_Types].xml':'<Types/>','ppt/presentation.xml':'<presentation/>',
               'ppt/slides/slide1.xml':'<slide><p><t>public</t></p><oleObj/></slide>'}
        report=extract_document(package(parts),'x.pptx',recognize)
        self.assertEqual(report['inspection_status'],'partial')
        self.assertEqual(report['coverage']['pages_scanned'],0)
        self.assertLess(report['coverage']['units_scanned'],report['coverage']['units_total'])

    def test_failure_report_limit_does_not_hide_unscanned_slides(self):
        parts = {
            'ppt/presentation.xml': '<presentation/>',
            'ppt/slides/slide1.xml': '<slide>' + ''.join(f'<oleObj id="{i}"/>' for i in range(500)) + '</slide>',
            'ppt/slides/slide2.xml': '<slide><p><t>known text</t></p><oleObj/></slide>',
            'ppt/slides/slide3.xml': '<slide><p><t>more text</t></p></slide>',
            'ppt/slides/_rels/slide3.xml.rels': '<Relationships><Relationship Id="rId1" Type="http://x/image" Target="../media/broken.png"/></Relationships>',
            'ppt/media/broken.png': b'not an image',
        }
        report = extract_document(package(parts), 'limited.pptx', recognize)
        self.assertEqual(report['inspection_status'], 'partial')
        self.assertEqual(report['coverage']['pages_total'], 3)
        self.assertEqual(report['coverage']['pages_scanned'], 0)
        self.assertIn('known text', report['text'])
        self.assertLessEqual(len(report['failures']), 500)
        self.assertEqual(report['failures'][-1]['code'], 'failure_limit')

if __name__=='__main__':unittest.main()
