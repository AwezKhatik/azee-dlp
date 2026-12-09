"""Bounded document decomposition. No network, executable documents, or disk extraction."""
import hashlib
import io
import os
from pathlib import PurePosixPath, Path
import sys
import posixpath
import re
import time
import warnings
import zipfile
from xml.etree import ElementTree as ET

try:
    from azee_ocr.file_identification import identify_file
except ImportError:
    # Relocatable workers receive the exact shared source beside documents.py.
    if (Path(__file__).resolve().parent / 'client/azee_ocr/file_identification.py').is_file():
        sys.path.insert(0, str(Path(__file__).resolve().parent / 'client'))
        from azee_ocr.file_identification import identify_file
    else:
        from file_identification import identify_file

IMAGE_EXTENSIONS = {'.png':'PNG','.jpg':'JPEG','.jpeg':'JPEG','.bmp':'BMP','.webp':'WEBP','.tif':'TIFF','.tiff':'TIFF','.gif':'GIF'}

def limit(name, default, maximum):
    return min(maximum, max(1, int(os.getenv('AZEE_OCR_'+name, str(default)))))

class Document:
    def __init__(self, recognize):
        self.recognize = recognize
        self.filename = ''
        self.deadline = time.monotonic()+limit('TIMEOUT_SECONDS',120,600)
        self.pixels = 0
        self.size = 0
        self.segments=[]
        self.failures=[]
        self.failure_count=0
        self.failed_slides=set()
        self.coverage={k+'_'+s:0 for k in ('pages','images','frames','units') for s in ('total','scanned')}
        self.file_type='unknown'
        self.cache={}
    def check(self):
        if time.monotonic()>self.deadline:
            raise ValueError('timeout')
    def fail(self, code, source=None):
        self.failure_count+=1
        if source and source.get('slide') is not None:
            self.failed_slides.add(source['slide'])
        if len(self.failures)<500:
            self.failures.append({'code':code,'source':source or {},'message':'Content inspection was incomplete'})
    def add(self, text, method, source, confidence=None, bbox=None):
        text=text.replace('\r\n','\n').replace('\r','\n')
        self.size+=len(text.encode('utf-8'))
        if self.size>1024*1024 or len(self.segments)>=12000:
            raise ValueError('text_limit')
        if text.strip():
            self.segments.append({'id':str(len(self.segments)+1),'text':text,'method':method,'source':{'file':self.filename,**source},
                                  'confidence':confidence,'bbox':bbox})
    def image(self, image, source):
        self.check()
        n=image.width*image.height
        if n>limit('MAX_PIXELS',12000000,50000000) or max(image.size)>20000:
            raise ValueError('pixel_limit')
        self.pixels+=n
        if self.pixels>limit('MAX_TOTAL_PIXELS',120000000,500000000):
            raise ValueError('total_pixel_limit')
        from PIL import ImageOps
        image=ImageOps.exif_transpose(image).convert('RGB')
        digest=hashlib.sha256(str(image.size).encode()+b':RGB:'+image.tobytes()).digest()
        result=self.cache.get(digest)
        if result is None:
            result=self.recognize(image)
            if len(self.cache)<32:
                self.cache[digest]=result
        self.check()
        if result.get('inspection_status')=='partial':
            self.fail('uncertain_recognition',source)
        cursor=0
        for block in result['blocks']:
            if not block['text'].strip():
                continue
            position=result['text'].find(block['text'],cursor)
            separator=result['text'][cursor:position] if position>=cursor else '\f'
            self.add(block['text'],'ocr',source,block['confidence'],block['bbox'])
            self.segments[-1]['_separator']=separator
            cursor=position+len(block['text'])
        # Keep adjacent-line context, but never connect different pages or images.
        # Segments retain individual boxes; classification text uses region joins.

    def remove_duplicate_lines(self, start, existing):
        fresh = []
        fence = False
        for segment in self.segments[start:]:
            fence |= '\f' in segment.get('_separator', '')
            if re.sub(r'\s+', '', segment['text']).casefold() in existing:
                continue
            if fence:
                segment['_separator'] = '\f'
            fresh.append(segment)
            fence = False
        self.segments[start:] = fresh

    def images(self, data, source, expected=None):
        from PIL import Image
        Image.MAX_IMAGE_PIXELS=limit('MAX_PIXELS',12000000,50000000)
        with warnings.catch_warnings():
            warnings.simplefilter('error',Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                if image.format not in set(IMAGE_EXTENSIONS.values()) or (expected and image.format!=expected):
                    raise ValueError('signature_mismatch')
                frames=getattr(image,'n_frames',1)
                self.coverage['images_total']+=1
                self.coverage['frames_total']+=frames
                self.coverage['units_total']+=frames
                start=self.failure_count
                scanned_before=self.coverage['frames_scanned']
                for i in range(frames):
                    src={**source,'frame':i+1}
                    if i>=limit('MAX_FRAMES',200,1000):
                        self.fail('frame_limit',src)
                        break
                    try:
                        self.check()
                        image.seek(i)
                        # Pillow composes GIF/WebP disposal frames when seeking.
                        before=self.failure_count
                        self.image(image.copy(),src)
                        if self.failure_count==before:
                            self.coverage['frames_scanned']+=1
                            self.coverage['units_scanned']+=1
                    except Exception as exc:
                        self.fail(error_code(exc),src)
                        if error_code(exc) in {'timeout','total_pixel_limit','text_limit'}:
                            break
                if self.failure_count==start and self.coverage['frames_scanned']-scanned_before==frames:
                    self.coverage['images_scanned']+=1
    def pdf(self,data):
        import pypdfium2 as pdfium
        import pypdfium2.raw as raw
        doc=pdfium.PdfDocument(data)
        try:
            if raw.FPDF_GetSecurityHandlerRevision(doc.raw)!=-1:
                self.fail('encrypted_pdf')
                return
            if doc.count_attachments(): self.fail('pdf_attachments_unsupported')
            if doc.get_formtype(): self.fail('pdf_forms_unsupported')
            count=len(doc)
            self.coverage['pages_total']=count
            self.coverage['units_total']+=count
            for i in range(count):
                src={'page':i+1}
                if i>=limit('MAX_PAGES',200,1000):
                    self.fail('page_limit',src)
                    break
                page=None
                failures_before=self.failure_count
                try:
                    self.check()
                    page=doc[i]
                    textpage=page.get_textpage()
                    try: native=textpage.get_text_range()
                    finally: textpage.close()
                    self.add(native,'native',src)
                    # Non-text page objects include images, vectors, and forms.
                    # Render these even when a native text layer is present.
                    objects=list(page.get_objects(max_depth=30))
                    image_count=sum(obj.type==raw.FPDF_PAGEOBJ_IMAGE for obj in objects)
                    self.coverage['images_total']+=image_count
                    recognized_lines={re.sub(r'\s+','',x).casefold() for x in native.splitlines() if x.strip()}
                    for ordinal,obj in enumerate(o for o in objects if o.type==raw.FPDF_PAGEOBJ_IMAGE):
                        image_source={**src,'object':'image'+str(ordinal+1)}
                        try:
                            width,height=obj.get_px_size()
                            if width*height>limit('MAX_PIXELS',12000000,50000000): raise ValueError('pixel_limit')
                            bitmap=obj.get_bitmap()
                            try:
                                before=len(self.segments)
                                image_failures=self.failure_count
                                self.image(bitmap.to_pil(),image_source)
                                self.remove_duplicate_lines(before, recognized_lines)
                                recognized_lines.update(re.sub(r'\s+','',seg['text']).casefold() for seg in self.segments[before:])
                            finally: bitmap.close()
                            if self.failure_count==image_failures:
                                self.coverage['images_scanned']+=1
                        except Exception as exc: self.fail(error_code(exc),image_source)
                    if not native.strip() or raw.FPDFPage_GetAnnotCount(page.raw)>0 or any(obj.type!=raw.FPDF_PAGEOBJ_TEXT for obj in objects):
                        width,height=page.get_size()
                        if width<=0 or height<=0 or width*height*4>limit('MAX_PIXELS',12000000,50000000):
                            raise ValueError('pixel_limit')
                        bitmap=page.render(scale=2, draw_annots=True)
                        try:
                            before=len(self.segments)
                            self.image(bitmap.to_pil(),src)
                            self.remove_duplicate_lines(before, recognized_lines)
                        finally: bitmap.close()
                    if self.failure_count==failures_before:
                        self.coverage['pages_scanned']+=1
                        self.coverage['units_scanned']+=1
                except Exception as exc:
                    self.fail(error_code(exc),src)
                finally:
                    if page: page.close()
        finally: doc.close()
    def office(self,data,ext):
        prefix='word/' if ext=='.docx' else 'ppt/'
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos=z.infolist()
            if len(infos)>3000 or len({i.filename for i in infos})!=len(infos):
                raise ValueError('archive_limit')
            total=0
            for item in infos:
                name=item.filename
                if '\\' in name or name.startswith('/') or '..' in PurePosixPath(name).parts:
                    raise ValueError('archive_path')
                total+=item.file_size
                if item.flag_bits&1 or item.file_size>32*1024*1024 or total>128*1024*1024 or item.file_size>max(1,item.compress_size)*300:
                    raise ValueError('archive_limit')
            names=set(z.namelist())
            if '[Content_Types].xml' not in names or (prefix+('document.xml' if ext=='.docx' else 'presentation.xml')) not in names:
                raise ValueError('signature_mismatch')
            def xml(name):
                payload=z.read(name)
                if b'<!DOCTYPE' in payload.upper() or b'<!ENTITY' in payload.upper():
                    raise ValueError('unsafe_xml')
                return ET.fromstring(payload)
            main_name=prefix+('document.xml' if ext=='.docx' else 'presentation.xml')
            main_root=xml(main_name)
            expected_root='document' if ext=='.docx' else 'presentation'
            namespace='wordprocessingml' if ext=='.docx' else 'presentationml'
            valid_namespaces={f'http://schemas.openxmlformats.org/{namespace}/2006/main',f'http://purl.oclc.org/ooxml/{namespace}/main'}
            if main_root.tag not in {'{'+ns+'}'+expected_root for ns in valid_namespaces}:
                raise ValueError('signature_mismatch')
            content_type='application/vnd.openxmlformats-officedocument.'+('wordprocessingml.document.main+xml' if ext=='.docx' else 'presentationml.presentation.main+xml')
            types=xml('[Content_Types].xml')
            if types.tag!='{http://schemas.openxmlformats.org/package/2006/content-types}Types' or not any(r.attrib.get('PartName')=='/'+main_name and r.attrib.get('ContentType')==content_type for r in types):
                raise ValueError('signature_mismatch')
            pages=sorted(n for n in names if re.fullmatch(r'ppt/slides/slide\d+\.xml',n)) if ext=='.pptx' else []
            slide_numbers={}
            notes_numbers={}
            if ext=='.pptx':
                relationships={}
                relname='ppt/_rels/presentation.xml.rels'
                if relname in names:
                    relationships={r.attrib.get('Id'):posixpath.normpath(posixpath.join('ppt',r.attrib.get('Target',''))) for r in xml(relname)}
                ordered=[]
                for element in xml('ppt/presentation.xml').iter():
                    if element.tag.rsplit('}',1)[-1]=='sldId':
                        rid=next((value for key,value in element.attrib.items() if key.rsplit('}',1)[-1]=='id' and key!='id'),None)
                        target=relationships.get(rid)
                        if target in pages: ordered.append(target)
                        else: self.fail('missing_slide',{'part':'ppt/presentation.xml'})
                # Unreferenced slides are still inspected, explicitly flagged.
                if ordered:
                    for name in pages:
                        if name not in ordered: self.fail('unreferenced_slide',{'part':name})
                    slide_numbers={name:i+1 for i,name in enumerate(ordered)}
                else:
                    slide_numbers={name:int(re.search(r'slide(\d+)\.xml$',name)[1]) for name in pages}
                for name in pages:
                    relname=posixpath.join(posixpath.dirname(name),'_rels',posixpath.basename(name)+'.rels')
                    if relname not in names: continue
                    for rel in xml(relname):
                        if rel.attrib.get('Type','').endswith('/notesSlide') and rel.attrib.get('TargetMode')!='External':
                            target=posixpath.normpath(posixpath.join(posixpath.dirname(name),rel.attrib.get('Target','')))
                            if name in slide_numbers: notes_numbers[target]=slide_numbers[name]
            self.coverage['pages_total']=len(pages)
            parts=sorted(n for n in names if n.startswith(prefix) and n.endswith('.xml') and '/_rels/' not in n)
            self.coverage['units_total']+=len(parts)
            scanned_pages=set()
            for index,name in enumerate(parts):
                src={'part':name}
                if name in slide_numbers: src['slide']=slide_numbers[name]
                if name in notes_numbers: src['slide']=notes_numbers[name]
                if index>=1000:
                    self.fail('part_limit',src)
                    break
                try:
                    failures_before=self.failure_count
                    self.check()
                    root=xml(name)
                    paragraphs=[]
                    def paragraph_text(node):
                        output=[]
                        for child in node:
                            local_name=child.tag.rsplit('}',1)[-1]
                            if local_name=='p': continue
                            if local_name=='t': output.append(child.text or '')
                            elif local_name in {'tab','br','cr'}: output.append(' ')
                            else: output.append(paragraph_text(child))
                        return ''.join(output)
                    for element in root.iter():
                        local=element.tag.rsplit('}',1)[-1]
                        if local in {'p'}:
                            text=paragraph_text(element)
                            if text.strip(): paragraphs.append(text)
                        if local in {'fldSimple','instrText'}:
                            self.fail('office_dynamic_field_unsupported',src)
                        if local=='textpath' and element.attrib.get('string'):
                            paragraphs.append(element.attrib['string'])
                        if local=='graphicData' and element.attrib.get('uri','').rsplit('/',1)[-1] not in {'table','picture','wordprocessingShape','wordprocessingGroup'}:
                            self.fail('office_graphic_unsupported',src)
                        if local in {'altChunk','oleObj','OLEObject','control','videoFile','audioFile','chart','diagram','contentPart'}:
                            self.fail('office_object_unsupported',src)
                    # Office text outside paragraphs (e.g. properties/chart caches) is inspected too.
                    if not paragraphs:
                        paragraphs=[e.text for e in root.iter() if e.tag.rsplit('}',1)[-1] in {'t','v','lpwstr','lpstr'} and e.text]
                    # Paragraph identity is stable within its XML source, including
                    # grouped shapes, tables, notes, headers and text boxes.
                    for ordinal,text in enumerate(paragraphs,1):
                        self.add(text,'native',{**src,'object':'paragraph'+str(ordinal)})
                    if self.failure_count==failures_before:
                        self.coverage['units_scanned']+=1
                        if name in pages:
                            self.coverage['pages_scanned']+=1
                            scanned_pages.add(name)
                except Exception as exc: self.fail(error_code(exc),src)
            # Build all image relationship provenance. Never fetch external resources.
            sources={}
            for name in sorted(n for n in names if n.endswith('.rels')):
                root=xml(name)
                parent=posixpath.dirname(posixpath.dirname(name))
                basename=posixpath.basename(name)[:-5]
                part=posixpath.join(parent,basename) if basename!='.rels' else ''
                for rel in root:
                    typ=rel.attrib.get('Type','').rsplit('/',1)[-1]
                    target=rel.attrib.get('Target','')
                    src={'part':part,'object':rel.attrib.get('Id','')}
                    if part in slide_numbers: src['slide']=slide_numbers[part]
                    if part in notes_numbers: src['slide']=notes_numbers[part]
                    if rel.attrib.get('TargetMode')=='External':
                        if typ not in {'hyperlink'}: self.fail('external_content_unsupported',src)
                        continue
                    resolved=posixpath.normpath(posixpath.join(parent,target)) if not target.startswith('/') else target.lstrip('/')
                    if resolved.startswith('../') or ':' in resolved:
                        self.fail('relationship_path',src)
                        continue
                    if resolved not in names and target and typ!='hyperlink':
                        self.fail('missing_relationship_target',src)
                    if typ=='image':
                        if resolved not in names: self.fail('missing_image',src)
                        else: sources.setdefault(resolved,[]).append(src)
                    elif typ in {'oleObject','package','aFChunk','video','audio'}:
                        self.fail('office_object_unsupported',src)
            media=sorted(set(sources)|{n for n in names if n.startswith(prefix+'media/') and not n.endswith('/')})
            for name in media:
                refs=sources.get(name,[{'part':name}])
                for src in refs:
                    try: self.images(z.read(name),src)
                    except Exception as exc: self.fail(error_code(exc),src)
            for name in names:
                if '/embeddings/' in name or name.endswith('vbaProject.bin'):
                    self.coverage['units_total']+=1
                    self.fail('office_object_unsupported',{'part':name})
                elif name.startswith(prefix) and not name.endswith(('.xml','.rels','/')) and name not in media:
                    self.coverage['units_total']+=1
                    self.fail('office_part_unsupported',{'part':name})
            # A parsed slide is incomplete when one of its images/notes failed.
            bad_slides=set(self.failed_slides)
            bad_slides.update(slide_numbers.get(failure['source'].get('part')) for failure in self.failures)
            bad_slides.discard(None)
            self.coverage['pages_scanned']=sum(1 for name in scanned_pages if slide_numbers.get(name) not in bad_slides)
    def run(self,data,filename):
        try:
            self.check()
            if not data or len(data)>limit('MAX_FILE_BYTES',16*1024*1024,16*1024*1024):
                raise ValueError('file_limit')
            filename=str(filename).replace('\\','/').rsplit('/',1)[-1]
            self.filename=filename
            identified=identify_file(data, filename)
            ext=identified['extension']
            self.file_type=ext.lstrip('.') or 'unknown'
            if not identified['supported']:
                reason=identified['reason']
                raise ValueError(reason if reason in {'archive_limit','archive_path','unsafe_xml','signature_mismatch'} else 'unsupported_format')
            if ext in IMAGE_EXTENSIONS: self.images(data,{'file':filename},IMAGE_EXTENSIONS[ext])
            elif ext=='.pdf':
                if not data.startswith(b'%PDF-'): raise ValueError('signature_mismatch')
                self.pdf(data)
            elif ext in {'.docx','.pptx'}:
                if not data.startswith(b'PK\x03\x04'): raise ValueError('signature_mismatch')
                self.office(data,ext)
            elif identified['mime']=='text/plain':
                self.coverage['units_total']=1
                self.add(data.decode('utf-8-sig'),'native',{'file':filename})
                self.coverage['units_scanned']=1
            else: raise ValueError('unsupported_format')
        except Exception as exc:
            self.fail(error_code(exc))
        text=''
        previous=None
        for ordinal,segment in enumerate(self.segments,1):
            segment["id"]=str(ordinal)
            separator=segment.pop('_separator','\f')
            if previous is None: separator=''
            elif previous['method']==segment['method']=='native' and {k:v for k,v in previous['source'].items() if k!='object'}=={k:v for k,v in segment['source'].items() if k!='object'}:
                separator='\n'
            elif previous['source']!=segment['source'] or previous['method']!='ocr' or segment['method']!='ocr': separator='\f'
            text+=separator
            segment['start']=len(text)
            text+=segment['text']
            segment['end']=len(text)
            previous=segment
        # Bound diagnostics independently of coverage accounting.
        if self.failure_count>len(self.failures):
            self.failures[-1]={'code':'failure_limit','source':{},'message':'Additional inspection failures were omitted'}
        status='inspected' if not self.failure_count else 'partial' if self.coverage['units_scanned'] or self.segments else 'failed'
        return {'schema_version':1,'file_type':self.file_type,'inspection_status':status,
                'text':text,'segments':self.segments,
                'coverage':self.coverage,'failures':self.failures,'engine':'EasyOCR'}

def error_code(exc):
    if isinstance(exc,TimeoutError): return 'timeout'
    if type(exc).__name__ in {'DecompressionBombError','DecompressionBombWarning'}: return 'pixel_limit'
    if type(exc).__name__=='PdfiumError' and 'password' in str(exc).lower(): return 'encrypted_pdf'
    allowed={'timeout','pixel_limit','total_pixel_limit','text_limit','file_limit','archive_limit','archive_path',
             'unsafe_xml','signature_mismatch','unsupported_format','uncertain_recognition','empty_recognition','ocr_disabled','ocr_runtime_unavailable'}
    return str(exc) if str(exc) in allowed else 'content_unscannable'

def extract_document(data,filename,recognize):
    return Document(recognize).run(data,filename)
