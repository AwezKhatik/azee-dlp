"""Explicit synthetic corpus through the real isolated worker. No customer data."""
import io
import json
import os
from pathlib import Path
import sys
import time
import threading
import statistics
import zipfile

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'client'))
from azee_ocr import extract_document, _stop
import azee_ocr
from PIL import Image, ImageDraw, ImageFont
import pypdfium2 as pdfium

def package(parts):
    from xml.etree import ElementTree as ET
    parts=dict(parts)
    for prefix,main,namespace,content_type in [('word','document','wordprocessingml','wordprocessingml.document'),('ppt','presentation','presentationml','presentationml.presentation')]:
        key=f'{prefix}/{main}.xml'
        if key in parts:
            root=ET.fromstring(parts[key]);root.tag='{http://schemas.openxmlformats.org/'+namespace+'/2006/main}'+main
            parts[key]=ET.tostring(root)
            parts['[Content_Types].xml']=f'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/{key}" ContentType="application/vnd.openxmlformats-officedocument.{content_type}.main+xml"/></Types>'
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as archive:
        for name,value in parts.items(): archive.writestr(name,value)
    return stream.getvalue()

def image_bytes(image,format='PNG',others=None):
    stream=io.BytesIO()
    image.save(stream,format=format,save_all=bool(others),append_images=others or [])
    return stream.getvalue()

def run():
    os.environ.setdefault('AZEE_OCR_CONFIG',str(ROOT.parent/'.local/ocr.json'))
    font=ImageFont.truetype('C:/Windows/Fonts/arial.ttf',36)
    image=Image.new('RGB',(1000,240),'white')
    ImageDraw.Draw(image).text((30,60),'Account number: 123456789',font=font,fill='black')
    public=Image.new('RGB',(1000,240),'white')
    ImageDraw.Draw(public).text((30,60),'PUBLIC DOCUMENT 2026',font=font,fill='black')
    png=image_bytes(image)
    cases=[]
    for ext,fmt in [('png','PNG'),('jpg','JPEG'),('bmp','BMP'),('webp','WEBP')]:
        cases.append((f'image.{ext}',image_bytes(image,fmt),True))
    cases.extend([('rotated.png',image_bytes(image.rotate(90,expand=True)),True),
                  ('low-resolution.png',image_bytes(image.resize((600,144))),True),
                  ('multipage.tiff',image_bytes(public,'TIFF',[image]),True),
                  ('animated.gif',image_bytes(public,'GIF',[image]),True),
                  ('animated.webp',image_bytes(public,'WEBP',[image]),True),
                  ('public.png',image_bytes(public),False)])
    # Native first page and an embedded raster on the second page.
    sys.path.insert(0,str(ROOT/'tests'))
    from test_documents import pdf
    document=pdfium.PdfDocument(pdf([('Public native text',False),('Native heading',False)]))
    page=document[1]
    obj=pdfium.PdfImage.new(document)
    bitmap=pdfium.PdfBitmap.from_pil(image)
    obj.set_bitmap(bitmap)
    obj.set_matrix(pdfium.PdfMatrix(400,0,0,96,0,0))
    page.insert_obj(obj);page.gen_content()
    output=io.BytesIO();document.save(output);page.close();document.close();bitmap.close()
    cases.append(('mixed-later-page.pdf',output.getvalue(),True))
    scanned=io.BytesIO();image.save(scanned,format='PDF')
    cases.append(('scanned.pdf',scanned.getvalue(),True))
    for ext,prefix,main in [('docx','word','document'),('pptx','ppt','presentation')]:
        parts={'[Content_Types].xml':'<Types/>',f'{prefix}/{main}.xml':'<root><p><t>Public native text</t></p></root>',f'{prefix}/media/image.png':png}
        if ext=='pptx':
            parts['ppt/slides/slide1.xml']='<slide><p><t>Public slide</t></p></slide>'
            parts['ppt/slides/_rels/slide1.xml.rels']='<Relationships><Relationship Id="r1" Type="http://x/image" Target="../media/image.png"/></Relationships>'
        cases.append((f'embedded.{ext}',package(parts),True))
    results=[]
    peak=[0]
    done=threading.Event()
    def sample_memory():
        while not done.wait(.05):
            process=azee_ocr._process
            if process:
                try: peak[0]=max(peak[0],azee_ocr._memory(process))
                except (OSError,ValueError): pass
    monitor=threading.Thread(target=sample_memory,daemon=True);monitor.start()
    for name,data,positive in cases:
        start=time.perf_counter(); report=extract_document(data,name)
        found='123456789' in report['text'].replace(' ','')
        results.append({'file':name,'expected_target':positive,'target_found':found,'pass':found==positive and report['inspection_status']=='inspected',
                        'inspection_status':report['inspection_status'],'seconds':round(time.perf_counter()-start,3),'coverage':report['coverage'],
                        'failure_codes':[item['code'] for item in report['failures']]})
    done.set();monitor.join();_stop()
    seconds=sum(r['seconds'] for r in results)
    summary={'synthetic_only':True,'engine':'EasyOCR CPU English','cases':results,'passed':sum(x['pass'] for x in results),'total':len(results),
             'positive_target_recall':sum(r['target_found'] for r in results if r['expected_target'])/sum(r['expected_target'] for r in results),
             'negative_target_false_positives':sum(r['target_found'] for r in results if not r['expected_target']),
             'warm_median_seconds':round(statistics.median(r['seconds'] for r in results[1:]),3),'total_seconds':round(seconds,3),
             'files_per_minute_including_startup':round(len(results)*60/seconds,2),'peak_worker_rss_mib_sampled':round(peak[0]/1024**2,1)}
    path=Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'document-results.json'
    path.write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(json.dumps({'passed':summary['passed'],'total':summary['total'],'report':str(path)}))
    return 0 if summary['passed']==summary['total'] else 1

if __name__=='__main__': raise SystemExit(run())
