"""Real EasyOCR gateway/Windows-agent checks using synthetic documents only."""
from pathlib import Path
import json
import os
import sys
import time
import tempfile
import subprocess
from contextlib import contextmanager

PROJECT = Path(__file__).resolve().parents[1]
EVIDENCE = PROJECT.parents[1] / 'investigations/paddleocr/universal-document-extraction/integration'


def generate():
    from PIL import Image, ImageDraw, ImageFont
    from docx import Document
    from docx.shared import Inches
    from pptx import Presentation
    from pptx.util import Inches as PInches
    from reportlab.pdfgen.canvas import Canvas
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    image = Image.new('RGB', (1300, 300), 'white')
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype('C:/Windows/Fonts/arial.ttf', 58)
    draw.text((30, 55), 'Payment card', font=font, fill='black')
    draw.text((30, 145), '4111 1111 1111 1111', font=font, fill='black')
    image.save(EVIDENCE/'card.png')
    public = Image.new('RGB', (1300,300), 'white')
    ImageDraw.Draw(public).text((30,80), 'Public meeting agenda', font=font, fill='black')
    public.save(EVIDENCE/'public.png')
    for suffix in ['jpeg','bmp','webp']:
        image.save(EVIDENCE/('card.'+suffix))
    public.save(EVIDENCE/'later-frame.tiff', save_all=True, append_images=[image])
    public.save(EVIDENCE/'later-frame.gif', save_all=True, append_images=[image], duration=500, loop=0)
    for name, mixed in [('scanned.pdf',False),('mixed-late.pdf',True)]:
        pdf = Canvas(str(EVIDENCE/name), pagesize=(650,420))
        if mixed:
            for n in range(2):
                pdf.drawString(30,380,'Public native memo page '+str(n+1))
                pdf.showPage()
            pdf.drawString(30,380,'Native heading above embedded picture')
        pdf.drawImage(str(EVIDENCE/'card.png'), 10,160,width=630,height=145)
        pdf.showPage();pdf.save()
    doc = Document();doc.add_paragraph('Public native body')
    doc.add_table(rows=1,cols=1).cell(0,0).paragraphs[0].add_run().add_picture(str(EVIDENCE/'card.png'),width=Inches(6))
    doc.sections[0].header.paragraphs[0].add_run().add_picture(str(EVIDENCE/'card.png'),width=Inches(5))
    doc.save(EVIDENCE/'embedded.docx')
    presentation = Presentation();slide = presentation.slides.add_slide(presentation.slide_layouts[6])
    group = slide.shapes.add_group_shape()
    group.shapes.add_picture(str(EVIDENCE/'card.png'),PInches(.3),PInches(1),width=PInches(9))
    slide.notes_slide.notes_text_frame.text='Public synthetic speaker notes'
    presentation.save(EVIDENCE/'embedded.pptx')
    (EVIDENCE/'corrupt.pdf').write_bytes(b'%PDF-1.7\ncorrupt fixture')


if '--generate' in sys.argv:
    generate();sys.exit(0)

runtime = Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
subprocess.run([str(runtime), str(Path(__file__).resolve()), '--generate'],check=True)
sys.path[:0] = [str(PROJECT/'backend'),str(PROJECT/'agent/src')]
for key,value in json.loads((PROJECT/'.local/ocr.json').read_text()).items():
    os.environ[key]=value
os.environ['AZEE_OCR_TIMEOUT_SECONDS']='120'
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from azee.config import Settings
from azee.main import create_app
from azee_agent.core import Agent, AgentError, write_private

results=[]
@contextmanager
def dispose_engine(app):
    try:
        yield
    finally:
        app.state.engine.dispose()

with tempfile.TemporaryDirectory(prefix='azee-universal-integration-', ignore_cleanup_errors=True) as temporary:
    root=Path(temporary)
    app=create_app(Settings(database_url='sqlite:///'+str(root/'test.db'),state_dir=str(root/'state'),secret_key='synthetic-universal-verification-'*3,admin_password='synthetic-only-password-123',frontend_dir=str(root/'absent')))
    with TestClient(app) as client, dispose_engine(app):
        response=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-only-password-123'})
        assert response.status_code==200,response.text
        headers={'Authorization':'Bearer '+response.json()['access_token']}
        def upload(name):
            started=time.monotonic()
            response=client.post('/api/gateway/upload',headers=headers,files={'file':(name,(EVIDENCE/name).read_bytes())})
            result=response.json()
            results.append({'fixture':name,'path':'gateway','http_status':response.status_code,'scan_status':result.get('scan_status'),'action':result.get('action'),'seconds':round(time.monotonic()-started,3),'coverage':(result.get('extraction') or {}).get('coverage'),'failures':(result.get('extraction') or {}).get('failures',[]),'finding_sources':[location for finding in result.get('findings',[]) for location in finding.get('locations',[])]})
            return response,result
        positive=['card.png','card.jpeg','card.bmp','card.webp','scanned.pdf','mixed-late.pdf','embedded.docx','embedded.pptx','later-frame.tiff','later-frame.gif']
        for name in positive:
            response,result=upload(name)
            assert response.status_code==403,(name,response.text)
            assert any(f['detector']=='payment_card' for f in result['findings']),(name,response.text)
            assert result['scan_status'] in {'scanned_findings','partial'},(name,response.text)
            assert any(location.get('confidence') is not None for finding in result['findings'] for location in finding.get('locations',[])),(name,'OCR source confidence absent')
        response,result=upload('public.png')
        assert response.status_code==200 and result['scan_status']=='scanned_no_findings',response.text
        response,result=upload('corrupt.pdf')
        assert response.status_code==403 and result['inspection_complete'] is False and result['scan_status']=='failed',response.text
        token=client.post('/api/endpoints/enrollment',headers=headers,json={}).json()['token']
        response=client.post('/api/agent/enroll',json={'token':token,'name':'Universal OCR synthetic endpoint','platform':'Windows','username':'synthetic','capabilities':['discovery','controlled_copy','local_document_ocr']})
        assert response.status_code==200,response.text
        device=response.json();monitored=root/'authorized';monitored.mkdir()
        config=root/'agent-state/config.json'
        write_private(config,json.dumps({'server':'http://127.0.0.1:8765/api','token':device['token'],'endpoint_id':device['endpoint_id'],'roots':[str(monitored)],'max_file_bytes':16*1024*1024,'policy_version':0,'spool_key':Fernet.generate_key().decode()}).encode())
        agent=Agent(config)
        class DeviceAPI:
            def call(self,path,payload=None):
                kwargs={'headers':{'Authorization':'Bearer '+device['token']}}
                response=client.post('/api'+path,json=payload,**kwargs) if payload is not None else client.get('/api'+path,**kwargs)
                if response.status_code>=400:raise AgentError('Synthetic API rejected request: '+response.text)
                return response.json()
        agent.api=DeviceAPI()
        for name in ['embedded.docx','embedded.pptx','mixed-late.pdf','later-frame.tiff','later-frame.gif']:
            source=monitored/name;source.write_bytes((EVIDENCE/name).read_bytes());started=time.monotonic()
            _,event=agent.event(source,'discovery','scan');decision=agent.submit(event)
            if name == 'embedded.pptx':
                assert 'Public synthetic speaker notes' in event['text']
                assert any(segment['source'].get('slide') == 1 and segment['method'] == 'ocr' for segment in event['extraction']['segments'])
            assert any(f['detector']=='payment_card' for f in decision['findings']),(name,decision)
            assert decision['action']==('audit' if decision['inspection_complete'] else 'block'),(name,decision)
            destination=monitored/('copy-'+name)
            copy=agent.controlled_copy(source,destination)
            assert copy['copied'] is False and not destination.exists(),(name,copy)
            results.append({'fixture':name,'path':'agent-discovery-and-copy','scan_status':decision['scan_status'],'action':decision['action'],'seconds':round(time.monotonic()-started,3),'coverage':event['extraction']['coverage'],'failures':event['extraction']['failures']})
        inventory=client.get('/api/discovery',headers=headers).json()['items']
        assert len(inventory)==5 and all(i['classifications'] for i in inventory),inventory
        assert client.get('/api/incidents',headers=headers).json()['items']
        assert client.get('/api/audit/verify',headers=headers).json()['valid']
    app.state.engine.dispose()
report={'synthetic_only':True,'easyocr_real':True,'results':results,'assertions_passed':True,'limitations':['Small synthetic corpus; not production accuracy.','GPU and multilingual models not tested.','PPTX printerSettings binary parts are explicitly unsupported; generated PPTX is partial although slide images and notes are inspected.','Agent uses in-process test API transport; native extraction/OCR and controlled-copy run unchanged.'],'timing_note':'Per-operation wall time includes model cold start when applicable; agent discovery and copy each inspect independently.'}
(EVIDENCE/'results.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
