"""Synthetic real-extraction IDM verification; no production database or files."""
from pathlib import Path
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time

PROJECT = Path(__file__).resolve().parents[1]
EVIDENCE = PROJECT.parents[1] / 'investigations/azee-dlp/document-fingerprinting'
REFERENCE = ('The amber observatory uses seven ceramic mirrors to track distant weather formations. '
 'Its calibration schedule assigns a separate spectral baseline to each receiver before dawn. '
 'Engineers compare the measured phase offsets against the archived reference curves and record '
 'the resulting alignment parameters in the laboratory notebook. '
 'The auxiliary cooling circuit routes filtered liquid through an independent pressure regulator. '
 'When a sensor reports an unstable reading the controller isolates that branch and requests a manual review.')
OTHER = ('A community garden meeting discussed seasonal planting, volunteer availability and the repair '
 'of wooden benches beside the western footpath. The organizer ordered seed packets and scheduled '
 'a public workshop about soil preparation. Participants agreed to share watering duties throughout summer.')


def generate():
    from PIL import Image, ImageDraw, ImageFont
    from docx import Document
    from reportlab.pdfgen.canvas import Canvas
    folder=EVIDENCE/'fixtures';folder.mkdir(parents=True,exist_ok=True)
    (folder/'reference.txt').write_text(REFERENCE,encoding='utf-8')
    (folder/'excerpt.txt').write_text(OTHER+'\n'+REFERENCE[:350]+'\n'+OTHER,encoding='utf-8')
    (folder/'edited.txt').write_text(REFERENCE.replace('seven ceramic mirrors','nine polished mirrors'),encoding='utf-8')
    (folder/'public.txt').write_text(OTHER,encoding='utf-8')
    doc=Document();doc.add_paragraph(REFERENCE);doc.save(folder/'reformatted.docx')
    canvas=Canvas(str(folder/'reformatted.pdf'));y=760
    for line in textwrap.wrap(REFERENCE,85):canvas.drawString(35,y,line);y-=18
    canvas.save()
    image=Image.new('RGB',(1800,700),'white');draw=ImageDraw.Draw(image)
    font=ImageFont.truetype('C:/Windows/Fonts/arial.ttf',32)
    for n,line in enumerate(textwrap.wrap(REFERENCE,90)):draw.text((35,35+n*55),line,fill='black',font=font)
    image.save(folder/'reference.png')


if '--generate' in sys.argv:
    generate();raise SystemExit(0)


def run():
    runtime=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    subprocess.run([str(runtime),str(Path(__file__).resolve()),'--generate'],check=True)
    sys.path[:0]=[str(PROJECT/'backend'),str(PROJECT/'agent/src')]
    for key,value in json.loads((PROJECT/'.local/ocr.json').read_text()).items():
        if key.startswith('AZEE_OCR_') and isinstance(value,str):os.environ[key]=value
    from fastapi.testclient import TestClient
    from azee.config import Settings
    from azee.main import create_app
    from azee_agent.core import Agent, AgentError, write_private
    from cryptography.fernet import Fernet
    from azee_ocr import _stop
    results=[];folder=EVIDENCE/'fixtures'
    with tempfile.TemporaryDirectory(prefix='azee-idm-e2e-') as temp:
        root=Path(temp)
        app=create_app(Settings(database_url='sqlite:///'+str(root/'test.db'),state_dir=str(root/'state'),secret_key='synthetic-idm-check-key-'*4,admin_password='synthetic-idm-password-only',frontend_dir=str(root/'absent')))
        try:
            with TestClient(app) as client:
                login=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-idm-password-only'})
                assert login.status_code==200,login.text
                headers={'Authorization':'Bearer '+login.json()['access_token']}
                def register(name,file):
                    response=client.post('/api/protected-documents',headers=headers,data={'name':name,'classification':'Corporate Confidential','owner':'Synthetic Engineering'},files={'file':(file,(folder/file).read_bytes())})
                    assert response.status_code==201,response.text
                    return response.json()
                reference=register('Synthetic observatory reference','reference.txt')
                policy={'name':'Synthetic protected passage','priority':0,'mode':'enforce','action':'block','severity':'high','conditions':{'detectors':[],'match':'any'},'protected_document_ids':[reference['id']],'idm_min_chars':120}
                created=client.post('/api/policies',headers=headers,json=policy)
                assert created.status_code==201,created.text
                for file in ['reference.txt','excerpt.txt','edited.txt','reformatted.docx','reformatted.pdf','reference.png','public.txt']:
                    start=time.perf_counter()
                    response=client.post('/api/gateway/upload',headers=headers,files={'file':(file,(folder/file).read_bytes())})
                    decision=response.json();positive=file!='public.txt'
                    assert response.status_code==(403 if positive else 200),(file,response.text)
                    matches=[f for f in decision.get('findings',[]) if f.get('document_id')==reference['id']]
                    assert bool(matches)==positive,(file,decision)
                    if positive:
                        assert decision['inspection_complete'],(file,decision)
                        assert all('hash' not in f and '_spans' not in f for f in matches)
                    results.append({'fixture':file,'status':response.status_code,'scan_status':decision.get('scan_status'),'seconds':round(time.perf_counter()-start,3),'findings':matches})
                image_reference=register('Synthetic OCR reference','reference.png')
                assert image_reference['id']!=reference['id']
                token=client.post('/api/endpoints/enrollment',headers=headers,json={}).json()['token']
                enrolled=client.post('/api/agent/enroll',json={'token':token,'name':'Synthetic IDM endpoint','platform':'Windows','username':'synthetic','capabilities':['discovery','controlled_copy']})
                assert enrolled.status_code==200,enrolled.text
                device=enrolled.json();monitored=root/'authorized';monitored.mkdir()
                config=root/'agent-state/config.json'
                write_private(config,json.dumps({'server':'http://127.0.0.1:8765/api','token':device['token'],'endpoint_id':device['endpoint_id'],'roots':[str(monitored)],'max_file_bytes':16*1024*1024,'policy_version':0,'spool_key':Fernet.generate_key().decode()}).encode())
                agent=Agent(config)
                class DeviceAPI:
                    def call(self,path,payload=None):
                        kwargs={'headers':{'Authorization':'Bearer '+device['token']}}
                        response=client.post('/api'+path,json=payload,**kwargs) if payload is not None else client.get('/api'+path,**kwargs)
                        if response.status_code>=400:raise AgentError('Synthetic API rejected request')
                        return response.json()
                agent.api=DeviceAPI()
                for file in ['excerpt.txt','reformatted.docx']:
                    source=monitored/file;source.write_bytes((folder/file).read_bytes())
                    _,event=agent.event(source,'discovery','scan');decision=agent.submit(event)
                    assert any(f.get('document_id')==reference['id'] for f in decision['findings'])
                    destination=monitored/('copy-'+file)
                    assert agent.controlled_copy(source,destination)['copied'] is False
                    assert not destination.exists()
                assert len(client.get('/api/discovery',headers=headers).json()['items'])==2
                policies=client.get('/api/policies',headers=headers).json()
                assert '_protected_documents' not in json.dumps(policies)
                assert 'fingerprints' not in json.dumps(client.get('/api/protected-documents',headers=headers).json())
                assert client.get('/api/audit/verify',headers=headers).json()['valid']
        finally:
            app.state.engine.dispose();_stop()
    report={'synthetic_only':True,'real_extraction_and_easyocr':True,'checks_passed':True,'agent_discovery_classified':2,'agent_controlled_copies_blocked':2,'cases':results,'limitations':['Small synthetic corpus, not production accuracy.','Gateway and agent API use local TestClient and temporary database; file extraction and copy enforcement run unchanged.']}
    (EVIDENCE/'INTEGRATION.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'checks_passed':True,'cases':len(results),'report':str(EVIDENCE/'INTEGRATION.json')}))


if __name__=='__main__':run()
