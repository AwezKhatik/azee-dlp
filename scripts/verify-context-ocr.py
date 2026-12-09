"""Synthetic real EasyOCR context-control gateway verification."""
import json,os,subprocess,sys,tempfile
from pathlib import Path
PROJECT=Path(__file__).resolve().parents[1]
EVIDENCE=PROJECT.parents[1]/'investigations/azee-dlp/reliability-and-accuracy'
if '--generate' in sys.argv:
    from PIL import Image,ImageDraw,ImageFont
    folder=Path(sys.argv[-1]);font=ImageFont.truetype('C:/Windows/Fonts/arial.ttf',48)
    for name,text in [('positive','Customer account 123456789'),('excluded','Customer account example 123456789')]:
        im=Image.new('RGB',(1400,200),'white');ImageDraw.Draw(im).text((25,60),text,font=font,fill='black');im.save(folder/(name+'.png'))
    raise SystemExit(0)
sys.path[:0]=[str(PROJECT/'backend')]
from fastapi.testclient import TestClient
from azee.config import Settings
from azee.main import create_app
from azee_ocr import _stop
for key,value in json.loads((PROJECT/'.local/ocr.json').read_text()).items():
    if key.startswith('AZEE_OCR_') and isinstance(value,str):os.environ[key]=value
os.environ['AZEE_OCR_STARTUP_CHECK']='false'
results=[]
with tempfile.TemporaryDirectory(prefix='azee-context-ocr-') as directory:
    root=Path(directory);runtime=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    subprocess.run([str(runtime),str(Path(__file__).resolve()),'--generate',str(root)],check=True)
    app=create_app(Settings(database_url='sqlite:///'+str(root/'test.db'),state_dir=str(root/'state'),secret_key='synthetic-context-ocr-key-'*4,admin_password='synthetic-context-ocr-password',frontend_dir=str(root/'missing')))
    try:
        with TestClient(app) as client:
            token=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-context-ocr-password'}).json()['access_token'];headers={'Authorization':'Bearer '+token}
            policy={'name':'Synthetic account context','priority':0,'mode':'enforce','action':'block','conditions':{'detectors':[]},'custom_patterns':[{'name':'Context account','pattern':r'\b[0-9]{9}\b','context_keywords':['customer','account'],'context_match':'all','context_direction':'before','context_excluded_keywords':['example'],'context_distance':100}]}
            saved=client.post('/api/policies',headers=headers,json=policy);assert saved.status_code==201,saved.text
            for name,expected in [('positive',403),('excluded',200)]:
                response=client.post('/api/gateway/upload',headers=headers,files={'file':(name+'.png',(root/(name+'.png')).read_bytes())})
                result=response.json();assert response.status_code==expected,(name,response.text)
                assert result['inspection_complete'],response.text
                if expected==403:
                    found=next(f for f in result['findings'] if f['detector']=='custom')
                    assert found['locations'][0]['method']=='ocr' and found['detection_checks']['context_mode']=='all'
                results.append({'case':name,'status':response.status_code,'scan_status':result['scan_status'],'action':result['action']})
    finally:app.state.engine.dispose();_stop()
EVIDENCE.mkdir(parents=True,exist_ok=True);(EVIDENCE/'CONTEXT-OCR.json').write_text(json.dumps({'synthetic_only':True,'real_easyocr':True,'passed':True,'cases':results},indent=2))
print(json.dumps(results))
