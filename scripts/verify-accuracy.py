"""Isolated acceptance checks for IDM exclusions, dictionary context and local ML."""
from pathlib import Path
import json,sys,tempfile
PROJECT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(PROJECT/'backend')]
from fastapi.testclient import TestClient
from azee.config import Settings
from azee.main import create_app
B=('This standard distribution notice explains the general terms for sharing public educational materials. '
   'Recipients may reproduce the published guidance provided that attribution remains visible and the original publication date is included. '
   'The notice applies equally to all community workshops and public information sessions.')
S=('The amber observatory uses seven ceramic mirrors to track distant atmospheric formations. '
   'Calibration assigns a separate spectral baseline to each receiver before dawn and compares phase offsets with archived curves. '
   'An auxiliary cooling circuit routes filtered liquid through an independent pressure regulator before entering the instrument chamber.')
EVIDENCE=PROJECT.parents[1]/'investigations/azee-dlp/reliability-and-accuracy'

def run():
    checks={}
    with tempfile.TemporaryDirectory(prefix='azee-accuracy-e2e-') as directory:
        root=Path(directory);app=create_app(Settings(database_url='sqlite:///'+str(root/'test.db'),state_dir=str(root/'state'),secret_key='synthetic-accuracy-key-'*4,admin_password='synthetic-accuracy-password',frontend_dir=str(root/'missing')))
        try:
            with TestClient(app) as client:
                login=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-accuracy-password'})
                headers={'Authorization':'Bearer '+login.json()['access_token']}
                ref=client.post('/api/protected-documents',headers=headers,data={'name':'Synthetic optical design','classification':'Corporate'},files={'file':('reference.txt',(B+'\n'+S).encode())})
                assert ref.status_code==201,ref.text
                policy={'name':'Synthetic design control','priority':0,'mode':'enforce','action':'block','conditions':{'detectors':[]},'protected_document_ids':[ref.json()['id']],'idm_min_chars':120}
                saved=client.post('/api/policies',headers=headers,json=policy);assert saved.status_code==201,saved.text
                def upload(text):return client.post('/api/gateway/upload',headers=headers,files={'file':('sample.txt',text.encode())})
                assert upload(B).status_code==403
                controls=client.put('/api/idm-controls',headers=headers,json={'version':0,'exclusions':[{'name':'Synthetic public distribution notice','text':B}],'retain_names':[]})
                assert controls.status_code==200,controls.text
                assert 'This standard' not in controls.text and 'fingerprints' not in controls.text
                assert upload(B).status_code==200
                retained=upload(S);assert retained.status_code==403,retained.text
                assert any(f.get('diagnostics') for f in retained.json()['findings'] if f.get('detector')=='idm')
                assert upload(B+'\n'+S).status_code==403
                checks['idm_boilerplate_excluded_sensitive_passage_retained']=True
                dry=client.post('/api/idm-controls/retention',headers=headers,json={'apply':False,'keep_versions':1})
                assert dry.status_code==200,dry.text
                checks['retention_preview_available']=True
                current=client.get('/api/policies',headers=headers).json()['items']
                assert '_idm_controls' not in json.dumps(current)
                # Existing DLP engine uses the same context controls for simulation and uploads.
                context={'name':'Synthetic contextual accounts','priority':0,'mode':'enforce','action':'block','conditions':{'detectors':[]},'custom_patterns':[{'name':'Account','pattern':r'\b[0-9]{9}\b','context_keywords':['account','customer'],'context_match':'all','context_direction':'before','context_excluded_keywords':['example'],'context_distance':80}]}
                for text,matched in [('Customer account 123456789',True),('Account 123456789',False),('Customer account example 123456789',False),('123456789 customer account',False)]:
                    response=client.post('/api/policies/test',headers=headers,json={'policy':context,'text':text})
                    assert response.status_code==200 and response.json()['matched']==matched,response.text
                checks['all_context_direction_and_exclusions_simulated']=True
                # Local text classifier evaluated on independent synthetic source groups.
                examples=[]
                corpus={('train','sensitive'):['Optical turbine sensor calibration engineering prototype','Cryogenic optical sensor diagnostic engineering chamber'],('train','public'):['Garden soil watering community vegetable planting','Community garden compost vegetables seedling sunlight'],('test','sensitive'):['Optical engineering sensor chamber prototype assembly'],('test','public'):['Community garden soil sunlight planting duties']}
                for (split,label),texts in corpus.items():
                    for i,text in enumerate(texts):examples.append({'id':split+label+str(i),'group':split+label+str(i),'split':split,'label':label,'text':text})
                evaluated=client.post('/api/ml/evaluate',headers=headers,data={'threshold':.7},files={'file':('synthetic.jsonl','\n'.join(json.dumps(v) for v in examples).encode())})
                assert evaluated.status_code==200,evaluated.text
                assert evaluated.json()['mode']=='evaluation_only' and not evaluated.json()['persisted']
                assert 'Cryogenic' not in evaluated.text
                checks['ml_local_evaluation_without_model_deployment']=True
                assert client.get('/api/audit/verify',headers=headers).json()['valid']
                checks['audit_verified']=True
        finally:app.state.engine.dispose()
    EVIDENCE.mkdir(parents=True,exist_ok=True)
    (EVIDENCE/'INTEGRATION.json').write_text(json.dumps({'synthetic_only':True,'checks':checks,'passed':all(checks.values()),'ml_accuracy_claim':False},indent=2),encoding='utf-8')
    print(json.dumps(checks))
if __name__=='__main__':run()
