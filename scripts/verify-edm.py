"""Synthetic real API/gateway/agent structured EDM verification."""
from pathlib import Path
import json
import os
import sys
import tempfile
import time
PROJECT=Path(__file__).resolve().parents[1]
EVIDENCE=PROJECT.parents[1]/'investigations/azee-dlp/structured-edm'
sys.path[:0]=[str(PROJECT/'backend'),str(PROJECT/'agent/src')]
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from azee.config import Settings
from azee.main import create_app
from azee_agent.core import Agent,AgentError,write_private

CSV=b'customer_name,bank_account,city\nAlice Morgan,001234567,Amberfield\nBob Taylor,009876543,Bluehaven\n'
SCHEMA=[{'name':'customer_name','normalizer':'name'},{'name':'bank_account','normalizer':'digits'},{'name':'city','normalizer':'name'}]

def run():
    EVIDENCE.mkdir(parents=True,exist_ok=True)
    results=[]
    with tempfile.TemporaryDirectory(prefix='azee-edm-e2e-') as temp:
        root=Path(temp)
        app=create_app(Settings(database_url='sqlite:///'+str(root/'test.db'),state_dir=str(root/'state'),secret_key='synthetic-edm-key-'*5,admin_password='synthetic-edm-password-only',frontend_dir=str(root/'missing')))
        try:
            with TestClient(app) as client:
                login=client.post('/api/auth/login',json={'username':'admin','password':'synthetic-edm-password-only'})
                assert login.status_code==200,login.text
                headers={'Authorization':'Bearer '+login.json()['access_token']}
                preview=client.post('/api/edm-datasets/preview',headers=headers,files={'file':('customers.csv',CSV)})
                assert preview.status_code==200,preview.text
                assert 'Alice' not in preview.text and '001234567' not in preview.text
                dataset=client.post('/api/edm-datasets',headers=headers,data={'name':'Synthetic customer accounts','classification':'Financial','owner':'Synthetic Finance','schema':json.dumps(SCHEMA)},files={'file':('customers.csv',CSV)})
                assert dataset.status_code==201,dataset.text
                data=dataset.json();identifier=data['id']
                rule={'dataset_id':identifier,'primary_field':'bank_account','supporting_fields':['customer_name'],'min_supporting_fields':1,'proximity':100}
                policy={'name':'Synthetic linked customer records','priority':0,'mode':'enforce','action':'block','conditions':{'detectors':[],'match':'any'},'edm_rules':[rule]}
                saved=client.post('/api/policies',headers=headers,json=policy)
                assert saved.status_code==201,saved.text
                policy_id=saved.json()['id']
                cases=[('correct','Account 001234567 belongs to Alice Morgan.',True),('cross-record','Account 009876543 belongs to Alice Morgan.',False),('primary-only','Account 001234567.',False),('case-and-format','ALICE MORGAN account 001-234-567.',True),('leading-zero','Alice Morgan account 1234567.',False),('too-distant','Alice Morgan '+'separation '*30+'001234567',False),('page-fence','Alice Morgan\fAccount 001234567',False)]
                for label,text,positive in cases:
                    start=time.perf_counter();response=client.post('/api/gateway/upload',headers=headers,files={'file':(label+'.txt',text.encode())})
                    decision=response.json();matches=[f for f in decision.get('findings',[]) if f.get('detector')=='edm']
                    assert response.status_code==(403 if positive else 200),(label,response.text)
                    assert bool(matches)==positive,(label,response.text)
                    assert 'Alice' not in json.dumps(matches) and '001234567' not in json.dumps(matches)
                    results.append({'case':label,'action':decision['action'],'matched':bool(matches),'seconds':round(time.perf_counter()-start,6),'findings':matches})
                bad=client.post('/api/edm-datasets/'+identifier+'/versions',headers=headers,data={'version':1},files={'file':('invalid.csv',b'wrong\nheader\n')})
                assert bad.status_code==422,bad.text
                assert client.get('/api/edm-datasets/'+identifier,headers=headers).json()['version']==1
                changed=CSV.replace(b'001234567',b'001234568')
                replacement=client.post('/api/edm-datasets/'+identifier+'/versions',headers=headers,data={'version':1},files={'file':('updated.csv',changed)})
                assert replacement.status_code==200,replacement.text
                current=next(p for p in client.get('/api/policies',headers=headers).json()['items'] if p['id']==policy_id)
                assert current['version']==2 and current['edm_dataset_versions'][identifier]==2
                old=client.post('/api/policies/test',headers=headers,json={'policy':current,'text':'Alice Morgan account 001234567'})
                assert old.status_code==200 and not old.json()['matched'],old.text
                new=client.post('/api/policies/test',headers=headers,json={'policy':current,'text':'Alice Morgan account 001234568'})
                assert new.status_code==200 and new.json()['matched'],new.text
                token=client.post('/api/endpoints/enrollment',headers=headers,json={}).json()['token']
                enrolled=client.post('/api/agent/enroll',json={'token':token,'name':'Synthetic EDM endpoint','platform':'Windows','username':'synthetic','capabilities':['discovery','controlled_copy']})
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
                source=monitored/'correct.txt';source.write_text('Alice Morgan account 001234568',encoding='utf-8')
                _,event=agent.event(source,'discovery','scan');decision=agent.submit(event)
                assert any(f.get('detector')=='edm' for f in decision['findings'])
                destination=monitored/'denied.txt'
                assert agent.controlled_copy(source,destination)['copied'] is False and not destination.exists()
                cross=monitored/'cross.txt';cross.write_text('Alice Morgan account 009876543',encoding='utf-8')
                allowed=monitored/'allowed.txt'
                assert agent.controlled_copy(cross,allowed)['copied'] is True and allowed.read_bytes()==cross.read_bytes()
                inventory=client.get('/api/discovery',headers=headers).json()['items'];assert inventory and inventory[0]['classifications']
                public=client.get('/api/edm-datasets/'+identifier,headers=headers).text
                assert all(s not in public for s in ['Alice Morgan','001234568','key_id','"records"','"index"'])
                distributed=client.get('/api/agent/policies',headers={'Authorization':'Bearer '+device['token']}).text
                assert '_edm_datasets' not in distributed and 'key_id' not in distributed
                assert client.get('/api/audit/verify',headers=headers).json()['valid']
        finally:app.state.engine.dispose()
    report={'synthetic_only':True,'assertions_passed':True,'cases':results,'replacement_atomicity':True,'linked_policy_versioned':True,'agent_discovery_classified':True,'agent_correct_pair_copy_blocked':True,'agent_cross_record_copy_allowed_exact_bytes':True,'limitations':['In-process test API transport and temporary database; not remote endpoint deployment.','Small synthetic dataset; not production recall or false-positive certification.']}
    (EVIDENCE/'INTEGRATION.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'assertions_passed':True,'cases':len(results),'report':str(EVIDENCE/'INTEGRATION.json')}))

if __name__=='__main__':run()
