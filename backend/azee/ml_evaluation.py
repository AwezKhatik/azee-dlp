"""Local, ephemeral binary classifier evaluation. Never part of enforcement."""
import hashlib
import json
import math
import re
import time
from collections import Counter
from fastapi import Depends, File, Form, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool
from .detection import classify, KNOWN

TOKEN=re.compile(r"[^\W\d_][\w'-]{1,40}",re.UNICODE)
LABELS={'sensitive','public'}


def evaluate_samples(data, threshold=.9, baseline_detectors=None):
    if not isinstance(data,bytes) or not data or len(data)>2*1024*1024:
        raise ValueError('Evaluation file must contain 1 byte to 2 MiB')
    if not .5<=threshold<=.999:raise ValueError('Threshold must be between 0.5 and 0.999')
    allowed=set(KNOWN if baseline_detectors is None else baseline_detectors)
    if not allowed or not allowed<=KNOWN:raise ValueError('Select known baseline detectors')
    rows=[];groups={};ids=set();content_splits={};content_labels={};total=0
    try:
        for line in data.decode('utf-8-sig').splitlines():
            if not line.strip():continue
            row=json.loads(line)
            if not isinstance(row,dict) or row.get('label') not in LABELS or row.get('split') not in {'train','test'}:
                raise ValueError('Each record needs label sensitive/public and split train/test')
            if any(not isinstance(row.get(k),str) or not row[k].strip() or len(row[k])>100 for k in ('id','group')):
                raise ValueError('Each record needs bounded id and source group')
            text=row.get('text')
            if not isinstance(text,str) or not text.strip() or len(text)>16000:raise ValueError('Each sample needs 1–16000 text characters')
            if not isinstance(row.get('filename',''),str) or len(row.get('filename',''))>500:raise ValueError('Optional filename must be bounded text')
            total+=len(text)
            if total>1000000 or len(rows)>=2000:raise ValueError('Evaluation sample budget exceeded')
            if row['id'] in ids:raise ValueError('Duplicate sample id')
            ids.add(row['id'])
            digest=hashlib.sha256(' '.join(text.casefold().split()).encode()).hexdigest()
            if digest in content_labels and content_labels[digest]!=row['label']:raise ValueError('Conflicting labels for identical text')
            content_labels[digest]=row['label']
            for mapping,key in ((groups,row['group']),(content_splits,digest)):
                if key in mapping and mapping[key]!=row['split']:raise ValueError('Training/test source or text overlap; use independent source groups')
                mapping[key]=row['split']
            rows.append(row)
    except (UnicodeError,json.JSONDecodeError,TypeError):raise ValueError('Malformed UTF-8 JSONL evaluation file') from None
    counts=Counter((r['split'],r['label']) for r in rows)
    if any(counts[('train',label)]<2 or counts[('test',label)]<1 for label in LABELS):
        raise ValueError('Need at least two training and one test sample for each class')
    started=time.perf_counter();word_counts={label:Counter() for label in LABELS}
    for row in rows:
        if row['split']=='train':word_counts[row['label']].update(TOKEN.findall(row['text'].casefold()))
    combined=word_counts['sensitive']+word_counts['public']
    vocabulary={word for word,_ in sorted(combined.items(),key=lambda item:(-item[1],item[0]))[:10000]}
    if len(vocabulary)<4:raise ValueError('Training samples need more varied vocabulary')
    totals={label:sum(n for word,n in word_counts[label].items() if word in vocabulary) for label in LABELS}
    confusion={label:{prediction:0 for prediction in ('sensitive','public','uncertain')} for label in LABELS}
    baseline={label:{prediction:0 for prediction in ('sensitive','public','uncertain')} for label in LABELS}
    train_count=sum(counts[('train',label)] for label in LABELS)
    for row in rows:
        if row['split']!='test':continue
        words=Counter(word for word in TOKEN.findall(row['text'].casefold()) if word in vocabulary)
        scores={label:math.log(counts[('train',label)]/train_count)+sum(n*math.log((word_counts[label][word]+1)/(totals[label]+len(vocabulary))) for word,n in words.items()) for label in LABELS}
        delta=max(-700,min(700,scores['public']-scores['sensitive']))
        probability=1/(1+math.exp(delta))
        prediction='uncertain' if not words else 'sensitive' if probability>=threshold else 'public' if probability<=1-threshold else 'uncertain'
        confusion[row['label']][prediction]+=1
        detected=any(f['detector'] in allowed for f in classify(row['text'],row.get('filename','')))
        baseline[row['label']]['sensitive' if detected else 'public']+=1
    def metrics(matrix):
        tp=matrix['sensitive']['sensitive'];fp=matrix['public']['sensitive']
        positive=sum(matrix['sensitive'].values());negative=sum(matrix['public'].values())
        uncertain=sum(matrix[label]['uncertain'] for label in LABELS)
        return {'precision':tp/(tp+fp) if tp+fp else 0,'recall':tp/positive,'false_positive_rate':fp/negative,'coverage':1-uncertain/(positive+negative),'uncertain':uncertain,'confusion':matrix}
    model=metrics(confusion);reference=metrics(baseline)
    return {'mode':'evaluation_only','model':'local-multinomial-naive-bayes-v1','persisted':False,'threshold':threshold,'counts':{'train':{label:counts[('train',label)] for label in sorted(LABELS)},'test':{label:counts[('test',label)] for label in sorted(LABELS)}},'vocabulary_size':len(vocabulary),'classifier':model,'baseline':reference,'baseline_detectors':sorted(allowed),'recall_difference':model['recall']-reference['recall'],'duration_ms':round((time.perf_counter()-started)*1000,2),'limitations':['Small datasets do not establish production accuracy.','Use independent document families/source groups and a separate final holdout.','No model is deployed or used for allow/block decisions.','Baseline compares selected built-in detectors; custom policies/EDM/IDM are not included.']}


def register(app,transaction,security,admin):
    @app.post('/api/ml/evaluate')
    async def evaluate(file:UploadFile=File(...),threshold:float=Form(.9,ge=.5,le=.999),baseline_detectors:str=Form(json.dumps(sorted(KNOWN))),user=Depends(admin)):
        data=await file.read(2*1024*1024+1);await file.close()
        try:
            detectors=json.loads(baseline_detectors)
            if not isinstance(detectors,list) or any(not isinstance(v,str) for v in detectors):raise ValueError('Invalid detector selection')
            result=await run_in_threadpool(evaluate_samples,data,threshold,detectors)
        except (ValueError,TypeError):raise HTTPException(422,'Invalid evaluation dataset or settings; check JSONL fields, source-group separation, sample limits and class counts') from None
        with transaction() as db:security.audit(db,user['username'],'ml.evaluated',f"train:{sum(result['counts']['train'].values())}:test:{sum(result['counts']['test'].values())}")
        return result
