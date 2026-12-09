import json
import pytest
from azee.ml_evaluation import evaluate_samples
from test_platform import system


def samples():
    data=[]
    texts={('train','sensitive'):['Optical turbine sensor calibration engineering prototype','Cryogenic optical sensor diagnostic engineering chamber'],('train','public'):['Garden soil watering community vegetable planting','Community garden compost vegetables seedling sunlight'],('test','sensitive'):['Optical engineering sensor chamber prototype assembly'],('test','public'):['Community garden soil sunlight planting duties']}
    for (split,label),values in texts.items():
        for i,text in enumerate(values):data.append({'id':split+label+str(i),'group':split+label+str(i),'split':split,'label':label,'text':text})
    return data


def encode(rows):return '\n'.join(json.dumps(r) for r in rows).encode()


def test_holdout_metrics_and_no_sample_storage_or_echo():
    result=evaluate_samples(encode(samples()),.7)
    assert result['classifier']['recall']==1 and result['classifier']['false_positive_rate']==0
    assert result['persisted'] is False and result['mode']=='evaluation_only'
    assert 'Optical' not in json.dumps(result) and 'Cryogenic' not in json.dumps(result)


def test_training_test_leakage_conflicting_labels_and_limits():
    rows=samples();rows[-1]['group']=rows[0]['group']
    with pytest.raises(ValueError,match='overlap'):evaluate_samples(encode(rows))
    rows=samples();rows[-1]['text']=rows[0]['text'];rows[-1]['label']='sensitive'
    with pytest.raises(ValueError,match='overlap'):evaluate_samples(encode(rows))
    rows=samples();rows[1]['text']=rows[0]['text'];rows[1]['label']='public'
    with pytest.raises(ValueError,match='Conflicting'):evaluate_samples(encode(rows))
    for data in (b'{}',b'bad json',b'x'*(2*1024*1024+1)):
        with pytest.raises(ValueError):evaluate_samples(data)


def test_unknown_vocabulary_abstains_and_baseline_detects_known_rules():
    rows=samples();rows[-1]['text']='Fjord zephyr quasar nebulous'
    result=evaluate_samples(encode(rows),.9)
    assert result['classifier']['uncertain']>=1
    rows=samples();rows[-2]['text']='Payment card 4111 1111 1111 1111'
    result=evaluate_samples(encode(rows),.9,['payment_card'])
    assert result['baseline']['recall']==1
    with pytest.raises(ValueError):evaluate_samples(encode(rows),.9,[])


def test_admin_only_evaluation_no_model_deployment(system):
    _,client,headers=system
    assert client.post('/api/ml/evaluate',files={'file':('test.jsonl',encode(samples()))}).status_code==401
    result=client.post('/api/ml/evaluate',headers=headers,data={'threshold':.7},files={'file':('test.jsonl',encode(samples()))})
    assert result.status_code==200,result.text
    assert result.json()['mode']=='evaluation_only'
    assert 'Optical' not in result.text
