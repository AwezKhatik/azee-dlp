import json
import pytest
from pydantic import ValidationError
from azee.edm import build_dataset, match_datasets, preview_csv, EDMError
from azee.schemas import PolicyInput
from azee.detection import prepare_policy, evaluate, InspectionError

KEY = b"synthetic-edm-key"
ID = "d5e65d4d-e378-4949-a34f-cb471bfb9829"
FIELDS = [{"name":"customer_name", "normalizer":"name"}, {"name":"bank_account", "normalizer":"digits"}]
CSV = b"customer_name,bank_account\nAlice Morgan,001234567\nBob Taylor,009876543\n"


def dataset(data=CSV):
    return dict(build_dataset(data, FIELDS, KEY, ID), id=ID, name="Banking", version=3)


def rule(**changes):
    return dict(dataset_id=ID, primary_field="bank_account", supporting_fields=["customer_name"], min_supporting_fields=1, proximity=100, **changes)


def matches(text, r=None, d=None):
    return match_datasets(text, [r or rule()], [d or dataset()], KEY)


def test_record_pairs_and_case_and_digits():
    assert matches("Customer: ALICE MORGAN; account: 001234567")
    assert matches("Alice Morgan — 001-234-567")
    assert matches("Alice Morgan — 001 234 567")
    assert not matches("Alice Morgan 009876543")
    assert not matches("Alice Morgan 1234567")
    assert not matches("Alice Morgan 9001234567")
    assert not matches("Alice Morgan account001234567")


def test_proximity_and_region_boundaries():
    r = rule()
    r["proximity"] = 5
    assert matches("Alice Morgan: 001234567", r)
    assert not matches("Alice Morgan ............. 001234567", r)
    assert not matches("Alice Morgan\f001234567")
    assert not matches("Alice\fMorgan 001234567")


def test_explicit_primary_only_and_shared_primary():
    r = rule()
    r.update(supporting_fields=[], min_supporting_fields=0)
    assert matches("001234567", r)
    assert not matches("001234567")
    d = dataset(b"customer_name,bank_account\nAlice Morgan,001234567\nBob Taylor,001234567\n")
    assert matches("Bob Taylor 001234567", d=d)
    assert not matches("Mallory Jones 001234567", d=d)


def test_import_privacy_and_domain_separation():
    d = dataset()
    serialized = json.dumps(d)
    for value in ("Alice", "Morgan", "001234567", "Bob", "009876543"):
        assert value not in serialized
    assert preview_csv(CSV) == {"headers":["customer_name","bank_account"], "row_count":2}
    assert build_dataset(CSV,FIELDS,KEY,"different")["records"] != d["records"]
    with pytest.raises(EDMError, match="key changed"):
        match_datasets("Alice Morgan 001234567",[rule()],[d],b"changed")


@pytest.mark.parametrize("data", [
    b"customer_name,customer_name\nAlice,Bob\n",
    b"customer_name,bank_account\nAlice Morgan,\n",
    b"customer_name,bank_account\nAlice Morgan,001\nalice morgan,001\n",
    b"customer_name,bank_account\nAlice Morgan,1e9\n",
    b"customer_name,bank_account\nAlice,001,extra\n",
    b"customer_name,bank_account\n\xff,001\n",
    b"customer_name,bank_account\n",
])
def test_invalid_import_atomic_no_values_in_errors(data):
    with pytest.raises(EDMError) as error:
        dataset(data)
    assert "Alice" not in str(error.value)


def test_import_limits_and_literal_semantics():
    with pytest.raises(EDMError):
        dataset(b"x"*(5*1024*1024+1))
    with pytest.raises(EDMError):
        dataset(b"customer_name,bank_account\n" + b"a,1\n"*10001)
    with pytest.raises(EDMError):
        dataset(b"customer_name,bank_account\n" + b"a"*257+b",001\n")
    fields = [{"name":"code","normalizer":"literal"}]
    d = dict(build_dataset(b"code\nProject-X\n",fields,KEY,ID),id=ID)
    r = dict(dataset_id=ID,primary_field="code",supporting_fields=[],min_supporting_fields=0)
    assert match_datasets("Project-X",[r],[d],KEY)
    assert not match_datasets("project-x",[r],[d],KEY)


def test_missing_index_and_schema_fail_closed():
    d = dataset()
    d["lengths"] = {}
    with pytest.raises(EDMError):
        matches("Alice Morgan 001234567",d=d)
    with pytest.raises(ValidationError):
        PolicyInput(name="EDM", edm_rules=[dict(dataset_id=ID,primary_field="bank_account")])
    with pytest.raises(ValidationError):
        PolicyInput(name="EDM", edm_rules=[dict(dataset_id="bad",primary_field="bank_account",min_supporting_fields=0)])


def test_policy_enforcement_sources_and_snapshot_privacy():
    policy = prepare_policy(PolicyInput(name="Customer EDM", mode="enforce",action="block",edm_rules=[rule()]).model_dump(), KEY)
    policy.update(id="policy",version=2,_edm_datasets=[dataset()])
    text = "Alice Morgan 001234567"
    event = {"text":text,"extraction":{"inspection_status":"inspected","segments":[{"start":0,"end":len(text),"source":{"page":2},"method":"ocr","confidence":0.95}]}}
    result = evaluate([policy],event,KEY)
    assert result["matched"] and result["action"] == "block"
    finding = next(f for f in result["findings"] if f["detector"] == "edm")
    assert finding["dataset_version"] == 3 and finding["locations"][0]["source"] == {"page":2}
    assert "_spans" not in finding and "_edm_datasets" not in result["policy_snapshot"]
    assert "001234567" not in json.dumps(result) and "Alice" not in json.dumps(result)
    assert not evaluate([policy],{"text":"Alice Morgan 009876543"},KEY)["matched"]
    policy.pop("_edm_datasets")
    with pytest.raises(InspectionError):
        evaluate([policy],{"text":text},KEY)


def test_budget_propagates_without_silent_clean():
    def budget():
        raise InspectionError("budget")
    with pytest.raises(InspectionError):
        match_datasets("Alice Morgan 001234567",[rule()],[dataset()],KEY,budget)


@pytest.mark.parametrize("fields", [None, [1], [None], [["name"]], "name"])
def test_malformed_field_objects(fields):
    with pytest.raises(EDMError):
        build_dataset(CSV,fields,KEY,ID)


def test_columns_need_distinct_occurrences():
    fields = [{"name":name,"normalizer":"name"} for name in ["primary","support1","support2"]]
    d = dict(build_dataset(b"primary,support1,support2\nshared,shared,shared\n",fields,KEY,ID),id=ID)
    r = {"dataset_id":ID,"primary_field":"primary","supporting_fields":["support1","support2"],"min_supporting_fields":2}
    assert not match_datasets("shared",[r],[d],KEY)
    assert not match_datasets("shared shared",[r],[d],KEY)
    assert match_datasets("shared shared shared",[r],[d],KEY)

def test_multiple_edm_rules_respect_policy_any_and_all():
    other_id='524075ab-d0db-45b4-b0e4-3b4db7eeb1f6'
    fields=[{'name':'code','normalizer':'literal'}]
    first=dict(build_dataset(b'code\nALPHA\n',fields,KEY,ID),id=ID,name='First',version=1)
    second=dict(build_dataset(b'code\nBRAVO\n',fields,KEY,other_id),id=other_id,name='Second',version=1)
    rules=[{'dataset_id':identifier,'primary_field':'code','supporting_fields':[],'min_supporting_fields':0} for identifier in (ID,other_id)]
    p=prepare_policy(PolicyInput(name='Both datasets',conditions={'detectors':[],'match':'all'},edm_rules=rules,mode='enforce',action='block').model_dump(),KEY)
    p['_edm_datasets']=[first,second]
    assert not evaluate([p],{'text':'ALPHA'},KEY)['matched']
    assert evaluate([p],{'text':'ALPHA BRAVO'},KEY)['matched']
    p['conditions']['match']='any'
    assert evaluate([p],{'text':'ALPHA'},KEY)['matched']
