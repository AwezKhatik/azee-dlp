import json
import pytest
from azee.idm import build_index, match_documents, normalize, IDMError, ALGORITHM
from azee.detection import evaluate, InspectionError, public_policy, prepare_policy
from azee.schemas import PolicyInput

TEXT = ("Project Falcon engineering design specifies cobalt sensors connected through redundant optical links. "
        "The prototype measures thermal drift using calibrated reference components and stores diagnostics locally. "
        "Manufacturing tolerances require independent verification before the assembly enters production. ")
KEY = b"synthetic-test-key"
ID = "4fbc891c-806f-498b-bd93-145084c935aa"


def document(text=TEXT):
    return dict(build_index(text, KEY), id=ID, name="Synthetic design", version=2, classification="Corporate")


def test_excerpt_not_diluted_and_no_raw_text_in_index():
    doc = document()
    result = match_documents("unrelated public introduction " * 100 + TEXT + " public footer" * 100, [doc], KEY)
    assert result and result[0]["matched_chars"] >= 250
    assert "Falcon" not in json.dumps(doc)
    assert len(doc["fingerprints"][0]["hash"]) == 64
    with pytest.raises(IDMError, match="key changed"):
        match_documents(TEXT, [doc], b"different-key")


def test_format_unicode_and_small_edit_retains_passage():
    doc = document()
    assert match_documents(TEXT.upper().replace(" ", "  \n"), [doc], KEY)
    assert match_documents(TEXT.replace("prototype", "modified prototype"), [doc], KEY)
    assert normalize("ＦＡＬＣＯＮ Straße")[0] == "falcon strasse"
    assert normalize("cafe\u0301")[0] == normalize("café")[0]
    assert normalize("\u1100\u1161\u11a8")[0] == normalize("각")[0]
    assert normalize("가\u11a8")[0] == normalize("각")[0]


def test_short_boilerplate_and_unrelated_rejected():
    assert not match_documents("Project Falcon engineering design specifies cobalt sensors", [document()], KEY)
    assert not match_documents("public unrelated conference agenda with standard lunch arrangements " * 20, [document()], KEY)
    with pytest.raises(IDMError):
        build_index("confidential " * 100, KEY)


def test_page_boundaries_cannot_join_fragments():
    doc = document()
    parts = [TEXT[i:i+60] for i in range(0, len(TEXT), 60)]
    assert not match_documents("\f".join(parts), [doc], KEY)


def test_registration_and_matching_budgets():
    with pytest.raises(IDMError):
        build_index("a" * 1_048_577, KEY)
    with pytest.raises(IDMError):
        normalize("a" + "\u0301" * 100)
    with pytest.raises(IDMError):
        match_documents(TEXT, [dict(document(), algorithm="future")], KEY)
    with pytest.raises(IDMError):
        match_documents(TEXT, [document()] * 101, KEY)
    def stop():
        raise InspectionError("deadline")
    with pytest.raises(InspectionError):
        match_documents(TEXT, [document()], KEY, budget=stop)


def test_policy_integration_private_index_and_provenance():
    policy = prepare_policy(PolicyInput(name="Protect design", protected_document_ids=[ID], mode="enforce", action="block").model_dump(), KEY)
    policy.update(id="policy", version=1, _protected_documents=[document()])
    result = evaluate([policy], {"text": TEXT, "filename": "copy.txt", "extraction": {"inspection_status": "inspected", "segments": [{"start": 0, "end": len(TEXT), "source": {"page": 3}, "method": "native"}]}}, KEY)
    assert result["action"] == "block"
    finding = next(f for f in result["findings"] if f["detector"] == "idm")
    assert finding["document_version"] == 2
    assert finding["locations"][0]["source"]["page"] == 3
    assert "_spans" not in finding
    assert "fingerprints" not in json.dumps(public_policy(policy).get("_protected_documents", {}))
    assert "_protected_documents" not in result["policy_snapshot"]
    policy.pop("_protected_documents")
    with pytest.raises(InspectionError):
        evaluate([policy], {"text": TEXT}, KEY)


def test_schema_rejects_invalid_ids_and_thresholds():
    with pytest.raises(ValueError):
        PolicyInput(name="Bad", protected_document_ids=["arbitrary"])
    with pytest.raises(ValueError):
        PolicyInput(name="Bad", idm_min_chars=30)


BOILERPLATE = ("This standard communication disclaimer explains routine distribution requirements for ordinary correspondence. "
               "Recipients should review the public website for office addresses opening hours and general administrative enquiries. "
               "Printed copies may become outdated and the current public edition remains available from the reception team. ")


def test_excluded_boilerplate_retains_real_passage_and_private_diagnostics():
    exclusion = document(BOILERPLATE)
    reference = document(BOILERPLATE + TEXT)
    assert match_documents(BOILERPLATE, [reference], KEY)
    assert not match_documents(BOILERPLATE, [reference], KEY, exclusions=[exclusion])
    result = match_documents(BOILERPLATE + TEXT, [reference], KEY, exclusions=[exclusion])
    assert result and result[0]["diagnostics"]["exclusion_matches"] == 1
    assert result[0]["matched_chars"] >= 200
    assert "Falcon" not in json.dumps(result)


def test_excluded_interval_never_bridges_short_fragments():
    left = "Project Falcon engineering design specifies cobalt sensors through optical links. "
    right = "Manufacturing tolerances require verification before the assembly enters production."
    value = left + BOILERPLATE + right
    assert not match_documents(value, [document(value)], KEY, 120, exclusions=[document(BOILERPLATE)])
    with pytest.raises(IDMError, match="key changed"):
        match_documents(TEXT, [document()], KEY, exclusions=[dict(document(), key_id="bad")])


@pytest.mark.parametrize("sample,expected", [
    (TEXT, True),
    (TEXT.upper().replace(" ", "\n  "), True),
    ("Public cover page\f" + TEXT, True),
    (TEXT.replace("prototype", "revised prototype"), True),
    (BOILERPLATE, False),
    ("Invitation to a public gardening workshop with refreshments provided after the presentation. " * 4, False),
    ("Project Falcon engineering design specifies cobalt sensors", False),
    ("\f".join(TEXT[i:i+65] for i in range(0, len(TEXT), 65)), False),
])
def test_representative_synthetic_accuracy_corpus(sample, expected):
    # Small deterministic lexical corpus, not a production recall estimate.
    matches = match_documents(sample, [document(BOILERPLATE + TEXT)], KEY, exclusions=[document(BOILERPLATE)])
    assert bool(matches) == expected
