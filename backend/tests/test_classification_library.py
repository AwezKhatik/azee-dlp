"""Synthetic examples; no real identities, records or credentials."""
import pytest

from azee.classification_library import classification_library
from azee.detection import evaluate
from azee.schemas import CustomPattern, PolicyInput
from test_platform import system, enroll, event


EXAMPLES = {
    "us_ssn": "123-45-6789", "us_phone": "+1 (212) 555-0123", "email": "fixture@example.test",
    "us_zip": "ZIP: 12345-6789", "date_of_birth": "DOB: 12/31/2000", "ipv4": "192.0.2.1",
    "payment_card": "4111 1111 1111 1111", "us_routing": "Routing Number: 123456789",
    "us_bank_account": "Account number: 123456789", "iban": "GB82WEST12345698765432",
    "swift_bic": "SWIFT: AAAAUS33XXX", "invoice": "INV-123456", "transaction": "TXN-ABC12345",
    "npi": "NPI: 1234567890", "medical_record": "MRN: TEST123", "patient_id": "Patient ID: TEST123",
    "icd10": "Diagnosis: A12.345", "dea": "Prescription: AB1234567",
    "confidential": "STRICTLY CONFIDENTIAL", "internal": "Internal-use-only", "proprietary": "Trade secret",
    "employee_id": "EMP-123456", "salary": "Synthetic Salary text", "performance": "Performance appraisal",
    "legal": "Attorney-client privileged", "nda": "Non-disclosure agreement",
    "aws": "AKIA" + "A" * 16, "private_key": "-----BEGIN RSA PRIVATE KEY-----",
    "github": "ghp_" + "a" * 25, "jwt": "eyJtest.abc123.fixture", "password": "password=synthetic",
    "api_key": "api_key: synthetic", "mac": "00:11:22:33:44:55", "cve": "CVE-2026-12345",
    "aadhaar": "2345 6789 0123", "pan": "ABCDE1234F", "ifsc": "ABCD0123456",
    "india_mobile": "+91 9123456789", "gstin": "12ABCDE1234F1Z5", "upi": "fixture@bank",
}


EXAMPLES.update({
    "us_002": "SSN: 123456789", "us_003": "912-50-1234", "us_004": "12-3456789",
    "us_009": "Passport Number: TEST1234", "us_010": "DL Number: TEST1234",
    "pci_001": "4111111111111111", "pci_002": "5555555555554444",
    "pci_003": "2221000000000009", "pci_004": "378282246310005", "pci_005": "6011111111111117",
    "pci_006": "12/2030", "pci_007": "CVV: 123", "pci_008": "%B4111111111111111^FIXTURE/TEST^3012100?",
    "pci_009": ";4111111111111111=3012100?", "hipaa_002": "Medicare MBI: 1EG4TE5MK73",
    "hipaa_003": "MRN = TEST123", "hipaa_004": "Patient ID = TEST123", "hipaa_005": "Member ID: TEST123",
    "hipaa_008": "Glucose: 100.5", "fin_002": "Account Number: 123456789", "fin_005": "Wire Reference: TEST123",
    "fin_006": "CUSIP: 037833100", "fin_007": "ISIN: US0378331005", "fin_008": "Loan ID: TEST123",
    "sec_003": "glpat-" + "a" * 20, "sec_004": "xoxb-" + "a" * 20,
    "sec_005": "sk_test_" + "a" * 16, "sec_006": "-----BEGIN DSA PRIVATE KEY-----",
    "sec_007": "Bearer " + "a" * 20, "sec_009": "password=synthetic",
    "sec_010": "api_key=" + "a" * 20, "sec_011": "?sig=" + "a" * 20,
    "sec_012": "postgresql://fixture:example@localhost/test", "sec_013": "AIza" + "a" * 35,
    "sec_014": "client-key-data: " + "a" * 20,
    "corp_001": "COMPANY CONFIDENTIAL", "corp_002": "HIGHLY RESTRICTED", "corp_003": "Attorney-client privileged",
    "corp_004": "Synthetic Attorney work product text", "corp_006": "Payroll ID: TEST123", "corp_007": "Synthetic Form W-2 text",
    "corp_008": "Synthetic Form W-9 text", "corp_009": "Form 1099-NEC", "corp_010": "Merger agreement",
    "inf_004": "arn:aws:s3:::fixture-bucket/test", "inf_005": "fixture.example.internal",
    "inf_006": "12.3456, -123.4567", "inf_007": "1HGCM82633A004352",
})


def definitions():
    return [d for c in classification_library()["categories"] for d in c["definitions"]]


def as_pattern(definition):
    return CustomPattern(**{k: definition[k] for k in CustomPattern.model_fields if k in definition}).model_dump()


def test_library_contract_and_copy_isolation():
    library = classification_library()
    assert library["version"] == 2
    assert [c["id"] for c in library["categories"]] == ["pii", "pci", "healthcare", "financial", "security", "corporate", "infrastructure", "india"]
    assert len(definitions()) == 88
    assert set(EXAMPLES) == {d["id"] for d in definitions()}
    assert len(EXAMPLES) == len(definitions())
    for category in library["categories"]:
        assert category["keywords"] and category["description"]
    library["categories"].clear()
    assert len(classification_library()["categories"]) == 8


@pytest.mark.parametrize("definition", definitions(), ids=lambda d: d["id"])
def test_every_rule_validates_compiles_matches_and_redacts(definition):
    policy = PolicyInput(name="Synthetic library rule", custom_patterns=[as_pattern(definition)]).model_dump()
    text = EXAMPLES[definition["id"]]
    result = evaluate([policy], {"text": text}, b"fixture")
    assert result["matched"], definition["id"]
    assert any(f["label"] == definition["name"] and f["masked"] == "[redacted]" for f in result["findings"])
    assert text not in str(result)
    assert not evaluate([policy], {"text": "ordinary public text"}, b"fixture")["matched"]


@pytest.mark.parametrize("identifier,text", [
    ("payment_card", "4111 1111 1111 1112"), ("us_ssn", "000-12-3456"),
    ("ipv4", "999.1.2.3"), ("us_routing", "123456789"), ("us_bank_account", "123456789"),
    ("date_of_birth", "DOB: 13/31/2000"), ("date_of_birth", "12/31/2000"),
    ("us_zip", "12345"), ("npi", "1234567890"), ("dea", "AB1234567"),
    ("icd10", "A12.345"), ("pan", "ABCDE123F"), ("ifsc", "ABCD1123456"),
    ("us_phone", "123456789012"), ("swift_bic", "ordinary document"),
])
def test_validation_and_context_negatives(identifier, text):
    definition = next(d for d in definitions() if d["id"] == identifier)
    policy = PolicyInput(name="Negative", custom_patterns=[as_pattern(definition)]).model_dump()
    assert not evaluate([policy], {"text": text}, b"fixture")["matched"]


@pytest.mark.parametrize("text", ["+12125550123", "12125550123", "2125550123", "(212) 555-0123", "+1 (212) 555-0123"])
def test_us_phone_country_prefix_and_parentheses(text):
    definition = next(d for d in definitions() if d["id"] == "us_phone")
    policy = PolicyInput(name="Phone", custom_patterns=[as_pattern(definition)]).model_dump()
    assert evaluate([policy], {"text": text}, b"fixture")["matched"]


def test_library_api_auth_and_opt_in_discovery(system):
    _, client, headers = system
    assert client.get("/api/classification-library").status_code == 401
    response = client.get("/api/classification-library", headers=headers)
    assert response.status_code == 200
    assert response.json()["library_revision"] == 0
    assert len(response.json()["categories"]) == len(classification_library()["categories"])
    pattern = as_pattern(next(d for d in definitions() if d["id"] == "us_bank_account"))
    policy = {"name": "Synthetic bank library", "priority": 0, "custom_patterns": [pattern]}
    simulation = client.post("/api/policies/test", headers=headers, json={"policy": policy, "text": EXAMPLES["us_bank_account"]})
    assert simulation.status_code == 200 and simulation.json()["matched"]
    assert not any(p["name"] == policy["name"] for p in client.get("/api/policies", headers=headers).json()["items"])
    assert client.post("/api/policies", headers=headers, json=policy).status_code == 201
    _, device, _ = enroll(client, headers)
    assert client.get("/api/classification-library", headers=device).status_code == 401
    for text, expected in [(EXAMPLES["us_bank_account"], True), ("123456789", False)]:
        response = client.post("/api/agent/events", headers=device, json=event(text=text, channel="discovery", file_path=f"fixture/library-{expected}.txt", enforcement="observed"))
        assert response.status_code == 200, response.text
    rows = client.get("/api/discovery", headers=headers).json()["items"]
    assert next(r for r in rows if r["path"] == "fixture/library-True.txt")["classifications"] == [pattern["name"]]
    assert next(r for r in rows if r["path"] == "fixture/library-False.txt")["classifications"] == []
    assert EXAMPLES["us_bank_account"] not in str(rows)


def test_requested_catalog_ids_complete_unique_and_safe():
    expected = {f"{prefix}-{number:03}" for prefix, count in [("US", 10), ("PCI", 9), ("HIPAA", 8), ("FIN", 8), ("SEC", 14), ("CORP", 10), ("INF", 7), ("IND", 6)] for number in range(1, count + 1)}
    ids = [d["catalog_id"] for d in definitions() if "catalog_id" in d]
    assert len(ids) == len(set(ids)) == 72
    assert set(ids) == expected
    assert len({d["id"] for d in definitions()}) == len(definitions())
    for d in definitions():
        assert len(d["pattern"]) <= 256
        assert r"\|" not in d["pattern"]


@pytest.mark.parametrize("text", ["+919123456789", "+91 9123456789", "9123456789"])
def test_india_phone_prefix(text):
    d = next(d for d in definitions() if d["id"] == "india_mobile")
    result = evaluate([PolicyInput(name="Phone", custom_patterns=[as_pattern(d)]).model_dump()], {"text": text}, b"fixture")
    assert result["matched"]
    from azee.patterns import compile_pattern
    assert compile_pattern(d["pattern"]).search(text).group() == text


@pytest.mark.parametrize("identifier,text", [
    ("india_mobile", "912345678901"), ("us_phone", "21255501234"),
    ("pci_001", "4111111111111112"), ("pci_003", "2221000000000008"),
    ("pci_006", "13/2030"), ("us_002", "SSN: 000123456"), ("us_002", "123456789"),
    ("us_003", "912-40-1234"), ("hipaa_002", "1EG4TE5MK73"), ("fin_006", "037833100"),
    ("corp_009", "Form 1099-XYZ"), ("sec_005", "sk_other_" + "a" * 20),
])
def test_expanded_catalog_negative_cases(identifier, text):
    d = next(d for d in definitions() if d["id"] == identifier)
    assert not evaluate([PolicyInput(name="Negative", custom_patterns=[as_pattern(d)]).model_dump()], {"text": text}, b"fixture")["matched"]
