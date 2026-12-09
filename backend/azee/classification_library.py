"""Curated opt-in RE2 rule starters; never automatically enable a policy.

Formats identify candidates, not genuine identities, accounts, secrets or PHI.
Category keywords are suggestions, separate from per-definition context checks.
"""
from copy import deepcopy


def definition(identifier, name, pattern, description, validator="none", context=()):
    return dict(id=identifier, name=name, description=description, pattern=pattern,
                validator=validator, context_keywords=list(context), context_distance=100, context_match="any", context_direction="both", context_excluded_keywords=[], min_matches=1)


def category(identifier, name, description, keywords, definitions):
    return dict(id=identifier, name=name, description=description, keywords=keywords, definitions=definitions)


_LIBRARY = {"version": 2, "categories": [
    category("pii", "Personal information (PII)", "Personal identifier candidates; review context and local requirements.",
             ["SSN", "Social Security", "Date of Birth", "DOB", "Passport Number", "Driver License", "Personal Information", "Employee Personal Data"], [
        definition("us_ssn", "US Social Security Number", r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b", "Formatted SSN with basic invalid-range exclusions; issuance is not verified.", "ssn"),
        definition("us_phone", "US phone number", r"(?:\+1[-. ]?|\b(?:1[-. ]?)?)\(?[2-9][0-9]{2}\)?[-. ]?[2-9][0-9]{2}[-. ]?[0-9]{4}\b", "US phone format candidate; ownership and assignment are not verified."),
        definition("email", "Email address", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "Email-like format; mailbox existence is not verified."),
        definition("us_zip", "US ZIP code", r"\b[0-9]{5}(?:-[0-9]{4})?\b", "ZIP format candidate requiring address context; postal assignment is not verified.", context=["ZIP", "ZIP code", "Postal code", "Address"]),
        definition("date_of_birth", "Date of birth candidate", r"\b(?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12][0-9]|3[01])[-/](?:19|20)[0-9]{2}\b", "US month/day/year format with birth context; calendar validity is not verified.", context=["Date of Birth", "DOB", "Birthdate"]),
        definition("ipv4", "IPv4 address", r"\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b", "IPv4 syntax and octet ranges; an address alone is not necessarily personal data.", "ipv4"),
    ]),
    category("financial", "Financial and banking information", "Financial format candidates; checksums apply only where explicitly stated.",
             ["Bank Account", "Routing Number", "Credit Card", "Cardholder", "CVV", "IBAN", "SWIFT", "Payment Details", "Wire Transfer", "Account Statement"], [
        definition("payment_card", "Payment card candidate", r"\b[0-9](?:[ -]?[0-9]){12,18}\b", "13–19 digit candidate with Luhn validation; not proof of a real card.", "luhn"),
        definition("us_routing", "US routing number candidate", r"\b[0-9]{9}\b", "Nine-digit candidate requiring routing context; ABA checksum and assignment are not checked.", context=["Routing Number", "Routing", "ABA"]),
        definition("us_bank_account", "US bank account candidate", r"\b[0-9]{6,17}\b", "Broad numeric candidate requiring account context; no bank-specific validation.", context=["Bank Account", "Account number", "Account Statement"]),
        definition("iban", "IBAN candidate", r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b", "IBAN-like format; country lengths and mod-97 checksum are not checked."),
        definition("swift_bic", "SWIFT/BIC candidate", r"\b[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b", "BIC-like format requiring SWIFT/BIC context; registered institution is not verified.", context=["SWIFT", "BIC"]),
        definition("invoice", "Invoice number", r"\bINV[-_ ]?[0-9]{4,12}\b", "INV-prefixed reference; document authenticity is not verified."),
        definition("transaction", "Transaction reference", r"\b(?:TXN|TRX)[-_ ]?[A-Z0-9]{6,20}\b", "TXN/TRX-prefixed reference; transaction existence is not verified."),
    ]),
    category("healthcare", "Healthcare and HIPAA context", "Healthcare signals require review; these rules do not establish PHI or HIPAA compliance.",
             ["Patient", "Diagnosis", "Prescription", "Medical History", "Treatment", "PHI", "Discharge Summary", "Health Insurance", "Laboratory Result", "Medical Record"], [
        definition("npi", "NPI candidate", r"\b[12][0-9]{9}\b", "NPI-like format with healthcare context; checksum and registry are not checked.", context=["Patient", "Diagnosis", "Prescription", "Medical Record", "NPI", "Provider"]),
        definition("medical_record", "Medical record ID (labeled)", r"\b(?:MRN|Medical Record Number)[:# ]{1,4}[A-Z0-9-]{5,20}\b", "Labeled record identifier; not proof of an actual medical record."),
        definition("patient_id", "Patient ID (labeled)", r"\b(?:Patient ID|Patient Number)[:# ]{1,4}[A-Z0-9-]{5,20}\b", "Labeled patient identifier; not proof of PHI."),
        definition("icd10", "ICD-10-CM code candidate", r"\b[A-TV-Z][0-9][0-9AB](?:\.[A-Z0-9]{1,4})?\b", "Code-like format with healthcare context; current code-set membership is not checked.", context=["Patient", "Diagnosis", "ICD", "Treatment", "Medical Record"]),
        definition("dea", "DEA registration candidate", r"\b[A-Z]{2}[0-9]{7}\b", "DEA-like format with healthcare context; checksum and registration are not checked.", context=["Prescription", "DEA", "Provider", "Patient"]),
    ]),
    category("corporate", "Corporate confidential and HR information", "Labels and HR terms are classification signals, not proof of confidentiality.",
             ["Confidential", "Restricted", "Internal use only", "Proprietary", "Trade secret", "Salary", "Payroll", "Performance review", "NDA"], [
        definition("confidential", "Confidential labels", r"\b(?:confidential|strictly confidential|restricted)\b", "Explicit confidentiality labels; context may be public or quoted."),
        definition("internal", "Internal use only", r"\binternal[\s-]+use[\s-]+only\b", "Internal-use marking."),
        definition("proprietary", "Proprietary information", r"\b(?:proprietary|trade secret|company confidential)\b", "Proprietary markings; legal status is not verified."),
        definition("employee_id", "Employee ID", r"\bEMP[-_ ]?[0-9]{4,10}\b", "EMP-prefixed identifier candidate."),
        definition("salary", "Salary information", r"\b(?:salary|compensation|payroll|bonus)\b", "Compensation terms; does not establish an actual salary record."),
        definition("performance", "Performance review", r"\b(?:performance review|performance appraisal|disciplinary action)\b", "HR review terminology."),
        definition("legal", "Legal privilege", r"\b(?:attorney[ -]client privileged|privileged and confidential)\b", "Privilege labels; legal privilege is not determined."),
        definition("nda", "NDA references", r"\b(?:NDA|non[ -]disclosure agreement)\b", "NDA terminology; enforceability is not determined."),
    ]),
    category("security", "Cybersecurity and credentials", "Candidate secrets and security identifiers; no live credential verification is performed.",
             ["Password", "API key", "Client secret", "Private key", "Access token", "Credentials", "CVE"], [
        definition("aws", "AWS access key ID candidate", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "AWS-like identifier; no provider verification."),
        definition("private_key", "Private key header", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private-key marker; key completeness is not checked."),
        definition("github", "GitHub token candidate", r"\bgh[pousr]_[A-Za-z0-9_]{20,255}\b", "Legacy token-style candidate; not exhaustive and not checked for validity."),
        definition("jwt", "JWT candidate", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "Three-part token candidate; signatures and claims are not checked."),
        definition("password", "Password assignment", r"\b(?:password|passwd|pwd)\s*[:=]\s*\S+", "Assignment-like text; examples and placeholders can match."),
        definition("api_key", "API key assignment", r"\b(?:api[_ -]?key|client[_ -]?secret)\s*[:=]\s*\S+", "Assignment-like text; live secret status is unknown."),
        definition("mac", "MAC address", r"\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b", "MAC format; not inherently a secret."),
        definition("cve", "CVE identifier", r"\bCVE-[0-9]{4}-[0-9]{4,}\b", "CVE-shaped reference; registry existence is not checked and this is not a secret."),
    ]),
    category("india", "India-specific personal and financial data", "Indian identifier format candidates; no government or bank lookup is performed.",
             ["Aadhaar", "PAN", "IFSC", "Mobile number", "GSTIN", "UPI", "Bank Account"], [
        definition("aadhaar", "Aadhaar format candidate", r"\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b", "Aadhaar-like format; Verhoeff checksum and issuance are not checked."),
        definition("pan", "PAN candidate", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "PAN-like format; holder type and issuance are not verified."),
        definition("ifsc", "IFSC candidate", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", "IFSC-like format; bank and branch are not verified."),
        definition("india_mobile", "Indian mobile number", r"(?:\+91[- ]?|\b)[6-9][0-9]{9}\b", "Mobile format candidate; assignment and ownership are not verified."),
        definition("gstin", "GSTIN candidate", r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][A-Z0-9]Z[A-Z0-9]\b", "GSTIN-like format; state range, checksum and registration are not checked."),
        definition("upi", "UPI ID candidate", r"\b[A-Za-z0-9._-]+@[A-Za-z][A-Za-z0-9.-]{2,}\b", "UPI-like handle; can overlap email and is not verified with a payment provider."),
    ]),
]}


# Catalog additions preserve original definitions and their stable identifiers.
_existing = {d["id"]: d for c in _LIBRARY["categories"] for d in c["definitions"]}
_groups = {c["id"]: c for c in _LIBRARY["categories"]}
_groups["pci"] = category("pci", "PCI DSS — payment information", "Payment format candidates; these rules do not establish PCI DSS compliance.", ["Credit Card", "Cardholder", "CVV", "CVC", "Expiration", "Payment Details"], [])
_groups["infrastructure"] = category("infrastructure", "Infrastructure and operational information", "Operational identifiers and location formats; not inherently confidential or verified.", ["Internal", "Hostname", "IP address", "Network", "Coordinates", "VIN", "CVE"], [])
for _identifier, _destination in (("ipv4", "infrastructure"), ("mac", "infrastructure"), ("cve", "infrastructure"), ("payment_card", "pci")):
    for _group in _groups.values():
        _group["definitions"] = [d for d in _group["definitions"] if d["id"] != _identifier]
    _groups[_destination]["definitions"].append(_existing[_identifier])
_existing['us_ssn']["catalog_id"] = 'US-001'
_item = definition('us_002', 'SSN, no separators', '\\b\\d{9}\\b', 'Unseparated SSN candidate requiring SSN context, with basic invalid-range exclusions; issuance is not verified.', validator='ssn', context=['SSN', 'Social Security'])
_item["catalog_id"] = 'US-002'
_groups['pii']["definitions"].append(_item)
_item = definition('us_003', 'ITIN candidate', '\\b9\\d{2}[- ]?(?:[5-9]\\d)[- ]?\\d{4}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'US-003'
_groups['pii']["definitions"].append(_item)
_item = definition('us_004', 'EIN', '\\b\\d{2}-\\d{7}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'US-004'
_groups['pii']["definitions"].append(_item)
_existing['us_phone']["catalog_id"] = 'US-005'
_existing['email']["catalog_id"] = 'US-006'
_existing['us_zip']["catalog_id"] = 'US-007'
_existing['date_of_birth']["catalog_id"] = 'US-008'
_item = definition('us_009', 'Passport, labeled', '\\b(?:US Passport|Passport Number|Passport No\\.?)\\s*[:#-]?\\s*[A-Z0-9]{6,9}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'US-009'
_groups['pii']["definitions"].append(_item)
_item = definition('us_010', 'Driver license, labeled', "\\b(?:Driver'?s? License|DL Number)\\s*[:#-]?\\s*[A-Z0-9-]{5,15}\\b", 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'US-010'
_groups['pii']["definitions"].append(_item)
_item = definition('pci_001', 'Visa', '\\b4\\d{12}(?:\\d{3})?(?:\\d{3})?\\b', 'Contiguous issuer-prefix candidate with Luhn validation; not proof of a real or active card.', validator='luhn', context=[])
_item["catalog_id"] = 'PCI-001'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_002', 'Mastercard 51–55', '\\b5[1-5]\\d{14}\\b', 'Contiguous issuer-prefix candidate with Luhn validation; not proof of a real or active card.', validator='luhn', context=[])
_item["catalog_id"] = 'PCI-002'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_003', 'Mastercard 2221–2720', '\\b(?:222[1-9]|22[3-9]\\d|2[3-6]\\d{2}|27[01]\\d|2720)\\d{12}\\b', 'Contiguous issuer-prefix candidate with Luhn validation; not proof of a real or active card.', validator='luhn', context=[])
_item["catalog_id"] = 'PCI-003'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_004', 'American Express', '\\b3[47]\\d{13}\\b', 'Contiguous issuer-prefix candidate with Luhn validation; not proof of a real or active card.', validator='luhn', context=[])
_item["catalog_id"] = 'PCI-004'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_005', 'Discover, common prefixes', '\\b(?:6011|65\\d{2})\\d{12}\\b', 'Contiguous issuer-prefix candidate with Luhn validation; not proof of a real or active card.', validator='luhn', context=[])
_item["catalog_id"] = 'PCI-005'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_006', 'Expiration date', '\\b(?:0[1-9]|1[0-2])/(?:\\d{2}|\\d{4})\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'PCI-006'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_007', 'CVV/CVC labeled', '\\b(?:CVV|CVC|CID)\\s*[:#=-]?\\s*\\d{3,4}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'PCI-007'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_008', 'Track 1 candidate', '%B\\d{13,19}\\^[^^?]{1,52}\\^[0-9]{4}[0-9A-Za-z]*\\?', 'Format-only magnetic-track candidate; embedded PAN checksum is NOT validated; not proof of real track data.', validator='none', context=[])
_item["catalog_id"] = 'PCI-008'
_groups['pci']["definitions"].append(_item)
_item = definition('pci_009', 'Track 2 candidate', ';\\d{13,19}=[0-9]{4}[0-9]*\\?', 'Format-only magnetic-track candidate; embedded PAN checksum is NOT validated; not proof of real track data.', validator='none', context=[])
_item["catalog_id"] = 'PCI-009'
_groups['pci']["definitions"].append(_item)
_existing['npi']["catalog_id"] = 'HIPAA-001'
_item = definition('hipaa_002', 'Medicare MBI candidate', '\\b[1-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9]\\d[AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9]\\d[AC-HJ-NP-RT-Y]{2}\\d{2}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Healthcare signals do not establish PHI or HIPAA compliance.', validator='none', context=['Medicare', 'MBI', 'Patient', 'Health Insurance'])
_item["catalog_id"] = 'HIPAA-002'
_groups['healthcare']["definitions"].append(_item)
_item = definition('hipaa_003', 'Medical record number', '\\b(?:MRN|Medical Record Number)\\s*[:#=-]?\\s*[A-Z0-9-]{5,20}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Healthcare signals do not establish PHI or HIPAA compliance.', validator='none', context=[])
_item["catalog_id"] = 'HIPAA-003'
_groups['healthcare']["definitions"].append(_item)
_item = definition('hipaa_004', 'Patient ID', '\\b(?:Patient ID|Patient Number)\\s*[:#=-]?\\s*[A-Z0-9-]{5,20}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Healthcare signals do not establish PHI or HIPAA compliance.', validator='none', context=[])
_item["catalog_id"] = 'HIPAA-004'
_groups['healthcare']["definitions"].append(_item)
_item = definition('hipaa_005', 'Insurance member ID', '\\b(?:Member ID|Subscriber ID)\\s*[:#=-]?\\s*[A-Z0-9-]{6,20}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Healthcare signals do not establish PHI or HIPAA compliance.', validator='none', context=[])
_item["catalog_id"] = 'HIPAA-005'
_groups['healthcare']["definitions"].append(_item)
_existing['icd10']["catalog_id"] = 'HIPAA-006'
_existing['dea']["catalog_id"] = 'HIPAA-007'
_item = definition('hipaa_008', 'Lab results', '\\b(?:Hemoglobin|Glucose|HbA1c|Creatinine)\\s*[:=]\\s*\\d+(?:\\.\\d+)?\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Healthcare signals do not establish PHI or HIPAA compliance.', validator='none', context=[])
_item["catalog_id"] = 'HIPAA-008'
_groups['healthcare']["definitions"].append(_item)
_existing['us_routing']["catalog_id"] = 'FIN-001'
_item = definition('fin_002', 'Labeled bank account', '\\b(?:Account Number|Acct No\\.?)\\s*[:#=-]?\\s*\\d{6,17}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'FIN-002'
_groups['financial']["definitions"].append(_item)
_existing['swift_bic']["catalog_id"] = 'FIN-003'
_existing['iban']["catalog_id"] = 'FIN-004'
_item = definition('fin_005', 'Wire reference', '\\b(?:Wire Reference|Transfer Reference)\\s*[:#=-]?\\s*[A-Z0-9-]{6,25}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'FIN-005'
_groups['financial']["definitions"].append(_item)
_item = definition('fin_006', 'CUSIP candidate', '\\b[0-9A-Z*@#]{9}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=['CUSIP', 'Security identifier'])
_item["catalog_id"] = 'FIN-006'
_groups['financial']["definitions"].append(_item)
_item = definition('fin_007', 'ISIN candidate', '\\b[A-Z]{2}[A-Z0-9]{9}\\d\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=['ISIN', 'Security identifier'])
_item["catalog_id"] = 'FIN-007'
_groups['financial']["definitions"].append(_item)
_item = definition('fin_008', 'Loan number', '\\b(?:Loan Number|Loan ID)\\s*[:#=-]?\\s*[A-Z0-9-]{6,20}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'FIN-008'
_groups['financial']["definitions"].append(_item)
_existing['aws']["catalog_id"] = 'SEC-001'
_existing['github']["catalog_id"] = 'SEC-002'
_item = definition('sec_003', 'GitLab token', '\\bglpat-[A-Za-z0-9_-]{20,255}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-003'
_groups['security']["definitions"].append(_item)
_item = definition('sec_004', 'Slack token', '\\bxox[baprs]-[A-Za-z0-9-]{10,255}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-004'
_groups['security']["definitions"].append(_item)
_item = definition('sec_005', 'Stripe secret', '\\bsk_(?:live|test)_[A-Za-z0-9]{16,255}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-005'
_groups['security']["definitions"].append(_item)
_item = definition('sec_006', 'Private key header', '-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-006'
_groups['security']["definitions"].append(_item)
_item = definition('sec_007', 'Bearer token', '\\bBearer\\s+[A-Za-z0-9._~+/-]{16,255}={0,2}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-007'
_groups['security']["definitions"].append(_item)
_existing['jwt']["catalog_id"] = 'SEC-008'
_item = definition('sec_009', 'Password assignment', '\\b(?:password|passwd|pwd)\\s*[:=]\\s*["\']?[^\\s"\',;]{6,255}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-009'
_groups['security']["definitions"].append(_item)
_item = definition('sec_010', 'API key assignment', '\\b(?:api[_-]?key|client[_-]?secret)\\s*[:=]\\s*["\']?[A-Za-z0-9_./+=-]{12,255}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-010'
_groups['security']["definitions"].append(_item)
_item = definition('sec_011', 'Azure SAS signature', '[?&]sig=[A-Za-z0-9%+/_=-]{16,255}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-011'
_groups['security']["definitions"].append(_item)
_item = definition('sec_012', 'Database URL', '\\b(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql)://[^\\s"\'<>]{8,255}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-012'
_groups['security']["definitions"].append(_item)
_item = definition('sec_013', 'Google API key', '\\bAIza[0-9A-Za-z_-]{35}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-013'
_groups['security']["definitions"].append(_item)
_item = definition('sec_014', 'Kubernetes secret field', '\\b(?:client-key-data|token)\\s*:\\s*[A-Za-z0-9+/=]{20,255}', 'Format candidate only; authenticity, assignment and registry membership are not verified. Live credential status is not checked; examples can match.', validator='none', context=[])
_item["catalog_id"] = 'SEC-014'
_groups['security']["definitions"].append(_item)
_item = definition('corp_001', 'Confidential marking', '\\b(?:strictly confidential|company confidential|confidential)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-001'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_002', 'Restricted marking', '\\b(?:restricted|highly restricted|internal use only)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-002'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_003', 'Attorney-client privilege', '\\battorney[- ]client privileged\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-003'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_004', 'Attorney work product', '\\battorney work product\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-004'
_groups['corporate']["definitions"].append(_item)
_existing['employee_id']["catalog_id"] = 'CORP-005'
_item = definition('corp_006', 'Payroll ID', '\\b(?:Payroll ID|Employee Payroll Number)\\s*[:#=-]?\\s*[A-Z0-9-]{4,15}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-006'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_007', 'W-2', '\\b(?:Form W-2|Wage and Tax Statement)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-007'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_008', 'W-9', '\\b(?:Form W-9|Request for Taxpayer Identification Number)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-008'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_009', '1099 forms', '\\b(?:Form )?1099-(?:NEC|MISC|INT|DIV|B|R)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-009'
_groups['corporate']["definitions"].append(_item)
_item = definition('corp_010', 'M&A reference', '\\b(?:merger agreement|acquisition agreement|non-public acquisition)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'CORP-010'
_groups['corporate']["definitions"].append(_item)
_existing['ipv4']["catalog_id"] = 'INF-001'
_existing['mac']["catalog_id"] = 'INF-002'
_existing['cve']["catalog_id"] = 'INF-003'
_item = definition('inf_004', 'AWS ARN', '\\barn:aws(?:-[a-z]+)?:[a-z0-9-]+:[a-z0-9-]*:[0-9]{0,12}:[^\\s"\'<>]+', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'INF-004'
_groups['infrastructure']["definitions"].append(_item)
_item = definition('inf_005', 'Internal hostname', '\\b[a-z0-9][a-z0-9-]*(?:\\.[a-z0-9-]+)*\\.(?:internal|corp|local)\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'INF-005'
_groups['infrastructure']["definitions"].append(_item)
_item = definition('inf_006', 'GPS coordinates candidate', '-?\\d{1,2}\\.\\d{4,},\\s*-?\\d{1,3}\\.\\d{4,}', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'INF-006'
_groups['infrastructure']["definitions"].append(_item)
_item = definition('inf_007', 'VIN candidate', '\\b[A-HJ-NPR-Z0-9]{17}\\b', 'Format candidate only; authenticity, assignment and registry membership are not verified.', validator='none', context=[])
_item["catalog_id"] = 'INF-007'
_groups['infrastructure']["definitions"].append(_item)
_existing['aadhaar']["catalog_id"] = 'IND-001'
_existing['pan']["catalog_id"] = 'IND-002'
_existing['ifsc']["catalog_id"] = 'IND-003'
_existing['india_mobile']["catalog_id"] = 'IND-004'
_existing['gstin']["catalog_id"] = 'IND-005'
_existing['upi']["catalog_id"] = 'IND-006'
_LIBRARY["categories"] = [_groups[key] for key in ("pii", "pci", "healthcare", "financial", "security", "corporate", "infrastructure", "india")]
del _existing, _groups, _item, _group, _identifier, _destination


def classification_library():
    """Return independent public rule data; callers cannot mutate the catalog."""
    return deepcopy(_LIBRARY) | {"library_revision": 0}


def managed_library(db):
    """Merge deployment-specific overrides without changing the shipped catalog."""
    from .db import Config, Policy
    from sqlalchemy import select
    result = classification_library()
    row = db.get(Config, "classification_library")
    state = row.body if row else {}
    result["library_revision"] = state.get("revision", 0)
    for identifier, group in state.get('custom_categories', {}).items():
        result['categories'].append(dict(group, id=identifier, definitions=[], is_custom=True))
    counts = {}
    for policy in db.scalars(select(Policy)):
        for identifier in {p.get("source_definition_id") for p in policy.body.get("custom_patterns", [])}:
            counts[identifier] = counts.get(identifier, 0) + 1
    for group in result["categories"]:
        group.setdefault('is_custom', False)
        group.setdefault('enabled', True)
        if group["id"] in state.get("categories", {}):
            group.update(state['categories'][group['id']])
        for identifier, item in state.get('custom_definitions', {}).items():
            if item['category_id'] == group['id']:
                group['definitions'].append(dict(item, id=identifier, is_custom=True))
        for item in group["definitions"]:
            item.setdefault('is_custom', False)
            item.update(state.get("definitions", {}).get(item["id"], {}))
            item["source_revision"] = state.get("definition_revisions", {}).get(item["id"], 0)
            item["linked_policy_count"] = counts.get(item["id"], 0)
    return result
