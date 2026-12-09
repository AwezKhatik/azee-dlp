export type ClassificationTab = "overview" | "rules" | "edm" | "idm" | "ocr" | "ml" | "testing" | "labels" | "sensitive" | "protected" | "settings";
export const classificationTabs: { id: ClassificationTab; label: string }[] = [
  { id: "sensitive", label: "Classifications" },
  { id: "protected", label: "Data Library" },
  { id: "testing", label: "Test & Validate" },
  { id: "settings", label: "Settings" },
];
type Capability = { id: string; group: string; name: string; status: "Implemented" | "Partial" | "Evaluation only" | "Not implemented"; summary: string; detail: string; tab?: ClassificationTab };
export const classificationCapabilities: Capability[] = [
  { id: "rules", group: "Content-based inspection", name: "Regex, dictionaries, context & validators", status: "Implemented", summary: "Shared patterns, terms and qualifying checks.", detail: "RE2 custom expressions, dictionaries, proximity/direction/exclusions, minimum matches and Luhn/SSN/IPv4 validators. Format and checksum matches do not prove genuine identifiers. Linked rule edits retain existing versioned policy behavior.", tab: "rules" },
  { id: "edm", group: "Content-based inspection", name: "Structured exact data matching (EDM)", status: "Partial", summary: "Implemented centrally; no offline endpoint index.", detail: "CSV datasets use keyed HMAC hashes and record-aware field combinations. Server evaluation is implemented. Private matching indexes are not synchronized to endpoints for offline matching.", tab: "edm" },
  { id: "idm", group: "Content-based inspection", name: "Document fingerprints / partial matching", status: "Partial", summary: "Extracted-text passages and complete-file fingerprints.", detail: "Keyed Winnowing fingerprints detect copied text passages; SHA-256 detects exact files. Boilerplate exclusions and retention controls remain available. No semantic paraphrase or general CAD geometry recognition.", tab: "idm" },
  { id: "ml", group: "Content-based inspection", name: "Statistical & semantic ML classifiers", status: "Evaluation only", summary: "A local classifier experiment; no enforcement model.", detail: "The existing Naive Bayes evaluation compares labeled holdout samples with selected detectors. No production NLP/NER/semantic model is deployed or used to allow/block data.", tab: "ml" },
  { id: "ocr", group: "Content-based inspection", name: "Optical character recognition (OCR)", status: "Partial", summary: "Supported images and document contents; bounded coverage.", detail: "EasyOCR and native extraction cover supported images, TIFF/GIF frames, PDF pages and accessible DOCX/PPTX parts. Resource limits, extraction failures and incomplete coverage remain explicit. Endpoint runtime deployment and physical endpoint tests are separate from server configuration.", tab: "ocr" },
  { id: "streams", group: "Content-based inspection", name: "Process memory & arbitrary I/O streams", status: "Partial", summary: "Explicit supplied-text buffer adapter; no system-wide interception.", detail: "The agent inspect-buffer command accepts bounded, explicitly authorized UTF-8 stdin and returns the existing engine's decision. Integrating callers must enforce it. No arbitrary process-memory capture, native I/O hook or universal transfer prevention is implemented.", tab: "testing" },
  { id: "filetype", group: "Context & file attributes", name: "True file-type identification", status: "Partial", summary: "Content-first routing with filetype.py and bounded Office validation.", detail: "Supported renamed PDF, images, DOCX/PPTX and UTF-8 text route by content. Unsupported binaries/archives remain unscannable. This is not CAD geometry recognition or support for every file type.", tab: "ocr" },
  { id: "lineage", group: "Context & file attributes", name: "Source & lineage tracking", status: "Partial", summary: "Parent content hashes for explicit tag inheritance and supported managed copies.", detail: "Content-bound tags record parent SHA-256 values during explicit inheritance and managed copies when tagging is enabled and the destination is authorized. This is local provenance, not authenticated SharePoint/Git/CRM lineage or tracking arbitrary archiving/printing transformations.", tab: "labels" },
  { id: "application", group: "Context & file attributes", name: "Application & process context", status: "Partial", summary: "Policy context fields; limited originating-process attribution.", detail: "Policies accept application metadata, but ordinary watcher events identify the Azee agent. Active-window, clipboard-origin and reliable original-application attribution are not implemented. Policy scope and enforcement stay in Policies." },
  { id: "filesystemlabels", group: "Persistent labels & tagging", name: "NTFS ADS / extended-attribute labels", status: "Partial", summary: "Opt-in content-bound endpoint tags for authorized files.", detail: "The agent stores encrypted local claims bound to file SHA-256 using NTFS ADS or supported user xattrs. Changed content invalidates the tag. Tags do not bypass content inspection and are not authenticated enterprise sensitivity labels.", tab: "labels" },
  { id: "embeddedlabels", group: "Persistent labels & tagging", name: "Embedded enterprise sensitivity labels", status: "Partial", summary: "Bounded Office/PDF label claims with administrator mappings.", detail: "Reads standard MSIP custom-property claims and configured literal property mappings. A local catalog maps them to classifications; policy label conditions can add restrictions. No Microsoft authenticity verification, protected-file decryption, proprietary SDK or universal Titus/Boldon James format support.", tab: "labels" },
  { id: "manualtags", group: "Persistent labels & tagging", name: "Manual tagging & label inheritance", status: "Partial", summary: "Explicit endpoint tagging, prompts and inheritance commands.", detail: "Authorized files can be labeled through the agent CLI, including explicit prompts and highest-level inheritance across selected files. There is no system-wide save dialog hook or automatic inheritance across arbitrary applications.", tab: "labels" },
];

export function resolveClassificationTab(page: string): ClassificationTab | null {
  const aliases: Record<string, ClassificationTab> = { Classification: "sensitive", "Protected Documents": "protected", "EDM Datasets": "protected", "Regex Dictionaries": "protected", "ML Evaluation": "settings", "Detection Testing": "testing" };
  return aliases[page] ?? null;
}

export function classificationSection(destination: ClassificationTab): ClassificationTab {
  if (destination === 'rules') return 'sensitive';
  if (destination === 'edm' || destination === 'idm' || destination === 'labels') return 'protected';
  if (destination === 'ocr' || destination === 'ml') return 'settings';
  return destination;
}

export function classificationState(status: string) {
  return ({Implemented: 'Operational', Partial: 'Partially Supported', 'Evaluation only': 'Experimental', 'Not implemented': 'Unavailable'} as Record<string,string>)[status] || 'Error';
}
