from datetime import datetime, timezone
from typing import Literal
import regex
from pydantic import BaseModel, Field, field_validator, ConfigDict, StrictBool, model_validator
from .patterns import compile_pattern


class OCRSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool
    inspection_failure_mode: Literal["closed", "open"] = "closed"
    inspection_failure_max_risk: int = Field(25, ge=0, le=100)


class Conditions(BaseModel):
    detectors: list[str] = Field(default_factory=list, max_length=30)
    match: Literal["any", "all"] = "any"
    channels: list[str] = Field(default_factory=list, max_length=30)
    destinations: list[str] = Field(default_factory=list, max_length=100)
    excluded_destinations: list[str] = Field(default_factory=list, max_length=100)
    users: list[str] = Field(default_factory=list, max_length=100)
    excluded_users: list[str] = Field(default_factory=list, max_length=100)
    groups: list[str] = Field(default_factory=list, max_length=100)
    excluded_groups: list[str] = Field(default_factory=list, max_length=100)
    applications: list[str] = Field(default_factory=list, max_length=100)
    endpoint_ids: list[str] = Field(default_factory=list, max_length=100)
    min_size_bytes: int = Field(0, ge=0)
    classification_label_ids: list[str] = Field(default_factory=list, max_length=30)
    classification_levels: list[Literal['public', 'internal', 'confidential', 'restricted']] = Field(default_factory=list, max_length=4)

    @field_validator('classification_label_ids')
    @classmethod
    def canonical_labels(cls, values):
        from uuid import UUID
        if any(str(UUID(value)) != value for value in values) or len(values) != len(set(values)):
            raise ValueError('Classification label IDs must be unique canonical UUIDs')
        return values


class CustomPattern(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    pattern: str = Field(min_length=1, max_length=256)
    context_keywords: list[str] = Field(default_factory=list, max_length=20)
    context_distance: int = Field(100, ge=0, le=1000)
    context_match: Literal["any", "all"] = "any"
    context_direction: Literal["both", "before", "after"] = "both"
    context_excluded_keywords: list[str] = Field(default_factory=list, max_length=20)
    validator: Literal["none", "luhn", "ssn", "ipv4"] = "none"
    min_matches: int = Field(1, ge=1, le=100)
    source_definition_id: str | None = Field(None, min_length=1, max_length=80)
    source_revision: int | None = Field(None, ge=0, strict=True)

    @field_validator("context_keywords", "context_excluded_keywords")
    @classmethod
    def valid_context(cls, value):
        if any(not word.strip() or len(word) > 80 for word in value):
            raise ValueError("Context keywords must contain 1–80 nonblank characters")
        return [word.strip() for word in value]

    @field_validator("pattern")
    @classmethod
    def valid_regex(cls, value):
        compile_pattern(value)
        return value


class ClassificationDefinition(CustomPattern):
    model_config = ConfigDict(extra="forbid")
    description: str = Field("", max_length=2000)

    @field_validator("name")
    @classmethod
    def nonblank_name(cls, value):
        if not value.strip():
            raise ValueError("Name must not be blank")
        return value.strip()


class ClassificationDefinitionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, strict=True)
    definition: ClassificationDefinition


class ClassificationCategoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0, strict=True)
    keywords: list[str] = Field(max_length=100)
    name: str | None = Field(None, min_length=1, max_length=100)
    description: str | None = Field(None, max_length=2000)
    category: str | None = Field(None, min_length=1, max_length=100)
    enabled: bool | None = None

    @field_validator("keywords")
    @classmethod
    def bounded_keywords(cls, value):
        if any(not word.strip() or len(word) > 256 for word in value):
            raise ValueError("Keywords must contain 1–256 nonblank characters")
        return [word.strip() for word in value]


class ClassificationCategoryCreate(ClassificationCategoryUpdate):
    name: str = Field(min_length=1, max_length=100)
    description: str = Field('', max_length=2000)
    category: str = Field('Custom', min_length=1, max_length=100)
    enabled: bool = True

    @field_validator('name', 'category')
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError('Use a nonblank name or category')
        return value.strip()


class ClassificationDefinitionCreate(ClassificationDefinitionUpdate):
    category_id: str = Field(min_length=1, max_length=100)


class EDMRefreshSettings(BaseModel):
    enabled: bool = True
    minimum_rows: int = Field(1, ge=1, le=10000)
    max_drop_percent: int = Field(20, ge=0, le=100)
    freshness_hours: int = Field(24, ge=1, le=8760)


class EDMRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset_id: str
    primary_field: str = Field(min_length=1, max_length=80)
    supporting_fields: list[str] = Field(default_factory=list, max_length=7)
    min_supporting_fields: int = Field(1, ge=0, le=7, strict=True)
    proximity: int = Field(100, ge=0, le=1000, strict=True)

    @field_validator("dataset_id")
    @classmethod
    def canonical_dataset_id(cls, value):
        from uuid import UUID
        if str(UUID(value)) != value:
            raise ValueError("Dataset ID must be a canonical UUID")
        return value

    @model_validator(mode="after")
    def valid_fields(self):
        if (len(set(self.supporting_fields)) != len(self.supporting_fields)
                or self.primary_field in self.supporting_fields
                or self.min_supporting_fields > len(self.supporting_fields)
                or any(not name.strip() or len(name) > 80 for name in self.supporting_fields)):
            raise ValueError("Select unique supporting fields and a valid minimum")
        return self


class PolicyInput(BaseModel):
    classification_source_id: str | None = Field(None, max_length=36)
    classification_source_revision: int | None = Field(None, ge=1)
    name: str = Field(min_length=1, max_length=150)
    description: str = Field("", max_length=2000)
    enabled: bool = True
    priority: int = Field(100, ge=0, le=100000)
    mode: Literal["enforce", "audit"] = "audit"
    action: Literal["block", "warn", "audit", "allow"] = "audit"
    severity: Literal["low", "medium", "high", "critical"] = "high"
    conditions: Conditions = Field(default_factory=Conditions)
    custom_patterns: list[CustomPattern] = Field(default_factory=list, max_length=20)
    keywords: list[str] = Field(default_factory=list, max_length=100)
    keyword_match: Literal["substring", "whole_term"] = "substring"
    keyword_exclusions: list[str] = Field(default_factory=list, max_length=100)
    keyword_exclusion_distance: int = Field(100, ge=0, le=1000)
    exact_values: list[str] | None = Field(None, max_length=1000)
    fingerprints: list[str] = Field(default_factory=list, max_length=1000)
    protected_document_ids: list[str] = Field(default_factory=list, max_length=100)
    idm_min_chars: int = Field(120, ge=80, le=10000)
    edm_rules: list[EDMRule] = Field(default_factory=list, max_length=20)

    @model_validator(mode='after')
    def label_claims_never_grant_allow(self):
        if (self.conditions.classification_label_ids or self.conditions.classification_levels) and self.action == 'allow':
            raise ValueError('Unauthenticated label claims can add restrictions, not grant allow exceptions')
        return self

    @field_validator("protected_document_ids")
    @classmethod
    def protected_ids(cls, value):
        from uuid import UUID
        for item in value:
            try:
                if str(UUID(item)) != item:
                    raise ValueError("Protected document IDs must be canonical UUIDs")
            except (ValueError, AttributeError):
                raise ValueError("Protected document IDs must be canonical UUIDs") from None
        if len(set(value)) != len(value):
            raise ValueError("Protected document IDs must be unique")
        return value

    @field_validator("keywords", "keyword_exclusions", "exact_values")
    @classmethod
    def bounded_values(cls, value):
        if value is not None and any(not x.strip() or len(x) > 256 for x in value):
            raise ValueError("Values must contain 1–256 characters")
        return value

    @field_validator("fingerprints")
    @classmethod
    def fingerprint_values(cls, value):
        if any(not regex.fullmatch("[a-fA-F0-9]{64}", x) for x in value):
            raise ValueError("Fingerprints must be SHA-256 hex digests")
        return [x.lower() for x in value]


class ClassificationProfileInput(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    description: str = Field('', max_length=2000)
    category: str = Field(min_length=1, max_length=100)
    framework: str = Field('', max_length=100)
    enabled: bool = True
    revision: int | None = Field(None, ge=1)
    policy: PolicyInput


class SourceLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    page: int | None = Field(None, ge=1, le=100000)
    slide: int | None = Field(None, ge=1, le=100000)
    frame: int | None = Field(None, ge=1, le=100000)
    part: str | None = Field(None, max_length=200, pattern=r"^[a-zA-Z0-9_./-]+$")
    object: str | int | None = Field(None)

    @field_validator("object")
    @classmethod
    def safe_object(cls, value):
        if value is not None and not regex.fullmatch(r"[a-zA-Z0-9_./-]{1,200}", str(value)):
            raise ValueError("Invalid source reference")
        return value


class Coverage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pages_total: int = Field(0, ge=0, le=100000)
    pages_scanned: int = Field(0, ge=0, le=100000)
    images_total: int = Field(0, ge=0, le=100000)
    images_scanned: int = Field(0, ge=0, le=100000)
    frames_total: int = Field(0, ge=0, le=100000)
    frames_scanned: int = Field(0, ge=0, le=100000)
    units_total: int = Field(0, ge=0, le=100000)
    units_scanned: int = Field(0, ge=0, le=100000)

    @model_validator(mode="after")
    def consistent_counts(self):
        for unit in ("pages", "images", "frames", "units"):
            if getattr(self, unit + "_scanned") > getattr(self, unit + "_total"):
                raise ValueError("Scanned coverage exceeds total")
        return self


class SegmentSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    method: Literal["native", "ocr"]
    source: SourceLocation = Field(default_factory=SourceLocation)
    confidence: float | None = Field(None, ge=0, le=1)
    start: int = Field(0, ge=0, le=1024*1024)
    end: int = Field(0, ge=0, le=1024*1024)
    bbox: list[list[float]] | None = Field(None, max_length=4)

    @field_validator("bbox")
    @classmethod
    def bounded_bbox(cls, value):
        import math
        if value is not None and (len(value) != 4 or any(len(point) != 2 or any(not math.isfinite(n) or not 0 <= n <= 100000 for n in point) for point in value)):
            raise ValueError("Invalid bounding box")
        return value


class ExtractionFailure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    source: SourceLocation = Field(default_factory=SourceLocation)


class ExtractionMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Literal["ocr", "native", "mixed"] = "ocr"
    engine: Literal["EasyOCR", "PaddleOCR"] = "EasyOCR"
    engine_version: str | None = Field(None, max_length=32, pattern=r"^[0-9][a-zA-Z0-9.+-]*$")
    ocr_attempted: bool | None = None
    inspection_status: Literal["inspected", "partial", "failed"]
    file_type: str = Field("image", max_length=12, pattern=r"^[a-zA-Z0-9]+$")
    coverage: Coverage = Field(default_factory=Coverage)
    segments: list[SegmentSummary] = Field(default_factory=list, max_length=10000)
    failures: list[ExtractionFailure] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def complete_coverage(self):
        if self.inspection_status == "inspected":
            if self.failures or any(getattr(self.coverage, unit + "_scanned") != getattr(self.coverage, unit + "_total") for unit in ("pages", "images", "frames", "units")):
                raise ValueError("Complete inspection cannot contain failures or unscanned units")
        return self


class EventInput(BaseModel):
    decision_receipt: str | None = Field(None, max_length=1024 * 1024)
    client_event_id: str = Field(min_length=1, max_length=120)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    channel: Literal["file_watch", "managed_transfer", "discovery", "upload_gateway"]
    operation: str = Field(min_length=1, max_length=100)
    filename: str = Field(min_length=1, max_length=500)
    file_path: str = Field("", max_length=3000)
    file_sha256: str = Field("", max_length=64)
    file_size: int = Field(0, ge=0)
    text: str = Field("", max_length=1024 * 1024)
    destination: str = Field("", max_length=2000)
    username: str = Field("", max_length=120)
    application: str = Field("", max_length=300)
    process_id: int | None = None
    groups: list[str] = Field(default_factory=list, max_length=100)
    enforcement: Literal["observed", "blocked", "allowed", "warned", "failed"] = "observed"
    is_demo: bool = False
    extraction: ExtractionMetadata | None = None
    classification_label_ids: list[str] = Field(default_factory=list, max_length=30)
    classification_level: Literal['public', 'internal', 'confidential', 'restricted'] | None = None
    classification_label_status: Literal['not_requested', 'not_labeled', 'valid', 'stale', 'invalid', 'unavailable', 'inspected', 'partial', 'failed', 'unsupported'] = 'not_requested'

    @field_validator('classification_label_ids')
    @classmethod
    def valid_label_ids(cls, values):
        return Conditions.canonical_labels(values)

    @model_validator(mode="after")
    def segment_ranges(self):
        if self.extraction:
            if any(segment.start > segment.end or segment.end > len(self.text) for segment in self.extraction.segments):
                raise ValueError("Invalid extraction segment offsets")
        return self

    @field_validator("occurred_at")
    @classmethod
    def utc(cls, value):
        if value.tzinfo is None:
            raise ValueError("Timestamp must include UTC offset")
        return value.astimezone(timezone.utc)


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=512)


class UserInput(LoginInput):
    role: Literal["admin", "analyst", "viewer"]

    @field_validator("password")
    @classmethod
    def strong(cls, value):
        if len(value) < 14:
            raise ValueError("Use at least 14 characters")
        return value


class EnrollmentInput(BaseModel):
    name: str = ""
    expires_minutes: int = Field(60, ge=1, le=1440)


class EnrollInput(BaseModel):
    token: str = Field(max_length=200)
    name: str = Field(min_length=1, max_length=180)
    platform: str = Field(max_length=80)
    username: str = Field("", max_length=120)
    agent_version: str = Field("0.1.0", max_length=80)
    capabilities: list[str] = Field(default_factory=list, max_length=30)


class InstallerInput(BaseModel):
    include_ocr: bool = False
    token: str = Field(min_length=20, max_length=200)
    server_url: str = Field("", max_length=2000)
    name: str = Field("", max_length=180)
    target: Literal["local", "remote"] = "local"

    @field_validator("name")
    @classmethod
    def display_name(cls, value):
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Endpoint name cannot contain control characters")
        return value.strip() or "Authorized endpoint"


class HeartbeatInput(BaseModel):
    policy_version: int = 0
    capabilities: list[str] = Field(default_factory=list, max_length=30)


class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"]
    note: str = Field("", max_length=3000)


class SimulationInput(BaseModel):
    policy: PolicyInput
    text: str = Field("", max_length=1024 * 1024)
    filename: str = "simulation.txt"
    destination: str = ""
    channel: str = "managed_transfer"
    username: str = ""
    groups: list[str] = Field(default_factory=list)
    application: str = ""
    endpoint_id: str = ""
    classification_label_ids: list[str] = Field(default_factory=list, max_length=30)
    classification_level: Literal['public', 'internal', 'confidential', 'restricted'] | None = None


class IntegrationInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(max_length=2000)
    secret: str | None = Field(None, min_length=20, max_length=500)
    enabled: bool = False


class SettingsInput(BaseModel):
    retention_days: int = Field(90, ge=1, le=3650)
    evidence_enabled: bool = True
