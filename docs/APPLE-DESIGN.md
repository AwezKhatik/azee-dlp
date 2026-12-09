# Further design refinements

The next pass preserves the existing palette and adds content-first improvements: a single-line wordmark, a factual Security overview heading, quieter 10px panel corners and lighter shadows, tighter metric spacing, keyboard-focusable scrollable tables, and sticky dialog headings. No decorative motion was added.

Quick navigation now uses a native modal dialog, with an explicitly labeled search input and close button, focus restoration, Escape dismissal, and results constrained to the available window height. Its shortcut is suppressed while another dialog is open. This applies `modality.md > Best practices` (obvious dismissal and a narrowly scoped task) and `layout.md > Visual hierarchy` (grouping and ordering by importance). The removal of the promotional overview headline is product-design judgment.

Browser checks include both appearances at 320–1440px, 200% text, compact navigation, and the quick-navigation dialog in a 760x400 window. No document overflow or uncaught page errors was observed. Screenshots use synthetic fixtures, and these checks do not constitute full assistive-technology or live backend validation.

---

# Current design update - 25 October 2026

Applied the local Apple design skill's enterprise DLP guidance to the current application, preserving OCR, command navigation, protected-document workflows, and the manual appearance preference.

The requested neutral surfaces and blue actions are applied across the shared interface. Light primary buttons use #0066D6 with white labels; dark primary buttons use #0A84FF with #111113 labels. Severity text uses readable variants rather than the raw bright palette. Classification now uses a searchable, category-filtered table with expandable context and descriptions. Header controls wrap in narrow windows.

Validation: production build passed; 38 tests passed. Browser fixture checks passed at 320, 390, 768 and 1440px in light/dark mode, with no document overflow or uncaught errors. The 200% root text and drawer keyboard checks passed. Screenshots use isolated synthetic responses; live backend workflows and full screen-reader coverage were not retested.

The earlier review below is historical; its teal palette and test count are superseded by this update.

---

# Azee-DLP Enterprise Design System and HIG Architecture

> Grounded in Apple Human Interface Guidelines (HIG), Apple Design Principles, and Apple Design Skill for Enterprise DLP and Cybersecurity Systems (`references/dlp-security-system.md`).
> Reference implementation: `projects/azee-dlp/frontend`

---

## 1. Executive Summary

This architecture establishes an enterprise-grade, high-productivity interface for the Azee-DLP data protection platform. It harmonizes Apple's clarity, restraint, and interaction feedback with the strict information density, multi-column analysis, and high-throughput investigation workflows demanded by Security Operations Center (SOC) analysts and compliance officers.

- **Design Thesis:** A focused, quiet investigation console where analysts can instantly distinguish observed exposure, reported enforcement, and verified inspection boundaries.
- **Enterprise Invariant:** Never render an enterprise DLP dashboard as a consumer iPhone app. The platform enforces dense, scannable data tables (38px row height), full monospace hashes and regex syntax, persistent multi-level navigation domains, and keyboard navigation.

---

## 2. Three-Tier Reference Authority Model

All design, audit, and implementation decisions resolve through this explicit hierarchy:

```
┌────────────────────────────────────────────────────────┐
│  Tier 1: Apple Official Human Interface Guidelines     │  AUTHORITATIVE STANDARD
│  developer.apple.com/design/human-interface-guidelines │  Controls, accessibility, system rules
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│  Tier 2: Apple Design Skill                            │  REVIEW & IMPLEMENTATION
│  SKILLS_DESIGN/apple-design                            │  Audit lenses, tokens, checklist
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│  Tier 3: Apple Design Principles                       │  HIGH-LEVEL PHILOSOPHY
│  hosseini-rtr/apple-design-principles                  │  Simplicity, cards, hierarchy
└────────────────────────────────────────────────────────┘
```

1. **Tier 1 (Apple Official HIG):** Primary authority for accessibility (WCAG AA/AAA contrast), keyboard navigation, focus rings (`outline: 2px solid var(--primary)`), native control semantics, and light/dark appearance ergonomics.
2. **Tier 2 (Apple Design Skill):** Review and implementation assistant. Provides structured 5-lens auditing (Accessibility, Platform Conventions, Visual Craft, Interaction, Writing), severity grading, and code patterns.
3. **Tier 3 (Apple Design Principles):** High-level spatial composition, card containers, restrained visual hierarchy, purpose-driven typography, and eliminating extraneous decorative clutter.

---

## 3. Web Design Tokens (Light & Dark System)

### Surface and Canvas Tokens

| Token Role | Light Token | Dark Token | Semantic Role in DLP Platform |
|---|---|---|---|
| **App Canvas (`--bg`)** | `#F5F5F7` | `#111113` | Root window background, outer canvas |
| **Panels & Cards (`--panel`)** | `#FFFFFF` | `#1C1C1E` | Metric containers, data tables, policy rules, drawers |
| **Sidebar (`--sidebar`)** | `#F5F5F7` | `#151517` | Navigation bar surface, subtle separation |
| **Primary Text (`--text`)** | `#1D1D1F` | `#F5F5F7` | Table cell data, headings, incident identifiers (13.8:1+ contrast) |
| **Secondary Text (`--muted`)** | `#6E6E73` | `#AEAEB2` | Column headers, timestamps, metadata, captions (5.0:1+ contrast) |
| **Primary Action (`--primary`)** | `#007AFF` | `#0A84FF` | Primary CTA buttons, active navigation, focus rings |
| **Action Hover (`--primary-hover`)** | `#0062CC` | `#409CFF` | Interactive state for primary controls |
| **Dividers (`--border`)** | `#D2D2D7` | `#38383A` | Table grid lines, panel borders, split panes |
| **Control Border (`--control-border`)** | `#8E8E93` | `#636366` | Form inputs, select dropdowns, search borders |
| **Input Background (`--input`)** | `#FFFFFF` | `#242426` | Form input and text editor backgrounds |
| **Surface Hover (`--hover`)** | `#EBEBEE` | `#2C2C2E` | Table row hover, secondary button hover |

### Semantic Severity Tokens (Security Operations)

Security analysts triage incidents by severity. Severity indicators use restrained, high-contrast badges with subtle background tints and visible text labels:

| Severity | Light Text / Border | Dark Text / Border | Soft Background | Semantic Role |
|---|---|---|---|---|
| **Critical** | `#FF3B30` | `#FF453A` | `rgba(255, 59, 48, 0.1)` | Active data exfiltration, unencrypted PII leaks, immediate block |
| **High** | `#FF9500` | `#FF9F0A` | `rgba(255, 149, 0, 0.12)` | Bulk file transfer, policy override, sensitive classification hit |
| **Medium** | `#B27B00` | `#FFD60A` | `rgba(255, 204, 0, 0.14)` | Anomalous transfer volume, non-compliant pattern match |
| **Low / Info** | `#248A3D` | `#30D158` | `rgba(52, 199, 89, 0.12)` | Verified policy exception, benign classification, audit log |
| **Neutral / Muted** | `#8E8E93` | `#8E8E93` | `rgba(142, 142, 147, 0.12)` | Dismissed, false positive, inactive rule |

---

## 4. Typography Scale & Hierarchy

- **System Font Stack:** `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Segoe UI", Roboto, Helvetica, Arial, sans-serif`
- **Monospace Font Stack:** `"SF Mono", Menlo, Monaco, Consolas, "Cascadia Code", "Liberation Mono", monospace`

| Level | Size / Line-Height | Weight | Tracking | Usage |
|---|---|---|---|---|
| **Page Title** | 24px–32px / 1.3 | Semibold (650) | -0.02em | Top-level section header |
| **Section Header** | 15px–16px / 1.4 | Semibold (600) | -0.01em | Panel headers, card titles |
| **Body / Table Data** | 13px / 18px (0.8125rem) | Regular (400/500) | Normal | Table cells, form fields, descriptions |
| **Navigation & Buttons** | 13px / 1.2 | Medium (550) | Normal | Sidebar links, action buttons |
| **Captions / Eyebrows** | 11px–12px / 1.2 | Semibold (600) | 0.08em | Group headers, status indicators |
| **Monospace / Code** | 12px / 16px | Regular (400) | Normal | Regex patterns, SHA-256 hashes, JSON |

---

## 5. Enterprise Component Specifications

### 5.1 Categorized Sidebar Navigation
Organized into 3 functional enterprise domains instead of an unstructured flat list:
- **MONITORING:** Overview (Dashboard), Incidents (Investigation Queue)
- **CONFIGURATION:** Policies (Rule Builder), Classification (Data Types), Protected Documents (Fingerprints & IDM)
- **SYSTEM:** Endpoints (Device Health & Tokens), Data Discovery (Inventory Scan), Analytics (Trends & Distributions), Integrations (Webhooks), Administration (Audit Chain & Users)
- **Collapsible Rail Mode:** An integrated collapse toggle (`PanelLeft`) reduces the sidebar to a compact 68px icon rail on desktop, maximizing forensic horizontal screen space for wide multi-column investigation grids.

### 5.2 Command Palette & Keyboard Ergonomics (`⌘K` / `Ctrl+K`)
- **Global Shortcut:** Pressing `⌘K` (macOS) or `Ctrl+K` (Windows/Linux) opens a modal Command Palette.
- **Instant Search:** Quick fuzzy search jumping to any dashboard screen or triggering system actions (e.g. appearance toggle, cache refresh).
- **Esc Dismissal:** Escape cancels all modals, overlays, and drawers.
- **Focus Rings:** Non-disruptive, highly visible 2px solid focus rings on `:focus-visible`.

### 5.3 Dense Triage Table Grid
- **Row Spacing:** Compact 38px row height (`padding: 9px 16px`), eliminating the bloated ~60px padding of consumer interfaces and doubling visible incidents per screen.
- **Scannable Headers:** Clean uppercase 12px headers with subtle tracking (`letter-spacing: 0.04em`).
- **Interactive Feedback:** Subtle row background hover transition (`0.015%` tint) with persistent text contrast.
- **Data Preservation:** Full monospace presentation for incident IDs, file hashes, and regex syntax.

### 5.4 Metric KPI Cards
- Crisp rectangular containers with 1px borders (`--border`) and 12px radius.
- Color discipline: numbers remain neutral; red/orange badges strictly reserved for escalated threats.
- Paired metrics: outcome metrics (blocked transfers) always paired with verified inspection coverage.

---

## 6. Audit Sequence Before Visual Polish

Development teams must maintain quality across iterations by executing verification in this strict order:

1. **Accessibility & Contrast:** WCAG 4.5:1 minimum on all text and controls; no information conveyed solely by color.
2. **Keyboard Controls & Shortcuts:** `⌘K` / `Ctrl+K` command jump, `Esc` dismiss, `Tab` order containment.
3. **Loading States & Skeletons:** Non-blocking indicators and zero-state empty views.
4. **Error Handling & Dynamic Validation:** Inline regex syntax checks and non-blocking toast alerts.
5. **Destructive Action Confirmations:** Explicit multi-step modal confirmations before deleting policies, endpoints, or evidence.
6. **Visual Polish & Token Alignment:** Design token adherence across light and dark appearances.
