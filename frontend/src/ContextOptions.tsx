import { CONTEXT_SAMPLES, literalLines } from './contextControls';
import type { ContextPattern, KeywordOptions } from './contextControls';

export function ContextControls({ pattern, onChange, disabled = false }: { pattern: ContextPattern; onChange: (patch: Partial<ContextPattern>) => void; disabled?: boolean }) {
  return <fieldset disabled={disabled}><legend>Context controls</legend>
    <details><summary aria-label="Information about context controls">ⓘ Matching help</summary>Literal whole terms and phrases ignore case. All requires each term near the same candidate. Exclusions suppress only nearby candidates. Context never crosses a page or visual-region boundary.</details>
    <label>Keyword combination<select value={pattern.context_match || 'any'} onChange={e => onChange({ context_match: e.target.value as 'any' | 'all' })}><option value="any">Any keyword</option><option value="all">All keywords</option></select></label>
    <label>Keyword direction<select value={pattern.context_direction || 'both'} onChange={e => onChange({ context_direction: e.target.value as 'both' | 'before' | 'after' })}><option value="both">Before or after</option><option value="before">Before candidate</option><option value="after">After candidate</option></select></label>
    <label>Excluded nearby keywords<textarea value={(pattern.context_excluded_keywords || []).join('\n')} onChange={e => onChange({ context_excluded_keywords: literalLines(e.target.value) })} placeholder="One literal term or phrase per line" /></label>
  </fieldset>;
}

export function KeywordControls({ policy, onChange, disabled = false }: { policy: KeywordOptions; onChange: (patch: Partial<KeywordOptions>) => void; disabled?: boolean }) {
  return <fieldset disabled={disabled}><legend>Dictionary matching</legend>
    <label>Matching mode<select value={policy.keyword_match || 'substring'} onChange={e => onChange({ keyword_match: e.target.value as 'substring' | 'whole_term' })}><option value="substring">Substring (existing behavior)</option><option value="whole_term">Whole term or phrase</option></select></label>
    <label>Excluded nearby terms<textarea value={(policy.keyword_exclusions || []).join('\n')} onChange={e => onChange({ keyword_exclusions: literalLines(e.target.value) })} /></label>
    <label>Exclusion gap (characters)<input type="number" min="0" max="1000" value={policy.keyword_exclusion_distance ?? 100} onChange={e => onChange({ keyword_exclusion_distance: Number(e.target.value) })} /></label>
    <details><summary>ⓘ Dictionary exclusions</summary>Exclusions are literal whole terms or phrases before or after a keyword, within the same content region. Other matching occurrences remain eligible.</details>
  </fieldset>;
}

export function ContextSamples({ onSelect }: { onSelect: (text: string) => void }) {
  return <details><summary>Account-context test samples</summary><p>Use with a nine-digit account pattern and account context. These samples are not automatic assertions for every policy.</p>{CONTEXT_SAMPLES.map(sample => <button type="button" key={sample.label} title={sample.expected} onClick={() => onSelect(sample.text)}>{sample.label}</button>)}</details>;
}
