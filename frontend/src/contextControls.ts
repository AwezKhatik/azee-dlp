export type ContextPattern = {
  context_keywords?: string[]; context_distance?: number;
  context_match?: 'any' | 'all'; context_direction?: 'both' | 'before' | 'after';
  context_excluded_keywords?: string[];
};
export type KeywordOptions = {
  keyword_match?: 'substring' | 'whole_term'; keyword_exclusions?: string[];
  keyword_exclusion_distance?: number;
};
export const literalLines = (value: string) => value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
export const CONTEXT_SAMPLES = [
  { label: 'Matching account', text: 'Customer account number: 123456789', expected: 'Positive with account context' },
  { label: 'Wrong context', text: 'Order reference: 123456789', expected: 'Negative when account context is required' },
  { label: 'Excluded sample', text: 'Sample customer account number: 123456789', expected: 'Negative when sample is excluded' },
  { label: 'Page boundary', text: 'Account number\f123456789', expected: 'Negative when account context is required' },
] as const;
