import { describe, it, expect } from 'vitest';
import { CONTEXT_SAMPLES, literalLines } from './contextControls';
describe('context controls', () => {
 it('keeps literal phrases intact', () => expect(literalLines('  account number\r\ncustomer\n\n')).toEqual(['account number', 'customer']));
 it('provides boundary and exclusion test cases', () => {
   expect(CONTEXT_SAMPLES.some(x => x.text.includes('\f'))).toBe(true);
   expect(CONTEXT_SAMPLES.some(x => x.text.includes('Sample'))).toBe(true);
 });
});
