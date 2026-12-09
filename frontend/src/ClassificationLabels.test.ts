import { describe, expect, it } from 'vitest';
import { classificationLabelPayload, metadataInspectionLabel } from './ClassificationLabels';

describe('classification label management boundaries', () => {
  it('validates literal mappings and canonical external IDs', () => {
    const result = classificationLabelPayload({name:' Restricted ',level:'restricted',externalIds:'AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA',properties:'Classification=Restricted'});
    expect(result.name).toBe('Restricted');
    expect(result.external_ids).toEqual(['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa']);
    expect(result.property_matches).toEqual([{name:'Classification',value:'Restricted'}]);
    expect(() => classificationLabelPayload({name:'x',level:'internal',externalIds:'not-a-guid',properties:''})).toThrow();
    expect(() => classificationLabelPayload({name:'x',level:'internal',externalIds:'',properties:'invalid'})).toThrow();
  });
  it('never presents unsupported or failed metadata inspection as clean content', () => {
    expect(metadataInspectionLabel({status:'failed'})).toBe('Metadata inspection failed');
    expect(metadataInspectionLabel({status:'unsupported'})).toBe('Unsupported metadata format');
    expect(metadataInspectionLabel({status:'inspected',failures:[{code:'incomplete'}]})).toBe('Incomplete metadata inspection');
    expect(metadataInspectionLabel({status:'inspected'})).toBe('Metadata inspected');
  });
});
