import {describe,it,expect} from 'vitest';
import {sampleHighlightParts} from './SampleHighlights';
describe('server-backed sample highlights',()=>{
  it('preserves code-point offsets, merges overlaps and rejects invalid spans',()=>{
    const parts=sampleHighlightParts('😀abc def',[{sample_spans:[[1,3],[2,4],[-1,4],[0,99],['1',2]]}]);
    expect(parts).toEqual([{text:'😀',matched:false},{text:'abc',matched:true},{text:' def',matched:false}]);
  });
});
