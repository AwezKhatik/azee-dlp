"""Real offline deployment checks using synthetic fixtures only; no OCR text output."""
import argparse
import json
import os
from pathlib import Path
import sys
import time

def main():
    parser=argparse.ArgumentParser();parser.add_argument('package',type=Path);parser.add_argument('fixtures',type=Path)
    args=parser.parse_args();root=args.package.resolve(strict=True)
    os.environ.update(AZEE_OCR_ENABLED='true',AZEE_OCR_PYTHON=str(root/'python/python.exe'),AZEE_OCR_WORKER=str(root/'worker/worker.py'),AZEE_OCR_MODELS=str(root/'models'))
    sys.path.insert(0,str(Path(__file__).parent/'client'))
    from azee_ocr import extract_document
    results=[]
    for name in ('card.png','card.jpeg','card.bmp','card.webp','scanned.pdf','mixed-late.pdf','embedded.docx','embedded.pptx','later-frame.gif','later-frame.tiff','corrupt.pdf'):
        path=args.fixtures/name;started=time.monotonic();r=extract_document(path.read_bytes(),name)
        results.append({'file':name,'inspection_status':r['inspection_status'],'coverage':r['coverage'],'synthetic_card_retained':'4111111111111111' in ''.join(c for c in r['text'] if c.isdigit()),'failure_codes':[f['code'] for f in r['failures']],'seconds':round(time.monotonic()-started,3)})
    print(json.dumps({'runtime':'relocated packaged Python 3.11 on current Windows host','results':results},indent=2))
    assert all(r['synthetic_card_retained'] for r in results if r['file']!='corrupt.pdf')
    assert results[-1]['inspection_status']=='failed'

if __name__=='__main__':main()
