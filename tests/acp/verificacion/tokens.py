import sys, os, re
from collections import Counter
import pdfplumber
sys.path.insert(0, sys.argv[1])
import fmc_acp as m
sys.stdout.reconfigure(errors='replace')
tot = 0
for f in sys.argv[2:]:
    doc = m.PdfDocument(f); fc = {}
    pcs = [m.extract_page(doc, p, i, fc) for i, p in enumerate(doc.pages(), 1)]
    lay = m.ReportLayout(pcs)
    mine = Counter()
    for L in lay.all_lines:
        if L.kind == 'footer':
            continue
        mine.update(L.text.split())
    ref = Counter()
    with pdfplumber.open(f) as pdf:
        for p in pdf.pages:
            for w in p.extract_words(keep_blank_chars=False, x_tolerance=1.5):
                if w['top'] > p.height - 60 and re.match(r'^([0-9]+|[ivxlc]+)$', w['text']):
                    continue
                ref.update([w['text']])
    cm = Counter(''.join(k * v for k, v in mine.items()))
    cr = Counter(''.join(k * v for k, v in ref.items()))
    d1 = cm - cr; d2 = cr - cm
    tot += sum(d1.values()) + sum(d2.values())
    print('%-48s chars script=%d pdfplumber=%d  solo_script=%s solo_pdfplumber=%s' % (
        os.path.basename(f), sum(cm.values()), sum(cr.values()), dict(d1), dict(d2)))
print('TOTAL diferencias de caracteres:', tot)
