# -*- coding: utf-8 -*-
"""Verificador independiente: reconstruye reglas y objetos con pdfplumber usando
un algoritmo distinto (bandas verticales por posición, sin orden de flujo ni
sombreado) y compara contra el resultado del script."""
import sys, os, re
from collections import OrderedDict, Counter
import pdfplumber

sys.path.insert(0, sys.argv[1])
import fmc_acp as m

FIELDS = set(m.KNOWN_RULE_FIELDS)


def page_lines(page):
    words = page.extract_words(keep_blank_chars=True, use_text_flow=True, extra_attrs=['fontname', 'size'],
                               x_tolerance=1.5)
    lines = []
    for w in words:
        lines.append(dict(x0=w['x0'], x1=w['x1'], top=round(w['top'], 1), text=w['text'],
                          bold='Bold' in w['fontname'], size=round(w['size'], 1), page=page.page_number))
    lines.sort(key=lambda l: (l['top'], l['x0']))
    out = []
    for l in lines:
        if out and abs(out[-1]['top'] - l['top']) < 0.5 and 0 <= l['x0'] - out[-1]['x1'] < 3.5 \
                and out[-1]['bold'] == l['bold']:
            gap = l['x0'] - out[-1]['x1']
            out[-1]['text'] += (' ' if gap > 1.0 else '') + l['text']
            out[-1]['x1'] = l['x1']
        else:
            out.append(dict(l))
    return out


def body(pdf):
    allp = []
    for p in pdf.pages:
        if p.page_number < 3:
            continue
        ls = [l for l in page_lines(p) if not (l['top'] > p.height - 60 and re.match(r'^\d+$', l['text'].strip()))]
        allp.append((p.page_number, ls))
    return allp


def bands(lines):
    lines = sorted(lines, key=lambda l: (l['top'], l['x0']))
    out = []
    for l in lines:
        if out and l['top'] - out[-1][-1]['top'] <= 12.0 and l['top'] - max(x['top'] for x in out[-1]) <= 12.0:
            out[-1].append(l)
        else:
            out.append([l])
    return out


def parse(pdf_path):
    pdf = pdfplumber.open(pdf_path)
    seq = []
    for pno, ls in body(pdf):
        normal = []
        for l in ls:
            if l['bold'] and l['size'] >= 9:
                seq.append(('H', l['size'], l['text'].strip(), pno, l['top']))
            elif l['bold']:
                seq.append(('R', l['text'].strip(), pno, l['top']))
            else:
                normal.append(l)
        for b in bands(normal):
            seq.append(('B', pno, b, b[0]['top']))

    def key(e):
        if e[0] == 'H':
            return (e[3], e[4], 0)
        if e[0] == 'R':
            return (e[2], e[3], 0)
        return (e[1], e[3], 1)
    seq.sort(key=key)
    pdf.close()
    return seq


def split_band(band, valx):
    lab = [l for l in band if l['x0'] < valx - 1]
    val = [l for l in band if l['x0'] >= valx - 1]
    lab.sort(key=lambda l: (l['top'], l['x0']))
    val.sort(key=lambda l: (l['top'], l['x0']))
    return ' '.join(l['text'].strip() for l in lab).strip(), [l['text'].strip() for l in val]


def rules_from(seq):
    h1 = h2 = ''
    rules = OrderedDict()
    cur = None
    bandsbuf = []

    def flush():
        if cur is None:
            return
        xs = Counter(round(l['x0'], 1) for pno, b in bandsbuf for l in b)
        if not xs:
            rules[cur] = OrderedDict()
            return
        lx = min(xs)
        vx = min(x for x in xs if x > lx + 5) if any(x > lx + 5 for x in xs) else 9999
        fields = OrderedDict()
        prev_label = None
        prev_page = None
        for pno, b in bandsbuf:
            lab, vals = split_band(b, vx)
            if prev_label is not None and pno != prev_page:
                cand = (prev_label + ' ' + lab).strip()
                if not lab or (lab not in FIELDS and cand in FIELDS) or (prev_label not in FIELDS):
                    newlab = cand if lab else prev_label
                    v = fields.pop(prev_label)
                    fields[newlab] = v + vals
                    prev_label = newlab
                    prev_page = pno
                    continue
            fields[lab] = vals
            prev_label = lab
            prev_page = pno
        rules[cur] = fields

    for e in seq:
        if e[0] == 'H':
            flush(); cur = None; bandsbuf = []
            if e[1] >= 13:
                h1, h2 = e[2], ''
            else:
                h2 = e[2]
        elif e[0] == 'R':
            flush(); bandsbuf = []
            cur = e[1] if h1 == 'Rules' else None
        elif cur is not None:
            bandsbuf.append((e[1], e[2]))
    flush()
    return rules


def objects_from(seq, section):
    h1 = h2 = ''
    out = []
    for e in seq:
        if e[0] == 'H':
            if e[1] >= 13:
                h1, h2 = e[2], ''
            elif e[1] >= 11:
                h2 = e[2]
            continue
        if e[0] == 'B' and h1 == 'Referenced Objects' and h2 == section:
            out.append((e[1], e[2]))
    if not out:
        return OrderedDict()
    xs = Counter(round(l['x0'], 1) for pno, b in out for l in b)
    lx = min(xs)
    vx = min(x for x in xs if x > lx + 5)
    res = []
    for pno, b in out:
        lab, vals = split_band(b, vx)
        if res and res[-1][2] != pno and (not lab or not res[-1][0]):
            name = res[-1][0] or lab
            res[-1] = (name, res[-1][1] + vals, pno)
            continue
        res.append((lab, vals, pno))
    d = OrderedDict()
    for name, vals, p in res:
        d.setdefault(name, []).append(vals)
    return d


def main():
    total_bad = 0
    for f in sys.argv[2:]:
        rep = m.parse_report(f)
        m.analyze(rep)
        if any(i.level == 'ERROR' for i in rep.issues):
            print('SKIP (PDF dañado)', os.path.basename(f))
            continue
        seq = parse(f)
        ind = rules_from(seq)
        bad = 0
        mine = OrderedDict((r.header_text, r) for r in rep.rules)
        if list(ind.keys()) != list(mine.keys()):
            print('  DIFERENCIA en lista de reglas', len(ind), len(mine))
            bad += 1
        nf = 0
        for k, fields in ind.items():
            r = mine.get(k)
            if r is None:
                continue
            for lab, vals in fields.items():
                nf += 1
                mv = r.fields.get(lab)
                if lab == 'Comments':
                    vals = ['\n'.join(vals)] if vals else []
                if mv != vals:
                    bad += 1
                    if bad <= 15:
                        print('  REGLA %s campo %r: indep=%r script=%r' % (k, lab, vals[:6], (mv or [])[:6]))
            if list(fields.keys()) != list(r.fields.keys()):
                bad += 1
                if bad <= 15:
                    print('  REGLA %s orden/campos: indep=%r script=%r' % (k, list(fields), list(r.fields)))
        no = 0
        for sec in ('Network', 'Port', 'URL', 'Object Groups'):
            d = objects_from(seq, sec)
            mo = OrderedDict()
            for o in rep.objects:
                if o.otype == sec:
                    mo.setdefault(o.name, []).append(list(o.values))
            for name, lst in d.items():
                no += 1
                if mo.get(name) != lst:
                    bad += 1
                    if bad <= 25:
                        print('  OBJ %s %r: indep=%r script=%r' % (sec, name, lst[:2], mo.get(name)))
            if set(d) != set(mo):
                bad += 1
                print('  OBJ %s conjunto distinto: solo indep=%r solo script=%r' % (
                    sec, sorted(set(d) - set(mo))[:10], sorted(set(mo) - set(d))[:10]))
        total_bad += bad
        print('%-50s reglas=%d campos=%d objetos=%d -> %s' % (os.path.basename(f), len(ind), nf, no,
                                                             'COINCIDE' if not bad else 'DIFERENCIAS: %d' % bad))
    print('TOTAL diferencias:', total_bad)


if __name__ == '__main__':
    sys.stdout.reconfigure(errors='replace')
    main()
