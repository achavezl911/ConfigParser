# -*- coding: utf-8 -*-
"""Verificador independiente de las hojas Configuración y Variable Sets y de las
listas de Security Intelligence (Referenced Objects).

Lee el PDF con pdfplumber y el .xlsx que genera el script con openpyxl (de punta
a punta, incluido el escritor de Excel) y hace dos controles por reporte:

1. Completitud: el multiconjunto de palabras del PDF en cada región debe ser
   igual al de los valores del Excel. Lo que sobra en el PDF solo puede ser
   texto de títulos de tabla o de grupo (columna "Grupo"/"Variable Set").
2. Emparejamiento: para cada fila del Excel (campo -> valor) se busca en la
   página la celda del campo y la del valor; como htmldoc centra el contenido
   verticalmente en la fila, el centro de ambos bloques debe coincidir.

Uso: python indep_extra.py <carpeta_del_script> <pdf>...
"""
import os, re, sys, tempfile
from collections import Counter
import pdfplumber
import openpyxl

sys.path.insert(0, sys.argv[1])
import fmc_acp as m

TOK = re.compile(r'[^\s,]+')


def toks(s):
    # Las listas de Security Intelligence se escriben como "Atributo: valor";
    # se quitan los dos puntos finales para comparar con el PDF.
    return [t.rstrip(':') for t in TOK.findall(s or '') if t.rstrip(':')]


def squash(s):
    return re.sub(r'\s+', '', s or '')


def pdf_lines(pdf):
    """Líneas (por página) con región h1/h2/h3. Usa extract_words, sin flujo ni sombreado."""
    out = []
    h1 = h2 = h3 = ''
    for p in pdf.pages:
        if p.page_number < 3:
            continue
        ws = p.extract_words(keep_blank_chars=True, use_text_flow=False, x_tolerance=1.5,
                             extra_attrs=['fontname', 'size'])
        ws.sort(key=lambda w: (round(w['top'], 1), w['x0']))
        lines = []
        for w in ws:
            bold = 'Bold' in w['fontname']
            if lines and abs(lines[-1]['top'] - w['top']) < 0.5 and 0 <= w['x0'] - lines[-1]['x1'] < 3.5 \
                    and lines[-1]['bold'] == bold:
                gap = w['x0'] - lines[-1]['x1']
                lines[-1]['text'] += (' ' if gap > 1.0 else '') + w['text']
                lines[-1]['x1'] = w['x1']
                lines[-1]['bottom'] = max(lines[-1]['bottom'], w['bottom'])
            else:
                lines.append(dict(page=p.page_number, x0=w['x0'], x1=w['x1'], top=w['top'], bottom=w['bottom'],
                                  text=w['text'], bold=bold, size=round(w['size'], 1)))
        for L in lines:
            if L['top'] > p.height - 60 and re.match(r'^\d+$', L['text'].strip()):
                continue                      # número de página
            if L['bold'] and L['size'] >= 13:
                h1, h2, h3 = L['text'].strip(), '', ''
                continue
            if L['bold'] and L['size'] >= 11:
                h2, h3 = L['text'].strip(), ''
                continue
            if L['bold'] and L['size'] >= 9.5:
                h3 = L['text'].strip()
                continue
            L.update(h1=h1, h2=h2, h3=h3)
            out.append(L)
    return out


def region(L):
    if L['h1'] in ('Rules', 'Table', ''):
        return None
    if L['h1'] == 'Referenced Objects':
        if L['h2'] == 'Variable Sets':
            return 'VAR'
        if L['h2'] == 'Security Intelligence':
            return 'SI'
        return None
    return 'CFG'


def read_xlsx(path):
    wb = openpyxl.load_workbook(path, read_only=True)
    cfg = [r for r in wb['Configuración'].iter_rows(min_row=2, values_only=True)]
    var = [r for r in wb['Variable Sets'].iter_rows(min_row=2, values_only=True)]
    si = [r for r in wb['Objetos'].iter_rows(min_row=2, values_only=True)
          if (r[0] or '').startswith('Security Intelligence')]
    wb.close()
    return cfg, var, si


def s(v):
    return '' if v is None else str(v)


def completeness(name, pdf_tokens, value_rows, label_strings):
    exp = Counter()
    for t in value_rows:
        exp.update(toks(t))
    only_x = exp - pdf_tokens
    resid = pdf_tokens - exp
    allowed = set(t for g in label_strings for t in toks(g))
    bad_resid = Counter({t: n for t, n in resid.items() if t not in allowed})
    probs = []
    if only_x:
        probs.append('%s: palabras en el Excel que no están en el PDF: %r' % (name, dict(list(only_x.items())[:15])))
    if bad_resid:
        probs.append('%s: palabras del PDF que no llegaron al Excel: %r' % (name, dict(list(bad_resid.items())[:15])))
    return probs


def block(lines, start, target):
    """Desde la línea start, toma líneas de la misma columna hasta formar target (sin espacios)."""
    col = sorted([L for L in lines if L['page'] == start['page'] and abs(L['x0'] - start['x0']) < 1.5
                  and L['top'] >= start['top'] - 0.1], key=lambda L: L['top'])
    acc = ''
    got = []
    for L in col:
        acc += squash(L['text'])
        got.append(L)
        if acc == target:
            return got, True
        if not target.startswith(acc):
            return got, False
    return got, False          # sigue en la página siguiente


def value_segments(lines, start, target):
    """Bloque de valor que empieza en 'start' y puede seguir arriba de la página siguiente."""
    segs = []
    acc = ''
    for pg, from_top in ((start['page'], start['top'] - 0.1), (start['page'] + 1, -1)):
        col = sorted([L for L in lines if L['page'] == pg and abs(L['x0'] - start['x0']) < 1.5
                      and L['top'] >= from_top], key=lambda L: L['top'])
        got = []
        for L in col:
            nxt = acc + squash(L['text'])
            if not target.startswith(nxt):
                break
            acc = nxt
            got.append(L)
            if acc == target:
                break
        if got:
            segs.append((pg, got))
        if acc == target or not got:
            break
    return segs, acc == target


def pair_ok(lines, page, label, value, used):
    """True si en la página hay una celda 'label' cuyo centro coincide con el de 'value'."""
    lab_t, val_t = squash(label), squash(value)
    def cands_on(pg):
        return [L for L in lines if L['page'] == pg and squash(L['text']) and lab_t.startswith(squash(L['text']))
                and id(L) not in used]
    # primero en la página del registro; la siguiente solo si la fila quedó partida
    cands = cands_on(page) or cands_on(page + 1)
    best = None
    for Lc in cands:
        lb, lfull = block(lines, Lc, lab_t)
        if not lfull:
            continue
        lc = (lb[0]['top'] + lb[-1]['bottom']) / 2
        if not val_t:
            d = 0.0
            if best is None or d < best[0]:
                best = (d, Lc, 'vacío')
            continue
        for Vc in lines:
            if Vc['page'] not in (Lc['page'] - 1, Lc['page'], Lc['page'] + 1) or Vc['x0'] <= Lc['x0'] + 5 \
                    or not squash(Vc['text']) or not val_t.startswith(squash(Vc['text'])):
                continue
            segs, vfull = value_segments(lines, Vc, val_t)
            if not vfull:
                continue
            if len(segs) == 1 and segs[0][0] == Lc['page']:
                vb = segs[0][1]
                d = abs((vb[0]['top'] + vb[-1]['bottom']) / 2 - lc)
                kind = 'ok'
                if d > 7.0 and vb[0]['top'] - 7 <= lc <= vb[-1]['bottom'] + 7:
                    # Fila al pie de página: htmldoc no siempre centra el nombre. Se acepta
                    # si está dentro del bloque del valor y ningún otro nombre de la misma
                    # columna cae en ese bloque.
                    others = [L for L in lines if L['page'] == Lc['page'] and abs(L['x0'] - Lc['x0']) < 1.5
                              and L not in lb and vb[0]['top'] - 2 <= (L['top'] + L['bottom']) / 2
                              <= vb[-1]['bottom'] + 2]
                    if not others:
                        d, kind = 0.0, 'ok-fila'
            else:
                # Fila partida entre dos páginas: el campo debe estar dentro del tramo
                # de su página, o en el borde de la página contigua al valor.
                kind = 'partida'
                same = [vb for pg, vb in segs if pg == Lc['page']]
                if same:
                    vb = same[0]
                    d = 0.0 if vb[0]['top'] - 7 <= lc <= vb[-1]['bottom'] + 7 else 99.0
                elif segs[-1][0] == Lc['page'] - 1:
                    d = 0.0 if (Lc['top'] < 120 and segs[-1][1][-1]['bottom'] > 650) else 99.0
                else:
                    d = 0.0 if (Lc['top'] > 650 and segs[0][1][0]['top'] < 120) else 99.0
            if best is None or d < best[0]:
                best = (d, Lc, kind)
    # Una fila mide al menos 14.5 pt: un desfase de 7 pt o más indica otra fila.
    # (Las tablas anidadas no siempre centran su contenido en la fila exterior.)
    if best is None or best[0] > 7.0:
        return False, best
    used.add(id(best[1]))
    return True, best


def main():
    tmp = tempfile.mkdtemp(prefix='indep_extra_')
    total = 0
    for f in sys.argv[2:]:
        rep, out, status = m.process(f, tmp, True, lambda x: None)
        if any(i.check == 'Integridad del PDF' and i.level == 'ERROR' for i in rep.issues):
            print('SKIP (PDF dañado)', os.path.basename(f))
            continue
        cfg, var, si = read_xlsx(out)
        with pdfplumber.open(f) as pdf:
            lines = pdf_lines(pdf)
        probs = []
        reg = {}
        for L in lines:
            r = region(L)
            if r:
                reg.setdefault(r, Counter()).update(toks(L['text']))
        # 1. completitud
        cfg_nr = [c for c in cfg if s(c[0]) != 'Rules']
        probs += completeness('Configuración', reg.get('CFG', Counter()),
                              [s(c[3]) + ' ' + s(c[4]) for c in cfg_nr], [s(c[2]) for c in cfg_nr])
        probs += completeness('Variable Sets', reg.get('VAR', Counter()),
                              ['%s (%s) %s' % (s(v[1]), s(v[2]), s(v[3])) if v[2] else '%s %s' % (s(v[1]), s(v[3]))
                               for v in var], [s(v[0]) for v in var])
        probs += completeness('Listas de Security Intelligence', reg.get('SI', Counter()),
                              [s(o[2]) + ' ' + s(o[3]) for o in si], [])
        # 2. emparejamiento campo -> valor
        npair = nsplit = 0
        used = set()
        reglines = [L for L in lines if region(L)]
        checks = []
        for c in cfg_nr:
            if s(c[3]) and s(c[4]):
                checks.append(('Configuración', s(c[3]), s(c[4]), int(c[5])))
        for v in var:
            lab = '%s (%s)' % (s(v[1]), s(v[2])) if v[2] else s(v[1])
            checks.append(('Variable Sets', lab, s(v[3]), int(v[5])))
        for o in si:
            attrs = ''.join(v.split(':', 1)[0] for v in s(o[3]).splitlines() if v)
            checks.append(('Security Intelligence', s(o[2]), attrs, int(o[9])))
        for sheet, lab, val, page in checks:
            ok, best = pair_ok(reglines, page, lab, val, used)
            npair += 1
            if ok and best[2] == 'partida':
                nsplit += 1
            if not ok:
                probs.append('%s: el campo %r no está en la misma fila que su valor %r (pág. %d; mejor=%r)'
                             % (sheet, lab[:60], val[:60], page, best and (round(best[0], 1), best[2])))
        total += len(probs)
        print('%-46s cfg=%d var=%d si=%d pares=%d (partidos=%d) -> %s'
              % (os.path.basename(f), len(cfg_nr), len(var), len(si), npair, nsplit,
                 'COINCIDE' if not probs else 'DIFERENCIAS: %d' % len(probs)))
        for p in probs[:20]:
            print('   ', p)
    print('TOTAL diferencias:', total)


if __name__ == '__main__':
    sys.stdout.reconfigure(errors='replace')
    main()
