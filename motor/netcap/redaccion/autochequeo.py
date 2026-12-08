# -*- coding: utf-8 -*-
"""SecretValueCheck: comprobación final de que ningún secreto sale"""

from ..constantes import SECRET_SCAN_PATTERNS
from ..entradas import clean_line, extract_docx, extract_rtf, iter_file_lines
from ..seudonimizacion import Pseudonymizer
from .candidatos import _CAND_KEYWORDS
from .depuracion import SECRET_MIN_LEN, SECRET_SCAN_ANY, SecretMatcher, _iter_output_chunks, _weak_secret_shape


class SecretValueCheck(object):
    """Autochequeo por valor (sección 1.3 de la v1.2.0; decisión por posición desde la v1.2.4).

    Busca cada valor redactado y cada candidato amplio de la fuente cruda (y sus formas con escape) en todo lo
    escrito, y decide por acierto:
      - un valor redactado con forma de secreto es fuga siempre;
      - en las salidas alineadas con la fuente (configs_sanitized, raw_sanitized), un acierto en la línea donde se
        registró el valor es fuga siempre (si es un candidato con forma de palabra común, se informa sin detener);
      - un acierto en otra línea, o un valor con forma de palabra común, es ambiguo (texto común): se cuenta;
      - un candidato con forma de secreto hallado en una salida no alineada es fuga, salvo que el mismo valor
        aparezca en la fuente fuera de sus posiciones secretas.
    Nunca se imprime ni se escribe un valor.
    """

    def __init__(self, run, pseudo=None):
        self.run = run
        self.values = {}   # valor -> (tipo, posiciones secretas en la fuente, estricto)
        for v, e in run.secret_candidates.items():
            self.values[v] = (e['type'], set(e['refs']), False)
        for v, e in run.secret_values.items():
            cand = run.secret_candidates.get(v)
            refs = set(e['refs']) | (cand['refs'] if cand else set())
            self.values[v] = (e['type'], refs, True)
        self.short = sum(1 for v in self.values if len(v) < SECRET_MIN_LEN)
        self.checkable = sorted((v for v in self.values if len(v) >= SECRET_MIN_LEN), key=lambda x: (-len(x), x))
        # 1.3.0, red de seguridad: con seudonimización se busca también la forma seudonimizada de cada valor (por si
        # alguna salida seudonimizó antes de redactar); un acierto se decide como el valor original. Se usa una copia
        # del seudonimizador para no agregar al mapa las IP que solo aparecen dentro de secretos.
        self.alias = {}    # forma seudonimizada -> valor original
        if pseudo is not None:
            tmp = Pseudonymizer(pseudo.key)
            for v in self.checkable:
                pv = tmp.apply(v)
                if pv != v and len(pv) >= SECRET_MIN_LEN and pv not in self.values:
                    self.alias[pv] = v
        self.matcher = SecretMatcher(self.checkable + sorted(self.alias))
        self.files_scanned = 0
        self.ambiguous = set()
        self.weak_hits = []
        self._elsewhere = {}
        self.line_maps = getattr(run, 'line_maps', {})

    def scan(self, root, only=None, skip=None):
        """Devuelve [(archivo, línea, tipo, longitud, valor_interno)] de valores encontrados en root. skip (1.6.1,
        161-C): un archivo de root que no se revisa ni se cuenta (el del observador de la corrida)."""
        hits = []
        seen = set()
        for rel, text, lb in _iter_output_chunks(root):
            if (only is not None and rel.split('!')[0] not in only) or (skip is not None and rel == skip):
                continue
            if rel not in seen:
                seen.add(rel)
                self.files_scanned += 1
            for s, _e, v in self.matcher.find(text):
                v = self.alias.get(v, v)
                hits.append((rel, lb + text.count('\n', 0, s), self.values[v][0], len(v), v))
            m = SECRET_SCAN_ANY.search(text) if ('$' in text or 'private-key' in text) else None
            if m:  # una sola pasada; el patrón exacto se identifica solo si hay coincidencia
                for name, rx in SECRET_SCAN_PATTERNS:
                    mm = rx.search(text)
                    if mm:
                        hits.append((rel, lb + text.count('\n', 0, mm.start()), name, len(mm.group(0)), None))
        return hits

    def contains_value(self, text):
        return bool(self.matcher.find(text))

    def _source_pos(self, rel, line):
        """(archivo_fuente, línea) de una línea de salida alineada con la fuente, o None."""
        mp = self.line_maps.get(rel)
        if not mp:
            return None
        src, lst = mp
        if lst is None:
            return (src, line)
        if 0 < line <= len(lst) and lst[line - 1]:
            return (src, lst[line - 1])
        return None

    def _found_elsewhere(self, values):
        """Valores que aparecen en la fuente fuera de sus posiciones secretas (segunda lectura de la fuente)."""
        pending = set(v for v in values if v not in self._elsewhere)
        if pending:
            for v in pending:
                self._elsewhere[v] = False
            matcher = SecretMatcher(pending)
            for info in self.run.files:
                if info.kind not in ('text', 'docx', 'rancid_router_db', 'rtf'):
                    continue
                try:
                    if info.kind == 'docx':
                        extract_docx(info)
                    elif info.kind == 'rtf':
                        extract_rtf(info)
                    for lineno, raw, _ended in iter_file_lines(info):
                        text, _ts = clean_line(raw, _NullStats())
                        if not text:
                            continue
                        for _s, _e, v in matcher.find(text):
                            if (info.name, lineno) not in self.values[v][1]:
                                self._elsewhere[v] = True
                except Exception:   # la segunda lectura no puede ampliar la tolerancia: el valor queda como fuga
                    pass
                finally:
                    info.docx_lines = None
        return set(v for v in values if self._elsewhere.get(v))

    def leaks(self, hits):
        out = []
        pending = {}
        for h in hits:
            rel, line, _t, _n, v = h
            if v is None:
                out.append(h)
                continue
            _typ, refs, strict = self.values[v]
            weak = _weak_secret_shape(v)
            src = self._source_pos(rel, line)
            if src is not None and src in refs:
                if v.lower() in _CAND_KEYWORDS or v.lower() in ('passwd', 'secret', 'password', 'community'):
                    self.ambiguous.add(v)   # el «valor» es la propia palabra clave ('password password ...')
                elif not strict and weak:
                    self.weak_hits.append(h)
                else:
                    out.append(h)
                continue
            if strict and not weak:
                out.append(h)
                continue
            if strict or weak or src is not None:
                self.ambiguous.add(v)
                continue
            pending.setdefault(v, []).append(h)
        if pending:
            amb = self._found_elsewhere(pending)
            for v, hs in sorted(pending.items()):
                if v in amb:
                    self.ambiguous.add(v)
                else:
                    out.extend(hs)
        return out

    def summary(self):
        types = sorted(set(t for t, _r, _s in self.values.values()))
        return {'values_checked': len(self.checkable), 'values_too_short': self.short,
                'values_ambiguous': len(self.ambiguous), 'files_scanned': self.files_scanned,
                'weak_candidate_hits': len(self.weak_hits), 'values_scrubbed': getattr(self.run, 'scrubbed', 0),
                'types': types, 'registry_overflow': self.run.secret_overflow,
                'patterns': [n for n, _ in SECRET_SCAN_PATTERNS]}


class _NullStats(object):
    """Contadores de limpieza descartables (segunda lectura de la fuente)."""

    def __getattr__(self, name):
        return 0

    def __setattr__(self, name, value):
        pass
