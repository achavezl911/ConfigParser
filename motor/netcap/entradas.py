# -*- coding: utf-8 -*-
"""Descubrir, clasificar, decodificar y limpiar los archivos de entrada (texto, docx, rtf)"""

import codecs
import io
import os
import re
import stat
import zipfile
import zlib
import xml.etree.ElementTree as ET

from .constantes import DOCX_MAX_MEMBER_BYTES, FatalError
from .util import _is_link_or_junction, fs_path


# =============================================================================
# ENTRADAS: DESCUBRIMIENTO, CLASIFICACIÓN Y DECODIFICACIÓN (sección 5.1, 5.2)
# =============================================================================

class FileInfo(object):
    """Metadatos de un archivo de entrada (una fila de files.csv)."""

    def __init__(self, name, path):
        self.name = name
        self.path = path
        self.size = 0
        self.sha256 = ''
        self.encoding = ''
        self.codec = None
        self.line_endings = ''
        self.ends_with_newline = True
        self.message_cites_input = False   # 1.6.0 (D25): el mensaje cita la entrada (no va a la consola)
        self.status = ''
        self.devices = set()
        self.images_ignored = 0
        self.message = ''
        self.kind = ''          # text, docx, fmc_csv, ...
        self.rows = 0
        self.ansi_removed = 0
        self.pager_removed = 0
        self.timestamps_removed = 0
        self.annotations_removed = 0   # líneas de anotación de la herramienta de captura (#### X [fecha] ...)
        self.commands_rejoined = 0     # comandos separados de su prompt que se reunieron con él
        self.commands_rebuilt = []     # (eco incompleto, comando reconstruido, línea)
        self.modifying_commands = []   # (comando, línea): la captura incluyó comandos que modifican el equipo
        self.docx_lines = None
        self.docx_tables = []
        self.profile = ''          # 1.6.1 (161-H): veredicto del perfil de estructura (perfil.py) o ''
        self.profile_counts = ''   # 1.6.1 (161-H): sus conteos, 'clave=valor;…' (solo enteros y el rango de max_len)
        self.script_source = ''    # 1.6.1 (161-I): leído en modo script; clave de perfil.SCRIPT_SOURCES o ''


def _is_hidden(path, name):
    """Archivos ocultos: nombre con punto inicial, temporales de Office (~$) o atributo oculto."""
    if name.startswith('.') or name.startswith('~$'):
        return True
    try:
        st = os.stat(fs_path(path))
        attrs = getattr(st, 'st_file_attributes', 0)
        if attrs & getattr(stat, 'FILE_ATTRIBUTE_HIDDEN', 2):
            return True
    except OSError:
        return False
    return False


def _is_within(path, parent):
    """True si path está dentro de parent (o es el mismo)."""
    if not parent:
        return False
    p = os.path.normcase(os.path.abspath(path))
    q = os.path.normcase(os.path.abspath(parent))
    return p == q or p.startswith(q.rstrip('\\/') + os.sep)


def discover_inputs(paths, output_dir):
    """Recorre archivos y directorios (recursivo, sin ocultos). Devuelve [(nombre, ruta)] ordenado."""
    found = []
    for p in paths:
        ap = os.path.abspath(p)
        if os.path.isdir(fs_path(ap)):
            if _is_within(output_dir, ap) and os.path.normcase(ap) == os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('The input folder cannot be the same as --output.')
            if _is_within(ap, output_dir) and os.path.normcase(ap) != os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('An input folder is inside --output; use another output folder.')
            for root, dirs, files in os.walk(fs_path(ap)):
                kept = []
                for d in sorted(dirs):
                    full = os.path.join(root, d)
                    if _is_hidden(full, d) or _is_within(full.replace('\\\\?\\', ''), output_dir):
                        continue
                    if _is_link_or_junction(full.replace('\\\\?\\', '')):
                        continue   # no se siguen enlaces ni uniones (bucles, salidas a otras carpetas)
                    kept.append(d)
                dirs[:] = kept
                for f in sorted(files):
                    full = os.path.join(root, f)
                    if _is_hidden(full, f):
                        continue
                    plain = full[4:] if full.startswith('\\\\?\\') else full
                    rel = os.path.relpath(plain, ap).replace(os.sep, '/')
                    found.append((rel, plain))
        elif os.path.isfile(fs_path(ap)):
            if _is_within(ap, output_dir):
                raise FatalError('An input file is inside --output; use another output folder.')
            found.append((os.path.basename(ap), ap))
        else:
            raise FatalError('The given input does not exist (%s).' % os.path.basename(ap))
    found.sort(key=lambda x: (x[0].lower(), x[0]))
    seen = {}
    result = []
    for name, path in found:
        name = name.replace(';', '_')   # ';' separa referencias archivo:línea en las tablas
        key = name.lower()
        if key in seen:
            seen[key] += 1
            base, ext = os.path.splitext(name)
            name = '%s__%d%s' % (base, seen[key], ext)
        else:
            seen[key] = 1
        result.append((name, path))
    return result


def _detect_bom(head):
    """Devuelve (codec, nombre) según BOM, o (None, None)."""
    if head.startswith(b'\xff\xfe\x00\x00'):
        return 'utf-32', 'utf-32-le'
    if head.startswith(b'\x00\x00\xfe\xff'):
        return 'utf-32', 'utf-32-be'
    if head.startswith(b'\xef\xbb\xbf'):
        return 'utf-8-sig', 'utf-8-bom'
    if head.startswith(b'\xff\xfe'):
        return 'utf-16', 'utf-16-le'
    if head.startswith(b'\xfe\xff'):
        return 'utf-16', 'utf-16-be'
    return None, None


def _guess_utf16_without_bom(sample):
    """Heurística: muchos NUL en posiciones alternas indican UTF-16 sin BOM."""
    if len(sample) < 16:
        return None
    even = sample[0::2]
    odd = sample[1::2]
    z_even = even.count(0) / float(len(even))
    z_odd = odd.count(0) / float(len(odd))
    if z_odd > 0.4 and z_even < 0.05:
        return 'utf-16-le'
    if z_even > 0.4 and z_odd < 0.05:
        return 'utf-16-be'
    return None


def _decode_stats(path, codec, errors):
    """Decodifica en flujo y cuenta caracteres inválidos y finales de línea.

    Devuelve dict con total, bad, crlf, lf, cr y ends_with_newline. Lanza
    UnicodeDecodeError si errors='strict' y el contenido no es válido.
    """
    dec = codecs.getincrementaldecoder(codec)(errors=errors)
    total = bad = crlf = lf = cr = 0
    pending_cr = False
    last_char = ''
    with open(fs_path(path), 'rb') as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            final = not chunk
            text = dec.decode(chunk, final=final)
            if pending_cr:
                text = '\r' + text
                pending_cr = False
            if text.endswith('\r') and not final:
                text = text[:-1]
                pending_cr = True
            if text:
                total += len(text)
                bad += text.count('�') + text.count('\x00')
                n_crlf = text.count('\r\n')
                crlf += n_crlf
                lf += text.count('\n') - n_crlf
                cr += text.count('\r') - n_crlf
                last_char = text[-1]
            if final:
                break
    if pending_cr:
        cr += 1
        last_char = '\r'
    return {'total': total, 'bad': bad, 'crlf': crlf, 'lf': lf, 'cr': cr,
            'ends_with_newline': last_char in ('\n', '\r') or total == 0}


def sniff_text_file(info):
    """Primera pasada sobre un archivo de texto/CSV: codificación, finales de línea, corrupción."""
    with open(fs_path(info.path), 'rb') as fh:
        head = fh.read(4096)
    codec, name = _detect_bom(head)
    if codec is None:
        guess = _guess_utf16_without_bom(head)
        if guess:
            codec, name = ('utf-16-le' if guess == 'utf-16-le' else 'utf-16-be'), guess
    stats = None
    if codec is None:
        try:
            stats = _decode_stats(info.path, 'utf-8', 'strict')
            codec, name = 'utf-8', 'utf-8'
        except UnicodeDecodeError:
            codec, name = 'cp1252', 'cp1252'
    if stats is None:
        stats = _decode_stats(info.path, codec, 'replace')
    info.codec = codec
    info.encoding = name
    if stats['cr'] > stats['lf'] + stats['crlf'] and stats['lf'] + stats['crlf'] <= 2:
        info.line_endings = 'CR'   # CR solo como fin de línea (aunque el archivo termine con un LF)
    elif stats['crlf'] and not stats['lf']:
        info.line_endings = 'CRLF'
    elif stats['lf'] and not stats['crlf']:
        info.line_endings = 'LF'
    elif stats['lf'] and stats['crlf']:
        info.line_endings = 'mixed'
    elif stats['cr']:
        info.line_endings = 'CR'
    else:
        info.line_endings = 'none'
    info.ends_with_newline = stats['ends_with_newline']
    if stats['total'] and stats['bad'] / float(stats['total']) > 0.01:
        return False
    return True


def iter_file_lines(info):
    """Itera (número_de_línea, texto, terminó_en_salto) en flujo, normalizando finales a \\n."""
    if info.docx_lines is not None:
        n = len(info.docx_lines)
        for i, line in enumerate(info.docx_lines, 1):
            yield i, line, i < n or True
        return
    newline = '\r' if info.line_endings == 'CR' else '\n'
    with open(fs_path(info.path), 'rb') as fb:
        tw = io.TextIOWrapper(fb, encoding=info.codec, errors='replace', newline=newline)
        n = 0
        for line in tw:
            n += 1
            ended = line.endswith(newline)
            if ended:
                line = line[:-1]
            if newline == '\n' and line.endswith('\r'):
                line = line[:-1]
            yield n, line, ended


W_NS = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'


def _docx_paragraph_text(p, skip_textboxes=False):
    """Texto de un párrafo w:p: w:t, w:tab -> tabulador, w:br/w:cr -> salto de línea."""
    parts = []
    inner = set()
    if skip_textboxes:
        for tb in p.iter(W_NS + 'txbxContent'):
            inner.update(id(x) for x in tb.iter())
    for el in p.iter():
        if id(el) in inner:
            continue
        tag = el.tag
        if tag == W_NS + 't':
            parts.append(el.text or '')
        elif tag == W_NS + 'tab':
            parts.append('\t')
        elif tag in (W_NS + 'br', W_NS + 'cr'):
            parts.append('\n')
        elif tag == W_NS + 'noBreakHyphen':
            parts.append('-')   # 1.2.5: guion no separable de Word ('C9200L-48P' no pierde el guion)
    return ''.join(parts)


def _docx_body_lines(element, out, tables):
    """Recorre el cuerpo en orden: párrafos y tablas (una línea por fila, celdas separadas por tabulador)."""
    for child in list(element):
        if child.tag == W_NS + 'p':
            boxes = list(child.iter(W_NS + 'txbxContent'))
            if boxes:
                # Captura pegada en un cuadro de texto: una línea por párrafo del cuadro (no se colapsa)
                own = _docx_paragraph_text(child, skip_textboxes=True)
                if own.strip():
                    out.extend(own.split('\n'))
                for tb in boxes[:1]:
                    _docx_body_lines(tb, out, tables)
                continue
            out.extend(_docx_paragraph_text(child).split('\n'))
        elif child.tag == W_NS + 'tbl':
            start = len(out)
            rows = []
            for tr in child.iter(W_NS + 'tr'):
                cells = []
                tcs = tr.findall(W_NS + 'tc')
                if len(tcs) == 1:
                    # Captura pegada en una tabla de una columna: una línea por párrafo (no se colapsa)
                    for p in tcs[0].findall(W_NS + 'p'):
                        out.extend(_docx_paragraph_text(p).split('\n'))
                    continue
                for tc in tcs:
                    texts = [_docx_paragraph_text(p) for p in tc.findall(W_NS + 'p')]
                    cells.append(' '.join(t for t in texts if t).replace('\n', ' '))
                out.append('\t'.join(cells))
                rows.append(cells)
            tables.append((start, rows))
        elif child.tag in (W_NS + 'sdt', W_NS + 'sdtContent', W_NS + 'customXml', W_NS + 'smartTag'):
            _docx_body_lines(child, out, tables)


RTF_SKIP_DESTINATIONS = frozenset((
    'fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'header', 'footer', 'headerl', 'headerr', 'headerf',
    'footerl', 'footerr', 'footerf', 'listtable', 'listoverridetable', 'rsidtbl', 'generator', 'xmlnstbl',
    'themedata', 'colorschememapping', 'datastore', 'latentstyles', 'object', 'fldinst', 'filetbl', 'revtbl',
    'operator', 'author', 'title', 'company', 'pgdsctbl', 'mmathPr'))
RTF_SPECIAL = {'bullet': '\u2022', 'emdash': '\u2014', 'endash': '\u2013', 'lquote': '\u2018', 'rquote': '\u2019',
               'ldblquote': '\u201c', 'rdblquote': '\u201d', 'emspace': ' ', 'enspace': ' ', 'qmspace': ' '}
RTF_MAX_BYTES = 64 * 1024 * 1024
RTF_MAX_DEPTH = 1000   # 1.6.0 (D41): un RTF real no anida tantos grupos; más es un documento dañado


class DamagedDocument(Exception):
    """1.6.0 (D41): el .docx o .rtf no se puede leer (zip roto, sin word/document.xml, XML inválido, grupos RTF
    sin cerrar o anidados de más). Sin texto: el motivo es fijo y no cita la entrada."""


def rtf_to_lines(data):
    """Texto plano de un RTF (Word, WordPad, MobaXterm, SecureCRT...), solo con la biblioteca estándar.

    Respeta \\par/\\line (salto de línea), \\tab, \\'hh (página de códigos del documento), \\uN con su
    carácter alternativo, y descarta tablas de fuentes y colores, imágenes y destinos ignorables (\\*).
    Lanza DamagedDocument si los grupos pasan de RTF_MAX_DEPTH o quedan sin cerrar al final (RTF cortado)."""
    text = data.decode('latin-1')
    out = []
    n = len(text)
    i = 0
    skip = False          # grupo descartado (tabla de fuentes, imagen, destino \\*)
    uc = 1                # caracteres alternativos tras \\uN
    pending_skip = 0      # alternativos que faltan por saltar
    codec = 'cp1252'
    stack = []
    while i < n:
        ch = text[i]
        if ch == '{':
            if len(stack) >= RTF_MAX_DEPTH:
                raise DamagedDocument()
            stack.append((skip, uc))
            i += 1
            continue
        if ch == '}':
            if stack:
                skip, uc = stack.pop()
            pending_skip = 0
            i += 1
            continue
        if ch == '\\':
            nxt = text[i + 1] if i + 1 < n else ''
            if nxt in '{}\\':
                i += 2
                if pending_skip:
                    pending_skip -= 1
                elif not skip:
                    out.append(nxt)
                continue
            if nxt == "'":
                hx = text[i + 2:i + 4]
                i += 4
                if pending_skip:
                    pending_skip -= 1
                    continue
                if not skip:
                    try:
                        out.append(bytes([int(hx, 16)]).decode(codec, 'replace'))
                    except ValueError:
                        pass
                continue
            if nxt == '*':
                skip = True
                i += 2
                continue
            if nxt in '\r\n':
                i += 2
                if not skip:
                    out.append('\n')
                continue
            if nxt == '~':
                i += 2
                if not skip:
                    out.append(' ')
                continue
            if nxt in '-_|:':
                i += 2
                if not skip and nxt == '_':
                    out.append('-')
                continue
            j = i + 1
            while j < n and text[j].isalpha() and j - i <= 32:
                j += 1
            word = text[i + 1:j]
            k = j
            if k < n and text[k] == '-':
                k += 1
            while k < n and text[k].isdigit() and k - j <= 10:
                k += 1
            param = text[j:k]
            if k < n and text[k] == ' ':
                k += 1  # el espacio que delimita la palabra de control no es texto
            i = k
            if not word:
                i = j + 1 if j == i + 1 else j
                continue
            if word == 'bin':
                try:
                    i = k + max(0, int(param or 0))   # datos binarios: se saltan N bytes
                except ValueError:
                    pass
                continue
            if word in RTF_SKIP_DESTINATIONS:
                skip = True
                continue
            if skip:
                continue
            if word in ('par', 'line', 'row', 'sect', 'page'):
                out.append('\n')
            elif word in ('tab', 'cell'):
                out.append('\t')
            elif word == 'u' and param:
                try:
                    v = int(param)
                except ValueError:
                    continue
                v = v + 65536 if v < 0 else v
                out.append(chr(v) if 0 < v <= 0x10FFFF else '?')
                pending_skip = uc
            elif word == 'uc' and param:
                try:
                    uc = int(param)
                except ValueError:
                    pass
            elif word == 'ansicpg' and param:
                cand = 'cp' + param.lstrip('-')
                try:
                    codecs.lookup(cand)
                    codec = cand
                except LookupError:
                    pass
            elif word in RTF_SPECIAL:
                out.append(RTF_SPECIAL[word])
            continue
        i += 1
        if ch in '\r\n':
            continue
        if pending_skip:
            pending_skip -= 1
            continue
        if not skip and ch != '\x00':
            out.append(ch)
    if stack:
        raise DamagedDocument()
    joined = ''.join(out)
    # Caracteres fuera del plano básico (emoji): Word los escribe como dos \uN (par sustituto). Se combinan, y un
    # sustituto suelto se reemplaza (UTF-8 no puede escribirlo).
    joined = joined.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'replace')
    lines = joined.split('\n')
    while lines and not lines[-1].strip():
        lines.pop()
    return [x.rstrip() for x in lines]


def extract_rtf(info):
    """Extrae el texto de un RTF (cualquier extensión: .rtf, .doc guardado como RTF, exportes de terminal)."""
    with open(fs_path(info.path), 'rb') as fh:
        data = fh.read(RTF_MAX_BYTES + 1)
    if len(data) > RTF_MAX_BYTES:
        raise ValueError('RTF demasiado grande')
    info.docx_lines = rtf_to_lines(data)
    info.docx_tables = []
    info.encoding = 'rtf'


def extract_docx(info):
    """Extrae el texto de un .docx con zipfile + xml.etree. Cuenta imágenes ignoradas.

    Lanza DamagedDocument si el zip está roto, le falta word/document.xml, este no es XML (1.6.0, D41), tiene los
    datos comprimidos dañados (zlib.error), un método de compresión no soportado (NotImplementedError) o está cifrado
    (RuntimeError)."""
    try:
        with zipfile.ZipFile(fs_path(info.path)) as zf:
            names = zf.namelist()
            info.images_ignored = sum(1 for n in names if n.startswith('word/media/') and not n.endswith('/'))
            if 'word/document.xml' not in names:
                raise DamagedDocument()
            zi = zf.getinfo('word/document.xml')
            if zi.file_size > DOCX_MAX_MEMBER_BYTES:
                raise ValueError('docx demasiado grande')
            data = zf.read('word/document.xml')
        root = ET.fromstring(data)
    except (zipfile.BadZipFile, EOFError, ET.ParseError, zlib.error, NotImplementedError, RuntimeError):
        raise DamagedDocument() from None
    body = root.find(W_NS + 'body')
    lines = []
    tables = []
    if body is not None:
        _docx_body_lines(body, lines, tables)
    info.docx_lines = lines
    info.docx_tables = tables
    info.encoding = 'utf-8 (docx)'
    info.line_endings = 'docx'
    info.ends_with_newline = True


# =============================================================================
# LIMPIEZA DE LÍNEAS (sección 5.3)
# =============================================================================

ANSI_OSC_RE = re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?')
ANSI_CSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
# ESC ( B (juego de caracteres), ESC > / ESC = (teclado de 'less'), CSI cortada al final de la línea, ESC suelto
ANSI_OTHER_RE = re.compile(r'\x1b(?:[()*+\-./][A-Za-z0-9@<=>]|\[[0-?]*[ -/]*$|[@-Z\\-_=>])?')
CONTROL_CHARS_RE = re.compile(r'[\x00-\x07\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]')
PAGER_ERASE_RE = re.compile(r' ?(?:--More--|-- More --|<--- More --->)(?: or \(q\)uit)? ?\x08+ *\x08*')
PAGER_RE = re.compile(
    r'<--- More --->|\s?--More--(?: or \(q\)uit)?\s?|-- More --|Press any key to continue'
    r'(?:\s*\(Q to quit\)|,? or q to quit)?|\(?\b[Qq] to quit\)?')
# 1.5.0 (D27): también ISO 8601 con 'T', fracción y zona ('[2026-12-04T10:43:03Z] '); con zona es referencia de hora
TIMESTAMP_PREFIX_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\] ')


def pager_mark(line):
    """Marca de un paginador en una línea sin limpiar: '' si no hay, 'same' si después de la marca sigue texto en la misma
    línea, 'next' si no."""
    if not ('More' in line or 'Press any key' in line or 'to quit' in line):
        return ''
    line = ANSI_OTHER_RE.sub('', ANSI_CSI_RE.sub('', line))
    marks = list(PAGER_RE.finditer(line))
    if not marks:
        return ''
    return 'same' if CONTROL_CHARS_RE.sub('', line[marks[-1].end():].replace('\x08', '')).strip() else 'next'


def _apply_backspaces(line):
    """Aplica retrocesos: cada \\b borra el carácter anterior."""
    out = []
    for ch in line:
        if ch == '\x08':
            if out:
                out.pop()
        else:
            out.append(ch)
    return ''.join(out)


def clean_line(line, stats):
    """Limpia una línea: ANSI, retrocesos, \\r intermedios, paginadores y marca de tiempo.

    Devuelve (texto_limpio, marca_de_tiempo_o_None). stats es un FileInfo para contar.
    """
    if '﻿' in line:
        line = line.replace('﻿', '')   # BOM de una segunda captura concatenada en el mismo archivo
    if ' ' in line or ' ' in line or ' ' in line:
        # Espacios duros que Word inserta al pegar salidas: se tratan como espacios normales
        line = line.replace(' ', ' ').replace(' ', ' ').replace(' ', ' ')
    if '\x1b' in line:
        new = ANSI_OSC_RE.sub('', line)
        new = ANSI_CSI_RE.sub('', new)
        new = ANSI_OTHER_RE.sub('', new)
        if new != line:
            stats.ansi_removed += 1
        line = new
    if '\x08' in line:
        if 'More' in line:
            line, k = PAGER_ERASE_RE.subn('', line)
            stats.pager_removed += k
        line = _apply_backspaces(line)
    if CONTROL_CHARS_RE.search(line):
        line = CONTROL_CHARS_RE.sub('', line)   # NUL, BEL y otros caracteres de control de la terminal
    if '\r' in line:
        chosen = ''
        for seg in reversed(line.split('\r')):
            if seg.strip():
                chosen = seg
                break
        line = chosen
    if 'More' in line or 'Press any key' in line or 'to quit' in line:
        new, k = PAGER_RE.subn('', line)
        if k:
            stats.pager_removed += k
            line = new.rstrip() if not new.strip() else new
    ts = None
    if line.startswith('['):
        m = TIMESTAMP_PREFIX_RE.match(line)
        if m:
            ts = m.group(1)
            line = line[m.end():]
            stats.timestamps_removed += 1
    return line, ts
