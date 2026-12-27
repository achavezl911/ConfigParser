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
        self.fmc_devices = set()   # los nombres de los equipos de sus eventos del FMC; Run.equipo_de dice cuáles son
        self.images_ignored = 0
        self.message = ''
        self.kind = ''          # text, docx, fmc_csv, ...
        self.rows = 0
        self.ansi_removed = 0
        self.pager_removed = 0
        self.pager_widths = None   # 1.8.0: espacios con que el equipo sobrescribe su marca (ancho_paginador)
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
        self.unread = []           # 1.8.0 (D-69): lo que un Word o RTF trae y no se leyó (textos fijos)
        self.header_images = 0     # 1.8.0 (D-69): imágenes que solo usa el encabezado o pie: a run.log, sin aviso


# 1.8.0 (D-70): por qué algo de la carpeta de entrada no se leyó. Una fila de files.csv por archivo o carpeta.
HIDDEN_FILE_MESSAGE = ('Hidden file: not read. If it is a capture, remove its hidden attribute or the leading dot of '
                       'its name and run again.')
HIDDEN_FOLDER_MESSAGE = ('Hidden folder: the files inside were not read. If they are captures, copy them to a visible '
                         'folder and run again.')
LINKED_FOLDER_MESSAGE = ('Link to another folder: not followed, the files inside were not read. Copy the folder itself '
                         'and run again.')
CLOSED_FOLDER_MESSAGE = ('Folder that could not be opened: the files inside were not read. Check its permissions and '
                         'run again.')
# Archivos ocultos que crean el sistema, git u Office: no son capturas y no se listan
SYSTEM_FILES = frozenset(('desktop.ini', 'thumbs.db', 'ehthumbs.db', '.ds_store', '.localized', '.directory',
                          '.gitkeep', '.gitignore', '.gitattributes'))
OFFICE_LOCK_MAX_BYTES = 1024   # '~$x.docx' solo guarda quién tiene abierto el documento (menos de 200 bytes)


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


def _is_system_file(path, name):
    """Un archivo oculto que no puede ser una captura: vacío, del sistema, de git o el candado de un Office abierto."""
    low = name.lower()
    try:
        size = os.stat(fs_path(path)).st_size
    except OSError:
        size = None
    return (size == 0 or low in SYSTEM_FILES or low.startswith('._') or
            (low.startswith('~$') and size is not None and size <= OFFICE_LOCK_MAX_BYTES))


def _holds_files(folder):
    """True si bajo la carpeta hay algún archivo que pudiera ser una captura, o si no se puede saber."""
    errors = []
    for root, _dirs, files in os.walk(folder, onerror=errors.append):
        if any(not _is_system_file(os.path.join(root, f), f) for f in files):
            return True
    return bool(errors)


def _plain_path(path):
    """Quita el prefijo de ruta larga de Windows que pone fs_path."""
    if path.startswith('\\\\?\\UNC\\'):
        return '\\\\' + path[8:]
    return path[4:] if path.startswith('\\\\?\\') else path


def _walk_folder(top, output_dir, found, omitted):
    """Agrega a found (nombre, ruta) de cada archivo legible bajo top y a omitted (nombre, ruta, motivo) de lo demás."""
    def name_of(plain):
        rel = os.path.relpath(plain, top).replace(os.sep, '/')
        return os.path.basename(top) if rel == '.' else rel

    def closed(error):
        plain = _plain_path(error.filename or top)
        omitted.append((name_of(plain) + '/', plain, CLOSED_FOLDER_MESSAGE))

    for root, dirs, files in os.walk(fs_path(top), onerror=closed):
        kept = []
        for d in sorted(dirs):
            full = os.path.join(root, d)
            plain = _plain_path(full)
            if _is_within(plain, output_dir):
                continue   # la salida del programa no es una entrada
            if _is_hidden(full, d):
                if _holds_files(full):
                    omitted.append((name_of(plain) + '/', plain, HIDDEN_FOLDER_MESSAGE))
            elif _is_link_or_junction(plain):   # no se siguen enlaces ni uniones (bucles, salidas a otras carpetas)
                omitted.append((name_of(plain) + '/', plain, LINKED_FOLDER_MESSAGE))
            else:
                kept.append(d)
        dirs[:] = kept
        for f in sorted(files):
            full = os.path.join(root, f)
            plain = _plain_path(full)
            if not _is_hidden(full, f):
                found.append((name_of(plain), plain))
            elif not _is_system_file(full, f):
                omitted.append((name_of(plain), plain, HIDDEN_FILE_MESSAGE))


def discover_inputs(paths, output_dir, omitted=None, tapar=str):
    """Recorre archivos y directorios (recursivo). Devuelve [(nombre, ruta)] ordenado, sin lo que no se lee: archivos y
    carpetas ocultos, enlaces a carpetas y carpetas que no se dejan abrir.

    1.8.0 (D-70): si se pasa la lista omitted, le agrega un FileInfo por cada uno, con su estado y su motivo. tapar quita
    del nombre la clave que lleve (C-05): de aquí sale el único nombre que se escribe, también el de lo omitido."""
    found = []
    not_read = []
    for p in paths:
        ap = os.path.abspath(p)
        if os.path.isdir(fs_path(ap)):
            if _is_within(output_dir, ap) and os.path.normcase(ap) == os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('The input folder cannot be the same as --output.')
            if _is_within(ap, output_dir) and os.path.normcase(ap) != os.path.normcase(os.path.abspath(output_dir)):
                raise FatalError('An input folder is inside --output; use another output folder.')
            _walk_folder(ap, output_dir, found, not_read)
        elif os.path.isfile(fs_path(ap)):
            if _is_within(ap, output_dir):
                raise FatalError('An input file is inside --output; use another output folder.')
            found.append((os.path.basename(ap), ap))
        else:
            raise FatalError('The given input does not exist (%s).' % tapar(os.path.basename(ap)))
    seen = {}

    def unique_name(name):
        name = tapar(name).replace(';', '_')   # ';' separa referencias archivo:línea en las tablas
        key = name.lower()
        seen[key] = seen.get(key, 0) + 1
        if seen[key] == 1:
            return name
        base, ext = os.path.splitext(name)
        return '%s__%d%s' % (base, seen[key], ext)

    def order(x):
        return x[0].lower(), x[0]

    result = [(unique_name(name), path) for name, path in sorted(found, key=order)]
    if omitted is not None:   # después: el nombre de un archivo leído no depende de los que no se leyeron
        for name, path, message in sorted(not_read, key=order):
            info = FileInfo(unique_name(name), path)
            info.status, info.message = 'skipped_unsupported', message
            if message == HIDDEN_FILE_MESSAGE:   # las demás filas son carpetas: 0
                try:
                    info.size = os.stat(fs_path(path)).st_size
                except OSError:
                    pass
            omitted.append(info)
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
    total = bad = crlf = lf = cr = other = 0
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
                other += sum(text.count(c) for c in OTHER_BREAKS)
                last_char = text[-1]
            if final:
                break
    if pending_cr:
        cr += 1
        last_char = '\r'
    return {'total': total, 'bad': bad, 'crlf': crlf, 'lf': lf, 'cr': cr, 'other': other,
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
    if info.line_endings != 'CR' and (stats['cr'] or stats['other']) and \
            any(len(split_line(line)) > 1 for line, _ended in _physical_lines(info)):
        info.line_endings = 'mixed'   # 1.8.0 (D-71)
    info.ends_with_newline = stats['ends_with_newline']
    if stats['total'] and stats['bad'] / float(stats['total']) > 0.01:
        return False
    return True


# 1.8.0 (D-71): lo que también termina una línea, además de '\n' y '\r\n': VT, FF, NEL y los separadores de Unicode.
# Un CR suelto, solo si lo que sigue no sobrescribe la línea (split_line)
OTHER_BREAKS = u'\x0b\x0c\x85\u2028\u2029'
_BREAK_RE = re.compile(u'([\r\n%s])' % OTHER_BREAKS)
_ERASE_FIRST_RE = re.compile(r'(?:\x1b\[[0-?]*[ -/]*[@-~])*?\x1b\[[0-2]?[KJ]')   # tras el CR, borra lo que había
_ERASE_LAST_RE = re.compile(r'\x1b\[[12]K\s*$')   # antes del CR, borra la línea que acaba de escribir
_PROMPT_START_RE = re.compile(r'[\w\[<(>]\S{0,80}? ?[#>$\]] ?')


def _seen(text):
    """Lo que se ve de un tramo: sin secuencias de la terminal, caracteres de control ni el sello de la herramienta."""
    if '\x1b' in text:
        text = ANSI_OTHER_RE.sub('', ANSI_CSI_RE.sub('', ANSI_OSC_RE.sub('', text)))
    return _quita_sello(CONTROL_CHARS_RE.sub('', text.replace('\x08', '')))[1]


def split_line(line):
    """1.8.0 (D-71): las líneas que hay en una línea del archivo. Casi siempre es una.

    Un CR suelto no la termina si lo que sigue se escribe encima: detrás de la marca de un paginador, si el equipo la
    borró (con espacios o con una secuencia) o si vuelve a escribir el mismo prompt con su comando más completo. En la
    duda la termina: sobra una línea, pero no se pierde ninguna. VT, FF y los demás bajan de línea: siempre
    la terminan."""
    if not _BREAK_RE.search(line):
        return [line]
    parts = _BREAK_RE.split(line)
    out, now, erased = [], parts[:1], False   # now: los tramos de la línea en curso
    before = _seen(parts[0]).strip()          # lo último que se ve en ella
    for sep, text in zip(parts[1::2], parts[2::2]):
        after = _seen(text)
        if sep != '\r':
            if after.strip():
                if before:
                    out.append(''.join(now))
                now, before, erased = [text], after.strip(), False
            continue
        erased = erased or bool(_ERASE_FIRST_RE.match(text) or _ERASE_LAST_RE.search(now[-1])) or \
            not after.strip() and len(after) >= len(before) > 0
        if after.strip() and before and not erased and PAGER_RE.sub('', before).strip() and \
                not (_PROMPT_START_RE.match(before) and after.startswith(before)):
            out.append(''.join(now))
            now = [text]
        else:
            now += [sep, text]
        if after.strip():
            before, erased = after.strip(), False
    return out + [''.join(now)]


def _physical_lines(info):
    """(texto, terminó_en_salto) de cada línea del archivo, con el fin de línea que más usa."""
    newline = '\r' if info.line_endings == 'CR' else '\n'
    with open(fs_path(info.path), 'rb') as fb:
        tw = io.TextIOWrapper(fb, encoding=info.codec, errors='replace', newline=newline)
        for line in tw:
            ended = line.endswith(newline)
            if ended:
                line = line[:-1]
            if newline == '\n' and line.endswith('\r'):
                line = line[:-1]
            yield line, ended


def iter_file_lines(info):
    """Itera (número_de_línea, texto, terminó_en_salto) en flujo, normalizando finales a \\n.

    1.8.0 (D-71): lo que separa un CR suelto, un VT o un FF son líneas, cada una con su número."""
    lines = _physical_lines(info) if info.docx_lines is None else ((line, True) for line in info.docx_lines)
    n = 0
    for line, ended in lines:
        parts = split_line(line)
        for part in parts[:-1]:
            n += 1
            yield n, part, True
        n += 1
        yield n, parts[-1], ended


W_NS = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
MC_ALTERNATE = '{http://schemas.openxmlformats.org/markup-compatibility/2006}AlternateContent'
# Envolturas de un párrafo, una tabla, una fila o una celda: se lee lo de dentro como si no estuvieran
DOCX_WRAPPERS = frozenset(W_NS + t for t in ('sdt', 'sdtContent', 'customXml', 'smartTag', 'ins', 'moveTo'))
# Partes de un .docx con texto que no es el cuerpo del documento
DOCX_SIDE_PART_RE = re.compile(r'^word/(?:header|footer|footnotes|endnotes|comments)\d*\.xml$')
# 1.8.0 (D-69): lo que un Word o RTF trae y no se lee. El de las imágenes es el mismo texto que pone corrida.py.
UNREAD_IMAGES = '%d image(s) ignored: a screenshot is not processed; ask for the output as text.'
UNREAD_FILES = '%d embedded file(s) not read: open each one and save its content as text (.txt).'
UNREAD_LINES = ('%d command(s) not read because they are in the same table row or line as other text: paste the output '
                'as plain text, one line per paragraph.')
DOCX_RELS_RE = re.compile(r'^word/_rels/(?:((?:header|footer)\d*)|.+)\.xml\.rels$')
DOCX_MEDIA_RE = re.compile(r'Target="(?:/word/)?(media/[^"]+)"')
UNREAD_SIDE_PARTS = ('%d command(s) in headers, footers, footnotes or comments not read: move the output to the body '
                     'of the document.')
# Un prompt con su comando, para saber qué quedó sin leer (quien reconoce los prompts es segmentacion.py)
PROMPT_COMMAND = (r'(?:[!*]?[\w\[(][\w.@:~/()\[\]\-]*(?: \([\w.\-]+\))? ?[#>$]|>|\[[^\]\s]+\]\[[^\]\s]+\][^:\s]*:) ?'
                  r'(?:do )?(?:sh(?:ow?)? +[a-z]|display +[a-z]|pfctl +-|ifconfig\b|netstat +-|/[a-z]+ [a-z])')
PROMPT_LINE_RE = re.compile(r'^\s*' + PROMPT_COMMAND)
PROMPT_AFTER_TAB_RE = re.compile(r'\t *' + PROMPT_COMMAND)


def _docx_alternative(element):
    """Word guarda un cuadro de texto dos veces: el dibujo (mc:Choice) y su copia para versiones viejas (mc:Fallback).
    Se lee una sola, la que trae más texto; si son iguales, la primera."""
    return max(element, key=lambda b: sum(len(t.text or '') for t in b.iter(W_NS + 't')), default=())


def _docx_children(element):
    """Hijos de un elemento, en orden, sin las envolturas y con una sola de las alternativas de mc:AlternateContent."""
    for child in element:
        if child.tag in DOCX_WRAPPERS:
            yield from _docx_children(child)
        elif child.tag == MC_ALTERNATE:
            yield from _docx_children(_docx_alternative(child))
        else:
            yield child


def _docx_paragraph(p):
    """(texto, cuadros de texto) de un párrafo w:p: w:t, w:tab -> tabulador, w:br/w:cr -> salto de línea. Los cuadros
    (w:txbxContent) van aparte, en orden, para leerlos por párrafos."""
    parts = []
    boxes = []
    pending = [p]
    while pending:
        el = pending.pop()
        tag = el.tag
        if tag == W_NS + 'txbxContent':
            boxes.append(el)
            continue
        if tag == W_NS + 'pPr':
            continue   # formato: sus w:tab son topes de tabulación, no texto
        if tag == MC_ALTERNATE:
            pending.extend(reversed(list(_docx_alternative(el))))
            continue
        if tag == W_NS + 't':
            parts.append(el.text or '')
        elif tag == W_NS + 'tab':
            parts.append('\t')
        elif tag in (W_NS + 'br', W_NS + 'cr'):
            parts.append('\n')
        elif tag == W_NS + 'noBreakHyphen':
            parts.append('-')   # 1.2.5: guion no separable de Word ('C9200L-48P' no pierde el guion)
        pending.extend(reversed(list(el)))
    return ''.join(parts), boxes


def _docx_body_lines(element, out, tables):
    """Recorre el cuerpo, una celda o un cuadro de texto, en orden: una línea por párrafo; las tablas, aparte."""
    for child in _docx_children(element):
        if child.tag == W_NS + 'p':
            text, boxes = _docx_paragraph(child)
            if text.strip() or not boxes:
                out.extend(text.split('\n'))
            for box in boxes:   # captura pegada en un cuadro de texto: una línea por párrafo del cuadro
                _docx_body_lines(box, out, tables)
        elif child.tag == W_NS + 'tbl':
            _docx_table_lines(child, out, tables)


def _filled(lines):
    """Cuántas líneas tienen texto."""
    return sum(1 for x in lines if x.strip())


def _docx_rows(tbl):
    """Filas de una tabla: en cada una, una pareja (líneas, tablas de dentro) por celda."""
    rows = []
    for tr in _docx_children(tbl):
        if tr.tag != W_NS + 'tr':
            continue
        cells = []
        for tc in _docx_children(tr):
            if tc.tag == W_NS + 'tc':
                lines, inner = [], []
                _docx_body_lines(tc, lines, inner)
                cells.append((lines, inner))
        rows.append(cells)
    return rows


def _by_cell(rows, i):
    """True si la fila i se lee celda por celda; False si es una fila de datos, que va en una sola línea.

    Celda por celda: la fila que tiene una celda de dos líneas o más (una captura pegada) y la que tiene un comando con
    su prompt. Esta última no, si la fila siguiente es de datos: entonces cada fila trae una línea de la captura (con su
    número al lado) y no se sabe leer; _unread_notes la cuenta."""
    def text(cells):
        return any(_filled(lines) > 1 for lines, _inner in cells)

    def command(cells):
        return any(PROMPT_LINE_RE.match(x) for lines, _inner in cells for x in lines)

    if text(rows[i]):
        return True
    if not command(rows[i]):
        return False
    after = rows[i + 1] if i + 1 < len(rows) else []
    return text(after) or command(after) or sum(1 for lines, _inner in after if _filled(lines)) < 2


def _docx_table_lines(tbl, out, tables):
    """Una tabla (1.8.0, D-69): cada fila, celda por celda y por párrafos, o en una línea con tabuladores (_by_cell).

    Agrega a tables (línea donde empieza, filas), con una fila por línea escrita: las celdas en la primera línea de
    la fila y [] en las demás. Así corrida.process_docx_fmc_tables vacía justo las líneas de una tabla del FMC."""
    start = len(out)
    marks = []
    rows = _docx_rows(tbl)
    for i, cells in enumerate(rows):
        texts = [' '.join(x for x in lines if x) for lines, _inner in cells]
        if _by_cell(rows, i):
            for lines, inner in cells:
                tables.extend((len(out) + first, inner_rows) for first, inner_rows in inner)
                out.extend(lines)
        else:
            out.append('\t'.join(texts))
        written = len(out) - start - len(marks)
        if written:
            marks.append(texts)
            marks.extend([] for _ in range(written - 1))
    tables.append((start, marks))


def _docx_side_commands(zf, names):
    """Cuántos comandos con prompt hay en encabezados, pies, notas y comentarios, que no se leen. Una parte ilegible
    cuenta como uno: no se sabe qué trae."""
    n = 0
    for name in names:
        if not DOCX_SIDE_PART_RE.match(name):
            continue
        try:
            if zf.getinfo(name).file_size > DOCX_MAX_MEMBER_BYTES:
                raise ValueError('docx demasiado grande')
            lines = []
            for p in ET.fromstring(zf.read(name)).iter(W_NS + 'p'):
                lines.extend(_docx_paragraph(p)[0].split('\n'))
            n += sum(1 for x in lines if PROMPT_LINE_RE.match(x))
        except (zipfile.BadZipFile, EOFError, ET.ParseError, zlib.error, NotImplementedError, RuntimeError, ValueError):
            n += 1
    return n


def _docx_header_images(zf, names):
    """Cuántas imágenes usan solo los encabezados y pies (un logotipo). Las demás, también las que nadie dice usar, son
    del cuerpo."""
    header, body = set(), set()
    for name in names:
        m = DOCX_RELS_RE.match(name)
        if m and zf.getinfo(name).file_size <= DOCX_MAX_MEMBER_BYTES:
            used = DOCX_MEDIA_RE.findall(zf.read(name).decode('utf-8', 'replace'))
            (header if m.group(1) else body).update('word/' + x for x in used)
    return len((header - body).intersection(names))


def _unread_notes(images, files, lines, side=0):
    """Textos de lo que un Word o RTF trae y no se leyó (FileInfo.unread)."""
    apart = sum(1 for x in lines if PROMPT_AFTER_TAB_RE.search(x) or ('\t' in x.strip() and PROMPT_LINE_RE.match(x)))
    return [text % n for text, n in ((UNREAD_IMAGES, images), (UNREAD_FILES, files), (UNREAD_LINES, apart),
                                     (UNREAD_SIDE_PARTS, side)) if n]


RTF_SKIP_DESTINATIONS = frozenset((
    'fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'header', 'footer', 'headerl', 'headerr', 'headerf',
    'footerl', 'footerr', 'footerf', 'listtable', 'listoverridetable', 'rsidtbl', 'generator', 'xmlnstbl',
    'themedata', 'colorschememapping', 'datastore', 'latentstyles', 'object', 'fldinst', 'filetbl', 'revtbl',
    'operator', 'author', 'title', 'company', 'pgdsctbl', 'mmathPr', 'nonshppict', 'shprslt'))
# 1.8.0 (D-69): destinos ignorables (\*) que sí se leen: la forma con su cuadro de texto y la imagen, que se cuenta.
# 'nonshppict' y 'shprslt' son su copia para programas viejos.
RTF_READ_DESTINATIONS = frozenset(('shpinst', 'shppict', 'do'))
RTF_TEXT_BOXES = frozenset(('shptxt', 'dptxbxtext'))
RTF_PROPERTY = 2   # dentro de una propiedad de la forma ({\sp …}): no se lee, pero su imagen se cuenta
RTF_SPECIAL = {'bullet': '\u2022', 'emdash': '\u2014', 'endash': '\u2013', 'lquote': '\u2018', 'rquote': '\u2019',
               'ldblquote': '\u201c', 'rdblquote': '\u201d', 'emspace': ' ', 'enspace': ' ', 'qmspace': ' '}
RTF_MAX_BYTES = 64 * 1024 * 1024
RTF_MAX_DEPTH = 1000   # 1.6.0 (D41): un RTF real no anida tantos grupos; más es un documento dañado


class DamagedDocument(Exception):
    """1.6.0 (D41): el .docx o .rtf no se puede leer (zip roto, sin word/document.xml, XML inválido, grupos RTF
    sin cerrar o anidados de más). Sin texto: el motivo es fijo y no cita la entrada."""


def rtf_to_lines(data, unread=None):
    """Texto plano de un RTF (Word, WordPad, MobaXterm, SecureCRT...), solo con la biblioteca estándar.

    Respeta \\par/\\line (salto de línea), \\tab, \\'hh (página de códigos del documento), \\uN con su
    carácter alternativo, y descarta tablas de fuentes y colores, imágenes y destinos ignorables (\\*).
    1.8.0 (D-69): un cuadro de texto se lee en sus propias líneas; unread, si se pasa, cuenta las imágenes ('pict') y
    los archivos incrustados ('object') que no se leen.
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
    boxes = []            # profundidad de los cuadros de texto abiertos
    row = 0               # dónde empieza en out la fila de la tabla, y dónde termina cada celda
    cells = []
    while i < n:
        ch = text[i]
        if ch == '{':
            if len(stack) >= RTF_MAX_DEPTH:
                raise DamagedDocument()
            stack.append((skip, uc))
            i += 1
            continue
        if ch == '}':
            if boxes and boxes[-1] == len(stack):
                boxes.pop()
                out.append('\n')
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
            if word in RTF_READ_DESTINATIONS:
                skip = stack[-1][0] if stack else False   # como el grupo que lo contiene, aunque lleve \*
                continue
            if word in RTF_SKIP_DESTINATIONS:
                if unread is not None and word in ('pict', 'object') and skip is not True:
                    unread[word] = unread.get(word, 0) + 1
                skip = True
                continue
            if skip:
                continue
            if word == 'sp':
                skip = RTF_PROPERTY
                continue
            if word in RTF_TEXT_BOXES:
                boxes.append(len(stack))
                if out and out[-1] != '\n':
                    out.append('\n')
                continue
            if word == 'trowd' and not cells:
                row = len(out)
            elif word == 'row':
                starts = [row] + [x + 1 for x in cells]
                if any(_filled(''.join(out[a:b]).split('\n')) > 1 for a, b in zip(starts, cells)):
                    for x in cells:   # 1.8.0 (D-69): una celda con una captura pegada: cada celda, en sus líneas
                        out[x] = '\n'
                out.append('\n')
                row, cells = len(out), []
            elif word in ('par', 'line', 'sect', 'page', 'nestcell'):
                out.append('\n')
            elif word in ('tab', 'cell'):
                if word == 'cell':
                    cells.append(len(out))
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
    unread = {}
    info.docx_lines = rtf_to_lines(data, unread)
    info.images_ignored = unread.get('pict', 0)
    info.unread = _unread_notes(info.images_ignored, unread.get('object', 0), info.docx_lines)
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
            info.header_images = _docx_header_images(zf, names)
            info.images_ignored = sum(1 for n in names if n.startswith('word/media/') and not n.endswith('/')) - \
                info.header_images
            if 'word/document.xml' not in names:
                raise DamagedDocument()
            zi = zf.getinfo('word/document.xml')
            if zi.file_size > DOCX_MAX_MEMBER_BYTES:
                raise ValueError('docx demasiado grande')
            data = zf.read('word/document.xml')
            side = _docx_side_commands(zf, names)
        root = ET.fromstring(data)
    except (zipfile.BadZipFile, EOFError, ET.ParseError, zlib.error, NotImplementedError, RuntimeError):
        raise DamagedDocument() from None
    body = root.find(W_NS + 'body')
    lines = []
    tables = []
    if body is not None:
        _docx_body_lines(body, lines, tables)
    files = sum(1 for n in names if n.startswith('word/embeddings/') and not n.endswith('/'))
    files += sum(1 for tag in ('altChunk', 'subDoc') for _ in root.iter(W_NS + tag))
    info.unread = _unread_notes(info.images_ignored, files, lines, side)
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
PAGER_ERASE_RE = re.compile(r' ?(?:--More--|-- More --|<--- More --->)(?: or \(q\)uit)? ?(\x08+)( *)(\x08*)')
PAGER_RE = re.compile(
    r'<--- More --->|\s?--More--(?: or \(q\)uit)?\s?|-- More --|-- \[Q quit\|[^\]]*\]|'
    r'Press any key to continue(?:\s*\(Q to quit\)|,? or q to quit)?|\(?\b[Qq] to quit\)?')
PAGER_QUIT_RE = re.compile(r'\s*(?:[qQ]|\^C)\s*$')   # lo que se teclea para salir del paginador
PAGER_OVERWRITE = 8   # con menos espacios que estos tras la marca, el equipo no escribió encima: son sangría
# Mensaje de consola (syslog de Cisco y Dell) intercalado en una salida: '%XXX-n-YYY:' con su sello delante, si lo trae
SYSLOG_LINE_RE = re.compile(
    r'^\s*(?:<\d+>\s*)?(?:\d\w*:\s*)*'
    r'(?:(?:[*.]?[\w.\-/\[\]]+:\s*){0,3}[*.]?(?:(?:\d{4}\s+)?[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+|\d{4}-\d\d-\d\d[T ])'
    r'\d{1,2}:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?(?:\s+[\w.\-/]+){0,3}\s*(?::\s*)?(?:[\w.\-/\[\]]+:\s*){0,2})?'
    r'(?:%\$ VDC-\S+ %\$\s+)?(?:%[\w\-]+:\w+\s+)?%[A-Z]\w*(?:-\w+)*-[0-7]-\w+\s?:')
# 1.5.0 (D27): también ISO 8601 con 'T', fracción y zona ('[2026-12-04T10:43:03Z] '); con zona es referencia de hora
TIMESTAMP_PREFIX_RE = re.compile(r'^\[(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\] ?')


def _quita_sello(line):
    """(sello, línea sin él). El sello lo pone el programa que graba, no el equipo: se quita antes de mirar la línea, porque
    una marca de paginador entre los dos se lleva el espacio que los separa y el sello quedaría pegado al texto."""
    m = TIMESTAMP_PREFIX_RE.match(line) if line.startswith('[') else None
    return (m.group(1), line[m.end():]) if m else (None, line)


def _has_pager(line):
    return 'More' in line or 'Press any key' in line or 'to quit' in line or '[Q quit' in line


def _cursor(m):
    """Lo que una secuencia CSI le hace a la marca del paginador: '\r' si regresa el cursor, '\v' si borra, '' si nada."""
    seq = m.group(0)
    return '\r' if seq[-1] in 'DG' else '\r\v' if seq[-2:] in ('1K', '2K') else '\v' if seq[-1] in 'KJ' else ''


# Detrás de la marca: el equipo regresó el cursor y borró o escribió encima. Un '\r' al final de la línea no borra nada
_PAGER_ERASED_RE = re.compile(r' *(?:\x08|\r+[^\r]| {%d})' % PAGER_OVERWRITE)


def pager_mark(line):
    """Qué siguió a la última marca de un paginador, en una línea sin limpiar (docs/ARQUITECTURA.md §16.2):

    ''      no hay marca, o el equipo la borró y no escribió nada más en esa línea: la salida siguió.
    'same'  después de la marca sigue texto en la misma línea. Si es salida, la salida siguió; si es el prompt, se cortó.
    'next'  la marca se quedó en la pantalla, o detrás está la tecla con que se salió ('q', '^C'): solo una línea con texto
            después prueba que la salida siguió."""
    if not _has_pager(line):
        return ''
    line = _quita_sello(ANSI_OTHER_RE.sub('', ANSI_CSI_RE.sub(_cursor, line)).lstrip('\r\v'))[1]
    marks = list(PAGER_RE.finditer(line))
    if not marks:
        return ''
    start, end = marks[-1].start(), marks[-1].start() + len(marks[-1].group(0).rstrip())
    rest = CONTROL_CHARS_RE.sub('', line[end:].replace('\x08', '')).strip()
    if rest:
        return 'next' if PAGER_QUIT_RE.match(rest) else 'same'
    # con texto delante, la marca no estaba en su línea: borrarla no dice que la salida siguió
    alone = not CONTROL_CHARS_RE.sub('', line[:start].replace('\x08', '')).strip()
    return '' if alone and _PAGER_ERASED_RE.match(line, end) else 'next'


def _pager_spaces(line):
    """Cada marca de la línea, con los espacios que la siguen: (inicio, fin, marca sin espacios al final, cuántos)."""
    for m in PAGER_RE.finditer(line):
        mark = m.group(0).rstrip()
        end = m.start() + len(mark)
        yield m.start(), end, mark, len(line) - end - len(line[end:].lstrip(' '))


_PROMPT_LIKE_RE = re.compile(r'[\w.\-/@~:()\[\]]*[#>$](?: ?[a-z]|\s*$)')


def _anchos_encima(mark, veces):
    """Con cuántos espacios escribe encima de su marca un equipo: 9 (IOS con retrocesos) u 11 (IOS con retorno de carro) si
    la marca trae su espacio delante; 8 si no lo trae (NX-OS), o también 9 y 11 si se repite, porque pudo perderlo al
    copiar; en las demás, lo que mide la marca."""
    if mark.lstrip(' ') != '--More--':
        return (len(mark),)
    return (9, 11) if mark[0] == ' ' else (8, 9, 11) if veces > 1 else (8,)


def _marks(line):
    """Cada marca que ancho_paginador mide: (fin, marca, espacios que la siguen). Una marca con retrocesos y luego espacios,
    sin volver a retroceder, se mide por sus retrocesos."""
    if '\x08' not in line:
        return [(end, mark, n) for _start, end, mark, n in _pager_spaces(line)]
    return [(m.start(2), m.group(1), len(m.group(2))) for m in PAGER_ERASE_RE.finditer(line) if not m.group(3)]


def ancho_paginador(lines):
    """{marca: espacios detrás de ella que son suyos} para las marcas de un archivo que perdió los retrocesos. Los demás son
    sangría de la línea, y esa sangría decide a qué sección pertenece.

    Deciden todas las marcas iguales del archivo: si una trae menos espacios que los de escribir encima, ese equipo no escribe
    encima. Si no, gana el ancho que deja más líneas con una sangría como la de sus vecinas; si ninguno gana, el menor: ante la
    duda, los espacios son sangría."""
    seen, before, waiting = {}, 0, []
    for _lineno, line, _ended in lines:
        if '\x1b' in line:
            line = ANSI_CSI_RE.sub('', line)
        line = _quita_sello(line)[1].rstrip('\r').replace('\xa0', ' ')
        if not line.strip():
            continue
        if not _has_pager(line):
            before = len(line) - len(line.lstrip(' '))
            for near in waiting:
                near.add(before)
            waiting = []
            continue
        if '\r' in line:
            continue
        for end, mark, n in _marks(line):
            text = line[end + n:]
            if not text or PAGER_QUIT_RE.match(text):
                continue
            near = {0}
            if not _PROMPT_LIKE_RE.match(text):   # un prompt no tiene sangría
                near = {before}
                waiting.append(near)
            seen.setdefault(mark, []).append((n, near))
    widths = {}
    for mark, cases in seen.items():
        least, over = min(n for n, _near in cases), _anchos_encima(mark, len(cases))
        # sin escribir encima: el espacio con que termina la marca, si lo trae
        own = [1] if mark == ' --More--' else [0, 1] if '--More--' in mark else [0]
        fits = [w for w in own + list(over) if w <= least] or [least]
        usual = int(mark.endswith('(q)uit'))   # con cuántos espacios termina esa marca: decide el empate
        votes = dict((w, [_encaja(n - w, near) for n, near in cases]) for w in fits)
        if len(cases) == 1:   # con una sola marca, parecerse no basta para decir que escribió encima
            votes.update((w, [0]) for w in over if votes.get(w) == [1])
        widths[mark] = max(fits, key=lambda w: (sum(votes[w]), w == usual, -w))
    return widths


def _encaja(indent, near):
    """2 si es la sangría de una línea vecina o, en una configuración, está entre las dos o sale un nivel; 1 si está a un
    nivel de alguna; 0 si no se parece. Una configuración no pasa de 6 espacios."""
    if indent in near or max(near) <= 6 and min(near) - 2 <= indent <= max(near):
        return 2
    return int(indent <= 6 and min(abs(indent - x) for x in near) <= 2)


def quita_paginador(line, widths=None):
    """Quita cada marca y solo los espacios que son de ella: los demás son sangría de la línea. widths: el resultado de
    ancho_paginador. Devuelve (texto, cuántas marcas)."""
    out, pos, k = '', 0, 0
    for start, end, mark, n in _pager_spaces(line):
        own = (widths or {}).get(mark, int(mark == ' --More--' or mark.endswith('(q)uit')))
        out += line[pos:start]
        pos = end + min(n, own)
        k += 1
    return out + line[pos:], k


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
    ts, line = _quita_sello(line)
    if '\x08' in line:
        if 'More' in line:
            # sin un segundo grupo de retrocesos, los espacios pueden ser sangría de la línea
            widths = getattr(stats, 'pager_widths', None) or {}
            line, k = PAGER_ERASE_RE.subn(lambda m: '' if m.group(3) else m.group(2)[widths.get(m.group(1), 0):], line)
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
        otro, line = _quita_sello(chosen)
        ts = otro or ts
    if _has_pager(line):
        new, k = quita_paginador(line, getattr(stats, 'pager_widths', None))
        if k:
            stats.pager_removed += k
            otro, resto = _quita_sello(new.lstrip(' '))   # un sello detrás de la marca
            ts, new = otro or ts, resto if otro else new
            line = '' if not new.strip() or PAGER_QUIT_RE.match(new) else new
    if ts is None:
        ts, line = _quita_sello(line)
    if ts is not None:
        stats.timestamps_removed += 1
    return line, ts
