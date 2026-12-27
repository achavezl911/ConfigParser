# -*- coding: utf-8 -*-
"""Documentos de la 1.6.1 (161-G; DISENO_DIAGNOSTICO_161.md D84 y D85, DISENO_PARCHES_161.md §4 y §5; EN-H).

  - La guía de campo tiene las secciones de D84 en inglés («Applying a patch», «Half-applied patch: do not copy anything
    over it», «If something fails», «Reinstall without losing data», la que citan los mensajes de copia dañada), las
    de EN-H (reinstalación de esta versión, captura con scripts, opciones), la nota de D85 y una tabla con cada código
    de motor/motivos.py (PRE, CFG, COR y PAR), una fila por código, con su descripción tal como está en el catálogo y
    qué hacer.
  - Ningún documento del kit ni de docs/ conserva los textos viejos: «vuelva a copiar la carpeta» (o el kit) ni una
    línea de consola citada como «ERROR: …» o «Aviso: …» sin código. EN-H: los documentos del kit y README.md no citan
    los textos de la consola en español (VIEJOS_ES).
  - EN-H: cada frase de CITAS (lista cerrada: textos del programa citados en README.txt y en la guía) está en uno de
    esos dos documentos y su fragmento está en un literal del código (ast, con las concatenaciones ya unidas) o en un
    lanzador.
  - Las garantías de docs/ARQUITECTURA.md §3 y docs/CONTEXTO_IA.md §7 son la misma lista de 12, con la misma
    numeración; la 1, la 4, la 5 y la 12 dicen lo que fija el diseño.
  - EN-I (AUD-07): el producto, las herramientas y los lanzadores no citan DISENO_*.md; cada D66–D85 que citan está
    en la tabla de docs/ARQUITECTURA.md §19, que no trae IP, rutas absolutas, correos ni direcciones.
"""

import ast
import glob
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import motivos  # noqa: E402
from motor import previa  # noqa: E402

GUIA = 'docs/GUIA_CAMPO.md'
DEL_KIT = ('README.txt', 'config/README.txt', GUIA, 'docs/CONSTANCIA_CIFRADO.txt', 'parche/PARCHE.plantilla.txt')
VIEJOS = re.compile(r'(?i)vuelva a copiar la carpeta|volver a copiar (?:la carpeta|el kit)|[«"]ERROR: |[«"]Aviso: '
                    r'|Integridad de la copia: no verificada')
# EN-H: textos de la consola de antes de EN-D a EN-G que los documentos del kit citaban
VIEJOS_ES = re.compile(r'ERROR interno|Procesando archivo|LEEME\.txt:302|LISTO|CIERRE DE SITIO|REPARAR|\bSEGUIR\b'
                       r'|Cifrado: |Aviso \[|Reinstalar sin perder datos|seudonimizar = si|Verificación de secretos')
FILA = re.compile(r'^\| ((?:PRE|CFG|COR|PAR)-[0-9]{2}) \| ([^|]+) \| ([^|]+) \|$', re.M)
SECCIONES = ('Applying a patch', 'Half-applied patch: do not copy anything over it', 'If something fails',
             'Reinstall without losing data', 'Installing this version in place of an earlier folder',
             'Capturing with scripts', 'Run options (`options.ini`)', 'Reason codes')

# EN-H: (frase citada en README.txt o en la guía, fragmento de un literal del código o de un lanzador). Lista cerrada.
CITAS = (
    ('READY: this computer can process.', 'READY: this computer can process.'),
    ('Encryption: export.zip.age (1 recipient)', 'Encryption: export.zip.age (%d %s)'),
    ('Encryption: export.zip.age (2 recipients)', 'Encryption: export.zip.age (%d %s)'),
    ('Encryption: no (there is no config/age_recipients.txt)', 'Encryption: no (there is no config/%s)'),
    ('SHA-256 (export.zip.age):', 'SHA-256 (export.zip.age): %s'),
    ('Take only', 'Take only export.zip.age, export.zip.age.sha256 and export.zip.sha256.'),
    ('Warning [PRE-10]: copy integrity not checked', 'Warning [PRE-10]: copy integrity not checked'),
    ('Warning [PRE-11]: only one recipient: if its private key is lost, nobody can open the output.',
     'only one recipient: if its private key is lost, nobody can open the output'),
    ('Warning [PRE-09]', 'Warning [PRE-09]: '),
    ('"Warning [PRE-12]: The previous run did not finish"',
     'Warning [PRE-12]: The previous run did not finish'),   # W-06
    ('ERROR [PRE-01]: The ConfigParser copy is incomplete or damaged', 'The ConfigParser copy is incomplete or damaged'),
    ('Reinstall without losing data', 'section "Reinstall without losing data"'),
    ('ERROR [PRE-02]: Cannot write to <folder> (<type>).', 'Cannot write to %s (%s).'),
    ('Move the whole ConfigParser folder (cut and paste) to a local disk where you can write; from a CD or other '
     'read-only media, copy the whole folder to a new, empty folder.',
     'Move the whole ConfigParser folder (cut and paste) to a local disk '),   # EN-J (TX-12)
    ('Not enough free space on <drive>: there are X MB and Y MB are needed.',
     'Not enough free space on %s: there are %d MB and %d MB are needed.'),
    ('ERROR [COR-01]: The output could not be encrypted', 'ERROR [COR-01]: '),
    ('export.zip was left unencrypted in', 'The output could not be encrypted (%s); export.zip was left unencrypted '
                                           'in %s. Run process again; if it fails again, do not '
                                           'take export.zip without the client\'s written agreement.'),
    ('Processing file i of N', 'Processing file %d of %d'),
    ('SITE WRAP-UP', 'SITE WRAP-UP'),
    ('Devices processed: N', 'Devices processed: %d'),
    ('Missing read-only commands: N on M devices', 'Missing read-only commands: %d on %d %s'),
    ('Checks not evaluated: N of T', 'Checks not evaluated: %d of %d'),
    ('Files skipped or with errors: N', 'Files skipped or with errors: %d'),
    ('Expected devices without a capture', 'Expected devices without a capture (%d): %s'),
    ('Captured devices that were not on the list', 'Captured devices that were not on the list (%d): %s'),
    ('… and N more', '… and %d more'),
    ('line excluded by the capture filter', 'line excluded by the capture filter'),
    ('pseudonymization: no (the package has the real IP addresses)', 'no (the package has the real IP addresses)'),
    ('rule marked as disabled in its name', 'rule marked as disabled in its name'),
    ('replaced', 'replaced by %s'),
    ('No device prompts or recognizable configuration', 'No device prompts or recognizable configuration.'),
    ('Unsupported format', 'Unsupported format. '),
    ('CSV that is not FMC connection events', 'CSV that is not FMC connection events'),
    ('The PDF is not an FMC', 'The PDF is not an FMC "Access Control Policy Report"'),
    ('Protected document (Azure RMS / Purview) or old Office format',
     'Protected document (Azure RMS / Purview) or old Office format.'),
    ('The document is damaged or is not a valid Word/RTF file',
     'The document is damaged or is not a valid Word/RTF file'),
    ('Same content as another input file', 'Same content as another input file (same SHA-256)'),
    ('Input files involved (N):', 'Input files involved (%d):'),
    ('What to do', 'What to do: 1) move those files out of input\\ (all of them)'),
    ('Matches with no attributable input file', 'Matches with no attributable input file: %d. '),
    ('possible secrets in the source', 'possible secrets in the source'),
    ('Do not deliver anything. Tell the project team; they will ask you to read out the lines of '
     'local_only\\run.log they need. Do not send the file.',
     'Do not deliver anything. Tell the project team; they will ask you to read out the lines of '),
    ('they will ask you to read out the lines of local_only\\run.log they need. Do not send the file.',
     'local_only\\run.log they need. Do not send the file.'),
    ('Could not write to the output folder', 'Could not write to the output folder (%s, errno %s).'),
    ('Internal ERROR', 'Internal ERROR: %s%s. %s'),
    ('Interrupted', 'Interrupted (%s). %s'),
    ('Secret check: FAILED; export/ was deleted and there is no package (code 3).',
     'Secret check: FAILED; export/ was deleted and there is no package (code 3). '),
    ('Commands: …', 'Commands: %s'),
    ('WARNING: …', 'WARNING: '),
    ('Warnings: N. Look for WARNING in local_only/run.log', 'Warnings: %d. Look for WARNING in local_only/run.log'),
    ('Internal errors: N (names of the devices). See "Internal errors" in',
     'Internal errors: %d (%s). See "Internal errors" in export/reports/summary.md'),
    ('Python 3.8 or later was not found.', 'Python 3.8 or later was not found.'),
    ('Read as a script capture without device prompts: N commands; device name from',
     'Read as a script capture without device prompts: %d commands; device name from %s.'),
    ('read as a script capture without device prompts (device name from',
     'File %s: read as a script capture without device prompts (device name from %s).'),
    ('`REPAIR`', 'REPAIR'),
    ('`CONTINUE`', 'CONTINUE'),
)
LANZADORES = ('process.cmd', 'process.sh', 'check.cmd', 'check.sh', 'diagnose.cmd', 'diagnose.sh',
              'parche/APPLY_PATCH.cmd', 'parche/apply_patch.sh')


def leer(rel):
    with open(os.path.join(RAIZ, *rel.split('/')), encoding='utf-8') as fh:
        return fh.read().replace('\r\n', '\n')


def plano(texto):
    return ' '.join(texto.split())


def seccion(texto, titulo):
    """Texto de la sección «## <titulo>» hasta la siguiente de su nivel."""
    i = texto.index('\n## %s\n' % titulo)
    j = texto.find('\n## ', i + 1)
    return texto[i:j if j >= 0 else len(texto)]


def garantias(texto):
    """[(número, texto con los espacios normalizados)] de la lista numerada de la sección."""
    items = re.findall(r'^([0-9]+)\. (.*?)(?=^[0-9]+\. |^\S|\Z)', texto, re.M | re.S)
    return [(int(n), ' '.join(t.split())) for n, t in items]


def literales():
    """Cada literal de texto del producto (motor/, parche/aplicador/ y los guiones de la raíz), y los lanzadores."""
    rutas = (glob.glob(os.path.join(RAIZ, 'motor', '**', '*.py'), recursive=True)
             + glob.glob(os.path.join(RAIZ, 'parche', '**', '*.py'), recursive=True)
             + glob.glob(os.path.join(RAIZ, '*.py')))
    out = []
    for ruta in sorted(rutas):
        with open(ruta, encoding='utf-8') as fh:
            arbol = ast.parse(fh.read())
        out += [n.value for n in ast.walk(arbol) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return out + [leer(rel) for rel in LANZADORES]


class TestGuia(unittest.TestCase):
    def setUp(self):
        self.guia = leer(GUIA)

    def test_secciones_d84_en_h_y_nota_d85(self):
        titulos = re.findall(r'^## (?:[0-9]+\. )?(.+)$', self.guia, re.M)
        for titulo in SECCIONES:
            self.assertIn(titulo, titulos)
        citada = re.search(r'section "([^"]+)"', previa.COPIA_DANADA).group(1)   # el mensaje de copia dañada
        self.assertEqual(citada, 'Reinstall without losing data')
        self.assertIn(citada, titulos)
        self.assertIn('In a network folder there is no protection against two runs\nat the same time.', self.guia)
        si_falla = seccion(self.guia, '9. If something fails')
        for parte in ('diagnose.cmd', 'What to send', 'output\\last_error.txt', '[ref …]', 'it is\n     not sent',
                      'Files are matched by\n     their SHA-256, not by their number',
                      'the file numbers in `diagnostic.txt` are not the ones used in each run\'s\n     trace'):
            self.assertIn(parte, si_falla)
        ultimo = seccion(self.guia, '10. Reinstall without losing data')
        for parte in ('**new folder**', '**Move** (cut and paste) from the old folder',
                      'if the old folder is 1.8.0: `config\\`, `input\\` and `output\\`',
                      'if the old folder is 1.6.0: only `config\\`. Do not move `entrada\\`',
                      'latest patch', 'until `check` says "READY"', 'accept replacing them',
                      'the new\n   folder keeps the factory configuration and the old one is not lost', 'follow §11'):
            self.assertIn(parte, ultimo)

    def test_tabla_de_nombres_160(self):
        """EN-P5 (ARQUITECTURA §20.9): en §10, la tabla 1.6.0 -> 1.6.1 (los pares de CFG-11) y sus pasos."""
        from motor import previa
        ultimo = seccion(self.guia, '10. Reinstall without losing data')
        filas = re.findall(r'^\| `([^`]+)` \| `([^`]+)` \|$', ultimo, re.M)
        def base(r):   # la llave de la 1.6.0 está en salida\; CFG-11 la busca también en output/
            return r.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]
        self.assertEqual(sorted((base(v), n.replace('\\', '/')) for v, n in filas),
                         sorted((base(v), n) for v, n, _t in previa.NOMBRES_VIEJOS))
        texto = plano(ultimo)
        pasos = ('rename each file as in the table', 'write the options in English (`organization`, `project`, '
                 '`pseudonymize`)', 'copy `salida\\llave_seudonimos.txt` to `output\\pseudonym_key.txt`',
                 'Copy the captures of the old `entrada\\` to `input\\`', 'stop with `CFG-11` and name each one with its new name')
        posiciones = [texto.index(p) for p in pasos]
        self.assertEqual(posiciones, sorted(posiciones))

    def test_reinstalacion_de_esta_version(self):
        """§7 de DISENO_161_INGLES.md: cada paso, en el orden del diseño."""
        texto = plano(seccion(self.guia, '11. Installing this version in place of an earlier folder'))
        pasos = ('outside OneDrive and outside network folders', 'Check the SHA-256 of the zip against the one '
                 'read out by phone', 'Copy the captures to `input\\`', '(names: table in §10), bring only `equipos_esperados.txt` (rename '
                 'it to `expected_devices.txt`)', '`ciclo.csv` (rename it to `lifecycle.csv`',
                 '`salida\\llave_seudonimos.txt` to the new folder as `output\\pseudonym_key.txt`',
                 '`CFG-11` names the new one', '**Do not bring `opciones.ini`:** it is now `options.ini`',
                 '`CFG-03` names the new one',
                 'the `age_recipients.txt` that came with the kit (§2, step 3)', 'do not remove it: without it','by double-clicking them, not `python '
                 'process.py`', 'Do not delete the old folder until you confirm')
        posiciones = [texto.index(p) for p in pasos]
        self.assertEqual(posiciones, sorted(posiciones))

    def test_captura_con_scripts_y_opciones(self):
        scripts = seccion(self.guia, '12. Capturing with scripts')
        for parte in ('    device# show version\n', 'On the FTD the line is `> show version`', '`terminal length 0`',
                      '`f.write(f"{device}# {command}\\n")`', '`profile`', '`profile_counts`',
                      '`script_without_prompts`', 'script mode'):
            self.assertIn(parte, scripts)
        opciones = plano(seccion(self.guia, '13. Run options (`options.ini`)'))
        for parte in ('the run stops with `CFG-11` until `config\\opciones.ini` is renamed to `options.ini`',
                      'stops with `CFG-03`, which names the new option'):
            self.assertIn(parte, opciones)
        plantilla = plano(leer('parche/PARCHE.plantilla.txt'))
        self.assertIn('This patch never touches config\\. In a folder that came from 1.6.0, rename the options file '
                      'config\\opciones.ini to options.ini', plantilla)
        self.assertIn('the run stops with CFG-03, which names the new option', plantilla)
        self.assertIn('accept replacing them', plantilla)

    def test_par_19_vuelve_a_aplicar(self):
        """AUD-10 (a): PAR-19 en la primera aplicación no deja nada a medias: APPLY_PATCH.cmd, no CONTINUE.cmd."""
        fila = [ln for ln in self.guia.split('\n') if ln.startswith('| PAR-19 |')][0]
        self.assertIn('run `APPLY_PATCH.cmd` again, not `CONTINUE.cmd`', fila)
        self.assertIn('run `APPLY_PATCH.cmd` again (not `CONTINUE.cmd`)', plano(seccion(self.guia,
                                                                                          '7. Applying a patch')))
        self.assertIn('APPLY_PATCH.cmd again, not CONTINUE.cmd', plano(leer('parche/PARCHE.plantilla.txt')))

    def test_tabla_con_todos_los_codigos_del_catalogo(self):
        filas = FILA.findall(seccion(self.guia, '14. Reason codes'))
        codigos = [c for c, _, _ in filas]
        self.assertEqual(sorted(codigos), sorted(c for c, _ in motivos.CATALOGO))   # cada uno, una sola vez
        self.assertEqual(len(codigos), 50)   # W-06: PRE-12; EN-P2: CFG-11
        for codigo, que, hacer in filas:
            with self.subTest(codigo=codigo):
                self.assertEqual(que.strip(), motivos.DESCRIPCION[codigo])   # EN-H: el texto del catálogo
                self.assertTrue(hacer.strip())


class TestCitas(unittest.TestCase):
    def test_cada_cita_existe_en_el_codigo(self):
        documentos = plano(leer('README.txt')) + '\n' + plano(leer(GUIA))
        codigo = literales()
        for cita, fragmento in CITAS:
            with self.subTest(cita=cita):
                self.assertIn(plano(cita), documentos)
                self.assertTrue(any(fragmento in lit for lit in codigo), fragmento)

    def test_readme_cita_diagnose_y_parche(self):
        """AUD-10 (c)."""
        readme = leer('README.md')
        for parte in ('diagnose.cmd', 'diagnose.py', 'parche/', 'APPLY_PATCH.cmd'):
            self.assertIn(parte, readme)


class TestTextosViejos(unittest.TestCase):
    def test_ni_en_el_kit_ni_en_docs(self):
        rels = list(DEL_KIT)
        for base, _, nombres in os.walk(os.path.join(RAIZ, 'docs')):
            rels += [os.path.relpath(os.path.join(base, n), RAIZ).replace(os.sep, '/') for n in sorted(nombres)
                     if n.endswith(('.md', '.txt'))]
        self.assertIn('docs/ARQUITECTURA.md', rels)
        self.assertIn('docs/CIFRADO.md', rels)
        for rel in sorted(set(rels)):
            with self.subTest(documento=rel):
                self.assertEqual(['%d: %s' % (n, ln) for n, ln in enumerate(leer(rel).split('\n'), 1)
                                  if VIEJOS.search(ln)], [])

    def test_consola_en_espanol_fuera_del_kit(self):
        """EN-H: ni el kit ni README.md ni docs/CIFRADO.md citan la consola de antes de EN-D."""
        for rel in DEL_KIT + ('README.md', 'docs/CIFRADO.md'):
            with self.subTest(documento=rel):
                self.assertEqual(['%d: %s' % (n, ln) for n, ln in enumerate(leer(rel).split('\n'), 1)
                                  if VIEJOS_ES.search(ln)], [])

    def test_la_expresion_reconoce_los_viejos(self):
        for viejo in ('Vuelva a copiar la carpeta completa', 'volver a copiar el kit', '«ERROR: No se pudo cifrar',
                      '"ERROR: x"', '«Aviso: un solo destinatario', '"Integridad de la copia: no verificada"'):
            self.assertTrue(VIEJOS.search(viejo), viejo)
        for nuevo in ('«ERROR [COR-01]: No se pudo cifrar', '«Aviso [PRE-11]: un solo destinatario',
                      '«ERROR interno: … [ref …]»', 'Copiar la carpeta a la memoria USB'):
            self.assertFalse(VIEJOS.search(nuevo), nuevo)
        for viejo in ('"ERROR interno"', 'Procesando archivo i de N', 'LEEME.txt:302', '«LISTO»', 'escriba SEGUIR'):
            self.assertTrue(VIEJOS_ES.search(viejo), viejo)
        for nuevo in ('"Internal ERROR"', 'READY', 'type CONTINUE', 'SITE WRAP-UP'):
            self.assertFalse(VIEJOS_ES.search(nuevo), nuevo)


class TestGarantias(unittest.TestCase):
    def test_misma_lista_en_los_dos_documentos(self):
        arq = garantias(seccion(leer('docs/ARQUITECTURA.md'), '3. Garantías que se conservan (no negociables)'))
        ctx = garantias(seccion(leer('docs/CONTEXTO_IA.md'), '7. Garantías e invariantes (no romper nunca)'))
        self.assertEqual([n for n, _ in arq], list(range(1, 14)))
        self.assertEqual(arq, ctx)
        g = dict(arq)
        self.assertIn('`parche/`', g[1])
        self.assertIn('El paquete de diagnóstico no pasa por el autochequeo: lo cubre el validador de plantillas', g[4])
        self.assertIn('Nunca una traza', g[5])
        self.assertIn('Vale también para la compuerta, el aplicador de parches y `diagnose.py`', g[5])
        self.assertTrue(g[12].startswith('Un parche solo se aplica sobre una copia reconocida, o reparada con '
                                         'confirmación'))
        for parte in ('Nunca escribe en `output/` ni en `input/` ni en la configuración del cliente',
                      'Deja el estado previo para revertir', 'Ningún estado intermedio ejecuta código mezclado'):
            self.assertIn(parte, g[12])
        self.assertIn('se cuenta y se nombra', g[13])


DECISIONES = '19. Decisiones D66–D85 (1.6.1)'
_CITA_161 = re.compile(r'\bD(?:6[6-9]|7[0-9]|8[0-5])[a-z]?\b')


def codigo_del_producto():
    """[(ruta, texto)] del producto, las herramientas y los lanzadores (.py, .cmd, .sh): la raíz, motor/, parche/ y
    tools/."""
    out = []
    for n in sorted(os.listdir(RAIZ)):
        if os.path.isfile(os.path.join(RAIZ, n)) and n.endswith(('.py', '.cmd', '.sh')):
            out.append(n)
    for carpeta in ('motor', 'parche', 'tools'):
        for base, dirs, nombres in os.walk(os.path.join(RAIZ, carpeta)):
            dirs[:] = sorted(d for d in dirs if d != '__pycache__')
            out += [os.path.relpath(os.path.join(base, n), RAIZ).replace(os.sep, '/') for n in sorted(nombres)
                    if n.endswith(('.py', '.cmd', '.sh'))]
    textos = []
    for rel in out:
        with open(os.path.join(RAIZ, rel), 'rb') as fh:
            textos.append((rel, fh.read().decode('utf-8', 'replace')))
    return textos


class TestDecisiones161(unittest.TestCase):
    """AUD-07 (EN-I): el código cita docs/ARQUITECTURA.md y no los DISENO_*.md de trabajo; cada D66–D85 que cita está
    en la tabla de §19, una línea por decisión y sin datos de un sitio."""

    def test_sin_citas_a_disenos_de_trabajo(self):
        malas = [rel for rel, texto in codigo_del_producto() if 'DISENO_' in texto]
        self.assertEqual(malas, [])

    def test_cada_decision_citada_esta_en_la_tabla(self):
        filas = re.findall(r'^\| (D[0-9]+[a-z]?) \| (\S.*) \|$', seccion(leer('docs/ARQUITECTURA.md'), DECISIONES),
                           re.M)
        tabla = [d for d, _ in filas]
        self.assertEqual(len(tabla), len(set(tabla)))
        self.assertLessEqual(set('D%d' % n for n in range(66, 86)), set(tabla))
        citadas = {}
        for rel, texto in codigo_del_producto():
            for d in _CITA_161.findall(texto):
                citadas.setdefault(d, rel)
        self.assertGreater(len(citadas), 10)
        self.assertEqual(dict((d, r) for d, r in citadas.items() if d not in tabla), {})

    def test_tabla_sin_datos_de_un_sitio(self):
        texto = seccion(leer('docs/ARQUITECTURA.md'), DECISIONES)
        for patron in (r'\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b', r'(?<![\w.])/(?:home|root|mnt|srv|tmp)/',
                       r'\b[A-Za-z]:\\', r'\\\\\w', r'\w@\w+\.\w', r'https?://'):
            self.assertIsNone(re.search(patron, texto), patron)


if __name__ == '__main__':
    unittest.main()
