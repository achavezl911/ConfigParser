# -*- coding: utf-8 -*-
"""Kit sintético para las pruebas del aplicador de parches (1.6.1, 161-E1 y 161-E2). No es una prueba.

- Base: el producto real de la 1.6.0 (git archive b714045, armado con su propio tools/armar_entrega.py).
- Destino: el producto de esta rama (tools/armar_entrega.py).
- python/ y python38/ sintéticos, solo para las huellas: las corridas usan el Python de la suite.
- config/, entrada/ y salida/ (la base 1.6.0; input/ y output/ desde la 1.6.1, EN-P1) con contenido de cliente
  simulado (sintético, rangos de documentación).
- SHA256SUMS.txt como lo arma la entrega (CRLF, en orden), con las líneas de Python como el kit completo.
- La carpeta del parche se arma como la armará 161-F (ap_secuencia.py describe su forma).
- 161-E2: una versión destino+1 sintética (SIGUIENTE: el destino con __version__ = '1.6.2') y su parche, para las
  guardas de versión más nueva (EP16, EP17); kits instalados completos (sin historial_parches/) de cualquier versión.
- 161-F: zips de Python sintéticos con su terceros.json (zips_python) y copias de la rama con una versión sintética
  (copiar_rama), para tools/armar_kit.py y tools/armar_parche.py.

Sin la historia de git (clon superficial), las pruebas que necesitan la base se omiten con su motivo; con
CONFIGPARSER_CI_LOCAL=1 (lo pone tools/ci_local.py) fallan en lugar de omitirse.
"""

import glob
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APLICADOR = os.path.join(RAIZ, 'parche', 'aplicador')
if APLICADOR not in sys.path:
    sys.path.insert(0, APLICADOR)

import ap_comun   # noqa: E402  (módulos hermanos del aplicador, por nombre)
import diagnose_templates as DP   # noqa: E402
import aplicar as ap_aplicar   # noqa: E402

COMMIT_BASE = 'b714045'
BASE, DESTINO, SIGUIENTE = '1.6.0', '1.6.1', '1.6.2'
PARCHE = 'ConfigParser_parche_%s_a_%s' % (BASE, DESTINO)
PARCHE_SIGUIENTE = 'ConfigParser_parche_%s_a_%s' % (DESTINO, SIGUIENTE)
SUMAS = 'SHA256SUMS.txt'
LEEME = 'PARCHE_A_MEDIAS_LEAME.txt'
CLIENTE = ('config', 'entrada', 'salida', 'input', 'output')   # EN-P1: los de la 1.6.0 y los de la 1.6.1
CARPETAS = {'procesar.py': ('entrada', 'salida'), 'process.py': ('input', 'output')}   # entrada y salida por versión
# EN-P2: lo del cliente con los nombres de cada versión (opciones, equipos esperados y copia de la consola)
NOMBRES_CLIENTE = {'procesar.py': ('opciones.ini', 'equipos_esperados.txt', 'consola.txt'),
                   'process.py': ('options.ini', 'expected_devices.txt', 'console.txt')}
GUIONES = ('process.py', 'check.py', 'procesar.py', 'comprobar.py')   # EN-P1: puntos de entrada de las dos
FUERA = CLIENTE + ('historial_parches', PARCHE, PARCHE_SIGUIENTE, LEEME)
DANADA = 'incomplete or damaged'
DANADA_160 = 'incompleta o dañada'   # EN-D: la base 1.6.0 sigue en español
LISTO, LISTO_160 = 'READY: this computer can process.', 'LISTO: este equipo puede procesar.'
COMPUERTA = 'A patch is half-applied or half-reverted'
CFG11 = 'ERROR [CFG-11]: '   # EN-P2 (R4): el check de un kit 1.6.0 parchado, que conserva los nombres viejos del cliente
PYTHON = {
    'python/python.exe': b'MZ python sintetico 3.15 (solo para las huellas)\r\n',
    'python/python315._pth': b'python315.zip\r\n.\r\n',
    'python/python315.zip': b'PK python sintetico\r\n',
    'python38/python.exe': b'MZ python sintetico 3.8 (solo para las huellas)\r\n',
    'python38/python38._pth': b'python38.zip\r\n.\r\n',
    'python38/Lib/sintetico.py': b'# modulo sintetico\r\n',
}
CAPTURA = (b'lab-sw-02#show running-config\r\nhostname lab-sw-02\r\n!\r\ninterface Vlan20\r\n'
           b' ip address 192.0.2.20 255.255.255.0\r\n!\r\nend\r\n')
SALIDA_PREVIA = {   # bajo la carpeta de salida del kit (salida/ en la 1.6.0)
    '20261201_090000/local_only/%(consola)s': b'Corrida sintetica anterior\r\n',
    '20261201_090000/export.zip': b'PK zip sintetico de una corrida anterior',
    'notas_del_cliente.txt': b'notas sinteticas\r\n',
}


class Corte(BaseException):
    """Corte simulado: no lo atrapa el aplicador (atrapa Exception y KeyboardInterrupt)."""


def cortar(sentido, prefijo):
    """Gancho que corta en el primer punto que empieza con prefijo, en ese sentido."""
    def gancho(s, punto):
        if s == sentido and punto.startswith(prefijo):
            raise Corte(punto)
    return gancho


_MOTIVO = []


def sin_historia():
    if not _MOTIVO:
        try:
            r = subprocess.run(['git', '-C', RAIZ, 'cat-file', '-e', COMMIT_BASE + '^{commit}'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _MOTIVO.append(None if r.returncode == 0 else
                           'sin la historia de git (clon superficial): falta %s, la base 1.6.0' % COMMIT_BASE)
        except OSError:
            _MOTIVO.append('no hay git para extraer la base 1.6.0 (%s)' % COMMIT_BASE)
    return _MOTIVO[0]


def exigir_base():
    """SkipTest con su motivo si falta la historia; en ci_local, AssertionError (no se omite)."""
    motivo = sin_historia()
    if motivo:
        if os.environ.get('CONFIGPARSER_CI_LOCAL'):
            raise AssertionError(motivo + '; en ci_local no se omite')
        raise unittest.SkipTest(motivo)


def sha(datos):
    return hashlib.sha256(datos).hexdigest()


def sumas(archivos):
    """Como tools/armar_entrega.sumas: «hash  ruta» CRLF, en orden."""
    return ''.join('%s  %s\r\n' % (sha(d), rel) for rel, d in sorted(archivos.items())).encode('ascii')


def _entrega(codigo, tmp):
    """{ruta: bytes} de la entrega que arma codigo/tools/armar_entrega.py, sin SHA256SUMS.txt."""
    out = tempfile.mkdtemp(dir=tmp)
    r = subprocess.run([sys.executable, os.path.join(codigo, 'tools', 'armar_entrega.py'), out], cwd=tmp,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                       env=dict(os.environ, PYTHONIOENCODING='utf-8'))
    zips = glob.glob(os.path.join(out, 'ConfigParser_v*.zip'))
    if r.returncode != 0 or len(zips) != 1:
        raise AssertionError('armar_entrega falló: %s' % r.stdout.decode('utf-8', 'replace'))
    archivos = {}
    with zipfile.ZipFile(zips[0]) as zf:
        for nombre in zf.namelist():
            rel = nombre.split('/', 1)[1]
            if rel and not nombre.endswith('/') and rel != SUMAS:
                archivos[rel] = zf.read(nombre)
    return archivos


def escribir_arbol(raiz, archivos):
    for rel, datos in archivos.items():
        ruta = os.path.join(raiz, *rel.split('/'))
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, 'wb') as fh:
            fh.write(datos)
        if rel.endswith('.sh'):
            os.chmod(ruta, 0o755)


def armar_parche(kit, listas, carga, nombre=PARCHE):
    """La carpeta del parche dentro del kit: lanzadores y aplicador del repositorio, listas/ y carga/."""
    casa = os.path.join(kit, nombre)
    for n in ('APLICAR_PARCHE.cmd', 'aplicar_parche.sh'):
        os.makedirs(casa, exist_ok=True)
        shutil.copy2(os.path.join(RAIZ, 'parche', n), os.path.join(casa, n))
    os.makedirs(os.path.join(casa, 'aplicador'))
    for n in os.listdir(APLICADOR):
        if n.endswith('.py'):
            shutil.copy2(os.path.join(APLICADOR, n), os.path.join(casa, 'aplicador', n))
    shutil.copy2(os.path.join(RAIZ, 'parche', 'compuerta.py'), os.path.join(casa, 'aplicador', 'compuerta.py'))
    escribir_arbol(os.path.join(casa, 'listas'), {v + '.txt': d for v, d in listas.items()})
    escribir_arbol(os.path.join(casa, 'carga'), {r: d for r, d in carga.items()
                                                 if r.split('/')[0] not in ('python', 'python38') and r != SUMAS})
    return casa


class Plantilla(object):
    """Se arma una vez por módulo de pruebas; cada prueba copia el kit base con nuevo_kit()."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix='parche_kit_')
        self.n = 0
        fuente = os.path.join(self.tmp, 'fuente_base')
        os.makedirs(fuente)
        tar = subprocess.run(['git', '-C', RAIZ, 'archive', '--format=tar', COMMIT_BASE], stdout=subprocess.PIPE,
                             check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
            tf.extractall(fuente, **({'filter': 'data'} if hasattr(tarfile, 'data_filter') else {}))
        self.base = dict(_entrega(fuente, self.tmp), **PYTHON)
        self.destino = dict(_entrega(RAIZ, self.tmp), **PYTHON)
        self.lista_base, self.lista_destino = sumas(self.base), sumas(self.destino)
        self.kit = os.path.join(self.tmp, 'kit_base')
        self.escribir_kit(self.kit, self.base, self.lista_base, cliente=True)
        armar_parche(self.kit, {BASE: self.lista_base, DESTINO: self.lista_destino}, self.destino)
        self.kit_destino = os.path.join(self.tmp, 'kit_destino')
        self.escribir_kit(self.kit_destino, self.destino, self.lista_destino, cliente=False)
        self.arbol_base, self.arbol_destino = arbol(self.kit), arbol(self.kit_destino)
        init = self.destino['motor/__init__.py']
        nuevo = re.sub(rb"(?m)^__version__ = '[^']+'", ("__version__ = '%s'" % SIGUIENTE).encode('ascii'), init)
        assert nuevo != init
        self.siguiente = dict(self.destino, **{'motor/__init__.py': nuevo})   # EP16, EP17
        self.lista_siguiente = sumas(self.siguiente)

    @staticmethod
    def escribir_kit(kit, archivos, lista, cliente):
        escribir_arbol(kit, dict(archivos, **{SUMAS: lista}))
        entrada, salida = carpetas(archivos)
        os.makedirs(os.path.join(kit, entrada), exist_ok=True)
        if cliente:   # D69: lo del cliente, que el parche nunca toca
            ini, esperados, consola = next(v for g, v in sorted(NOMBRES_CLIENTE.items()) if g in archivos)
            with open(os.path.join(kit, 'config', ini), 'ab') as fh:
                fh.write(b'\r\n; ajuste del cliente (sintetico)\r\n')
            previa = {salida + '/' + r % {'consola': consola}: d for r, d in SALIDA_PREVIA.items()}
            escribir_arbol(kit, dict(previa, **{'config/' + esperados: b'lab-sw-02\r\n',
                                                entrada + '/lab-sw-02.txt': CAPTURA}))

    def nuevo_kit(self, donde=None):
        """Una copia del kit base con la carpeta del parche; donde: su ruta (por omisión, una nueva en el temporal)."""
        self.n += 1
        kit = donde or os.path.join(self.tmp, 'k%03d' % self.n)
        shutil.copytree(self.kit, kit, symlinks=True)
        return kit

    def kit_instalado(self, archivos, lista):
        """Un kit instalado completo, sin historial_parches/, con lo del cliente y la carpeta del parche."""
        self.n += 1
        kit = os.path.join(self.tmp, 'k%03d' % self.n)
        self.escribir_kit(kit, archivos, lista, cliente=True)
        armar_parche(kit, {BASE: self.lista_base, DESTINO: self.lista_destino}, self.destino)
        return kit

    def parche_siguiente(self, kit):
        """La carpeta del parche sintético 1.6.1 -> 1.6.2 dentro del kit."""
        return armar_parche(kit, {DESTINO: self.lista_destino, SIGUIENTE: self.lista_siguiente}, self.siguiente,
                            PARCHE_SIGUIENTE)

    def borrar(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def arbol(kit):
    """{ruta: huella} de lo nuestro: todo menos config/, input/, output/, historial_parches/, la carpeta del parche
    y PARCHE_A_MEDIAS_LEAME.txt (incluye python/ y SHA256SUMS.txt; un temporal olvidado se nota)."""
    out = {}
    for base, dirs, nombres in os.walk(kit):
        rel = os.path.relpath(base, kit).replace(os.sep, '/')
        if rel == '.':
            dirs[:] = [d for d in dirs if d not in FUERA]
        for n in nombres:
            r = n if rel == '.' else rel + '/' + n
            if r not in FUERA:
                with open(os.path.join(base, n), 'rb') as fh:
                    out[r] = sha(fh.read())
    return out


def cliente(kit, nuestros=False):
    """{ruta: bytes} de config/, input/ y output/, y sus carpetas (comparación byte a byte, EP1). EN-G: sin lo
    nuestro de config/ (README.txt y *.example.*; en la 1.6.0, LEEME.txt y *.ejemplo.*; ap_comun.CONFIG_NUESTRO),
    que el parche cambia si está intacto (D69) y se mide con config_nuestro(); con nuestros=True, todo."""
    out = {}
    for c in CLIENTE:
        for base, dirs, nombres in os.walk(os.path.join(kit, c)):
            rel = os.path.relpath(base, kit).replace(os.sep, '/')
            out[rel + '/'] = None
            for n in nombres:
                if nuestros or not ap_comun.CONFIG_NUESTRO.match(rel + '/' + n):
                    with open(os.path.join(base, n), 'rb') as fh:
                        out[rel + '/' + n] = fh.read()
    return out


def config_nuestro(arbol_o_kit):
    """EN-G: {ruta: bytes} de lo nuestro de config/ (D69) de un kit (ruta) o de un árbol {ruta: bytes}."""
    if isinstance(arbol_o_kit, dict):
        return {r: d for r, d in arbol_o_kit.items() if ap_comun.CONFIG_NUESTRO.match(r)}
    return {r: d for r, d in cliente(arbol_o_kit, nuestros=True).items() if d is not None
            and ap_comun.CONFIG_NUESTRO.match(r)}


def historial(kit):
    return os.path.join(kit, 'historial_parches', DESTINO)


def aplicar(accion, kit, casa=None, gancho=None, respuestas=None, argv=None):
    """El aplicador dentro del proceso (casa: la carpeta del parche o historial_parches/<destino>). (código, texto).
    respuestas: {palabra pedida (REPAIR, CONTINUE): lo que «escribe» el cliente}; sin ella no hay respuesta, como sin
    consola. Cada pregunta queda en el texto, seguida de la respuesta. argv: en lugar de [accion, '--kit', kit]."""
    lineas = []

    def preguntar(texto):
        palabra = next((p for p in respuestas or {} if p in texto), None)
        respuesta = respuestas[palabra] if palabra else None
        lineas.append(texto + (respuesta or ''))
        return respuesta
    ap_comun.GANCHO = gancho
    try:
        codigo = ap_aplicar.main(argv or [accion, '--kit', kit], casa=casa or os.path.join(kit, PARCHE),
                                 decir=lineas.append, preguntar=preguntar)
    finally:
        ap_comun.GANCHO = None
    return codigo, '\n'.join(lineas)


def continuar(kit, gancho=None):
    return aplicar('continuar', kit, historial(kit), gancho)


def revertir(kit, gancho=None):
    return aplicar('revertir', kit, historial(kit), gancho)


def correr(argv, cwd=None, env=None):
    """[sys.executable] + argv (o argv tal cual si empieza con 'sh'); (código, salida combinada)."""
    args = argv if argv[0] == 'sh' else [sys.executable] + list(argv)
    r = subprocess.run(args, cwd=cwd or RAIZ, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=600,
                       env=dict(os.environ, PYTHONIOENCODING='utf-8', CONFIGPARSER_PYTHON=sys.executable,
                                **(env or {})))
    return r.returncode, r.stdout.decode('utf-8', 'replace')


def carpetas(archivos):
    """EN-P1: (entrada, salida) del kit con esos archivos: entrada/ y salida/ en la 1.6.0, input/ y output/ después."""
    return next(v for g, v in sorted(CARPETAS.items()) if g in archivos)


def renombrar_160(kit):
    """EN-P2 (R4): lo que pide CFG-11 en un kit 1.6.0 parchado: los archivos del cliente en config/ con su nombre
    nuevo, los de entrada/ a input/ y salida/ fuera del kit (su llave de seudónimos, a output/)."""
    config = os.path.join(kit, 'config')
    for viejo, nuevo in (('opciones.ini', 'options.ini'), ('age_destinatarios.txt', 'age_recipients.txt'),
                         ('equipos_esperados.txt', 'expected_devices.txt'), ('ciclo.csv', 'lifecycle.csv')):
        if os.path.exists(os.path.join(config, viejo)):
            os.rename(os.path.join(config, viejo), os.path.join(config, nuevo))
    entrada, salida = os.path.join(kit, 'entrada'), os.path.join(kit, 'salida')
    if os.path.isdir(entrada):
        os.makedirs(os.path.join(kit, 'input'), exist_ok=True)
        for n in os.listdir(entrada):
            os.rename(os.path.join(entrada, n), os.path.join(kit, 'input', n))
        os.rmdir(entrada)
    if os.path.isdir(salida):
        llave = os.path.join(salida, 'llave_seudonimos.txt')
        if os.path.isfile(llave):
            os.makedirs(os.path.join(kit, 'output'), exist_ok=True)
            os.rename(llave, os.path.join(kit, 'output', 'pseudonym_key.txt'))
        shutil.move(salida, kit.rstrip(os.sep) + '_salida_160')   # «se puede guardar aparte»: fuera del kit


def procesar_y_comprobar(kit):
    """[(guion, código, salida)] de los puntos de entrada que tenga el kit: process.py y check.py, procesar.py y
    comprobar.py en la 1.6.0, y los cuatro a mitad de un parche (EN-P1)."""
    return [(g,) + correr([os.path.join(kit, g)]) for g in GUIONES if os.path.isfile(os.path.join(kit, g))]


def guion(kit, nombre):
    """EN-P1: la ruta de check.py o process.py del kit, o la de su nombre en la 1.6.0 (comprobar.py, procesar.py)."""
    viejo = {'check.py': 'comprobar.py', 'process.py': 'procesar.py'}[nombre]
    return os.path.join(kit, nombre if os.path.isfile(os.path.join(kit, nombre)) else viejo)


def bloquear(paso, rel):
    """161-E2: gancho con el que rel no se deja escribir en el paso dado (PermissionError en cada intento)."""
    estado = {}

    def gancho(sentido, punto):
        if re.match(r'paso[0-9]+\Z', punto):
            estado['paso'] = punto
        if estado.get('paso') == paso and punto == 'intento:' + rel:
            raise PermissionError(13, 'bloqueado (simulado)')
    return gancho


ZIPS_PYTHON = (   # 161-F: zips de Python embebible sintéticos (con LICENSE.txt en la raíz, como los oficiales)
    ('python', 'python-sintetico-3.15-embed.zip', (
        ('python.exe', b'MZ python sintetico 3.15 (solo para las huellas)\r\n'),
        ('python315._pth', b'python315.zip\r\n.\r\n'), ('python315.zip', b'PK python sintetico\r\n'),
        ('LICENSE.txt', b'Licencia sintetica de Python 3.15\r\n'))),
    ('python38', 'python-sintetico-3.8-embed.zip', (
        ('python.exe', b'MZ python sintetico 3.8 (solo para las huellas)\r\n'),
        ('python38._pth', b'python38.zip\r\n.\r\n'), ('Lib/sintetico.py', b'# modulo sintetico\r\n'),
        ('LICENSE.txt', b'Licencia sintetica de Python 3.8\r\n'))))


def zips_python(carpeta):
    """161-F: escribe en carpeta los zips de ZIPS_PYTHON y un terceros.json con sus huellas. Devuelve
    (zip de python/, zip de python38/, terceros.json)."""
    os.makedirs(carpeta, exist_ok=True)
    rutas, entradas = [], []
    for destino, nombre, miembros in ZIPS_PYTHON:
        ruta = os.path.join(carpeta, nombre)
        with zipfile.ZipFile(ruta, 'w', zipfile.ZIP_DEFLATED) as zf:
            for n, datos in miembros:
                zf.writestr(zipfile.ZipInfo(n, date_time=(2026, 12, 1, 0, 0, 0)), datos)
        with open(ruta, 'rb') as fh:
            entradas.append({'nombre': nombre, 'version': '0.0', 'url': 'https://example.com/' + nombre,
                             'sha256': sha(fh.read()), 'licencia': 'PSF-2.0', 'carpeta': destino})
        rutas.append(ruta)
    terceros = os.path.join(carpeta, 'terceros.json')
    with open(terceros, 'w', encoding='utf-8') as fh:
        json.dump({'zips': entradas}, fh)
    return rutas[0], rutas[1], terceros


def copiar_rama(destino, version, extra=None):
    """161-F: lo que leen armar_entrega, armar_kit y armar_parche, copiado de esta rama (sin __pycache__, tests/,
    dist/ ni output/; de config/ solo lo que va en la entrega), con __version__ = version y los archivos extra
    {ruta: bytes}. Devuelve destino."""
    ignorar = shutil.ignore_patterns('__pycache__')
    os.makedirs(os.path.join(destino, 'config'))
    for n in os.listdir(RAIZ):
        if os.path.isfile(os.path.join(RAIZ, n)):
            shutil.copy2(os.path.join(RAIZ, n), destino)
    for carpeta in ('motor', 'docs', 'parche', 'tools'):
        shutil.copytree(os.path.join(RAIZ, carpeta), os.path.join(destino, carpeta), ignore=ignorar)
    for n in os.listdir(os.path.join(RAIZ, 'config')):
        if n in ('README.txt', 'options.ini') or '.example.' in n:
            shutil.copy2(os.path.join(RAIZ, 'config', n), os.path.join(destino, 'config'))
    escribir_arbol(destino, dict(extra or {}, **{'input/.gitkeep': b''}))
    init = os.path.join(destino, 'motor', '__init__.py')
    with open(init, 'rb') as fh:
        texto = fh.read()
    nuevo = re.sub(rb"(?m)^__version__ = '[^']+'", ("__version__ = '%s'" % version).encode('ascii'), texto)
    assert nuevo.count(version.encode('ascii')) >= 1
    with open(init, 'wb') as fh:
        fh.write(nuevo)
    return destino


def registro(kit, listas):
    """161-E2: (todo el texto de historial_parches/*.txt, líneas que no validan con las plantillas del diagnóstico).
    Las rutas válidas son las del producto de listas (se agregan a DP.RUTAS solo mientras se valida)."""
    rutas = set()
    for lista in listas:
        rutas.update(r for r in ap_comun.parsear_lista(lista) if r.split('/')[0] != 'config')
    nuevas = rutas - DP.RUTAS
    DP.RUTAS.update(nuevas)
    textos, malas = [], []
    try:
        hist = os.path.join(kit, 'historial_parches')
        for n in sorted(os.listdir(hist)):
            if n.endswith('.txt'):
                with open(os.path.join(hist, n), 'rb') as fh:
                    lineas = fh.read().decode('utf-8').split('\r\n')[:-1]
                malas += [ln for ln in lineas if DP.validar([ln], DP.PLANTILLAS_REGISTRO)[1]]
                textos.append('\n'.join(lineas))
    finally:
        DP.RUTAS.difference_update(nuevas)
    return '\n'.join(textos), malas
