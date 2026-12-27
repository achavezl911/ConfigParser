# -*- coding: utf-8 -*-
"""Verificación previa (1.6.0, D44): lo que puede fallar se comprueba antes de procesar.

Comprobaciones, en orden (verificar): copia íntegra contra SHA256SUMS.txt, escritura en output/ y espacio libre.
Después, si hay config/age_recipients.txt (D45, destinatarios): autoprueba del cifrado y lectura de las llaves.
Cada falla lanza ErrorConfig con un texto fijo (código 1 y nada procesado). Devuelve los datos de la línea de consola;
solo imprime el aviso SOBRA (1.8.0). También escribe la captura sintética de check.py (escribir_captura).

1.6.1 (161-B): cada ErrorConfig lleva su código de motivo (motivos.py). Antes, el diario de parches
(diario_parches.py, D73). La previa sigue tolerando que falte SHA256SUMS.txt: el aplicador de parches depende de eso.
161-C: sin SHA256SUMS.txt, el aviso PRE-10.
EN-P2 (R4): los nombres de la 1.6.0 en config/, entrada/, salida/ y output/ (nombres_viejos) detienen process y check
con CFG-11 antes de leer config/ (revisar_nombres_viejos); diagnose solo los lista.
1.8.0 (C-15): enseguida, un archivo de config/ con el nombre casi bien (zones_map.csv.csv) detiene con PRE-06 (parecidos).
"""

import hashlib
import os
import shutil

from . import cifrado
from . import netcap_parser as netcap   # W-04: fs_path (\\?\ en Windows) para lo que escribe la previa

SUMAS = 'SHA256SUMS.txt'
PRUEBA = 'prueba_escritura.tmp'
MB = 1024 * 1024
MINIMO_MB = 200
FACTOR_ENTRADA = 4

# 161-B: el texto anterior mandaba copiar la carpeta encima, y eso hace perder la configuración
COPIA_DANADA = ('The ConfigParser copy is incomplete or damaged (%s). Do not copy anything over the folder or '
                'delete it: you would lose your configuration. Run diagnose.cmd and follow the field guide, '
                'section "Reinstall without losing data".')
# EN-M: el PRE-01 de diagnose.cmd/.sh sin diagnose.py no manda a correr el diagnóstico (es lo que falta)
COPIA_DANADA_DIAG = COPIA_DANADA.replace('Run diagnose.cmd and follow', 'Follow')
SIN_ESCRITURA = ('Cannot write to %s (%s). Move the whole ConfigParser folder (cut and paste) to a local disk '
                 'where you can write; from a CD or other read-only media, copy the whole folder to a new, empty '
                 'folder.')
SIN_ESPACIO = 'Not enough free space on %s: there are %d MB and %d MB are needed.'
# W-05: con la carpeta del kit de más de RUTA_LARGA caracteres, Windows no maneja las rutas de adentro (MAX_PATH, 260):
# en Windows 11, 190 funciona; de 192 a 211 falla la captura de comprobar (PRE-02) y desde 212 la copia parece dañada
# (PRE-01). PRE-01, PRE-02 y el diagnóstico agregan RUTA_LARGA_TEXTO (copias en process.py, check.py y
# diagnose.py, que no importan motor/; una prueba fija que son iguales). Solo en Windows: en Linux no hay ese límite.
RUTA_LARGA = 190
RUTA_LARGA_TEXTO = (' The ConfigParser folder path has %d characters and Windows cannot handle it: move the whole '
                    'folder to a short path, for example C:\\ConfigParser\\, and run again.')
EN_WINDOWS = os.name == 'nt'
LINEA_SIN_SUMAS = 'Warning [PRE-10]: copy integrity not checked (%s is missing).' % SUMAS   # 161-C
LINEA_CORRECTA = 'Pre-check: passed (intact copy: %s; free space: %d MB)'
LISTO = 'READY: this computer can process.'
DESTINATARIOS = 'age_recipients.txt'
EJEMPLO = 'age_recipients.example.txt'
DESTINATARIOS_160, EJEMPLO_160 = 'age_destinatarios.txt', 'age_destinatarios.ejemplo.txt'   # EN-P2: para _parecido
NOMBRE_PARECIDO = ('There is a recipients file with another name (%s). Rename it to age_recipients.txt (Windows '
                   'may hide the .txt extension) and run again.')
AUTOPRUEBA_FALLA = COPIA_DANADA
# 1.8.0 (C-15): los archivos de config/ que se usan solo con su nombre exacto (los de orquestador.CONFIG_ARCHIVOS,
# options.ini y orquestador.ESPERADOS; una prueba fija que son los mismos). DESTINATARIOS tiene su propia regla (_parecido).
EXACTOS = ('zones_map.csv', 'networks_map.csv', 'lifecycle.csv', 'manuf.txt', 'logo.png', 'options.ini',
           'expected_devices.txt')
SOLO_AVISO = ('logo.png',)   # no cambia ningún resultado: mal nombrado, avisa y la corrida sigue
EXTENSIONES = ('.csv', '.txt', '.ini', '.png', '.xlsx', '.xls')   # las que Windows oculta o Excel y el Bloc de notas agregan
CASI_BIEN = 'config/%s is not used because of its name: rename it to %s.'
CASI_BIEN_LIBRO = 'config/%s is not used because it is an Excel workbook: save it as %s.'
CASI_BIEN_FIN = 'Windows may hide the file extension. Nothing was processed; run again after that.'
SOBRA = 'Warning: config/%s is not used; ConfigParser reads config/%s.'
# EN-P2 (R4): nombres de la 1.6.0 que ya no se leen: (ruta vieja, ruta nueva, texto de CFG-11), en el orden del
# texto. Las carpetas, con «/». Copia de (vieja, nueva) en diagnose_templates.NOMBRES_VIEJOS (una prueba lo fija).
NOMBRES_VIEJOS = (
    ('config/opciones.ini', 'config/options.ini',
     'config\\opciones.ini is the 1.6.0 name: rename it to options.ini (and use the English keys).'),
    ('config/age_destinatarios.txt', 'config/age_recipients.txt',
     'config\\age_destinatarios.txt is the 1.6.0 name: rename it to age_recipients.txt.'),
    ('config/equipos_esperados.txt', 'config/expected_devices.txt',
     'config\\equipos_esperados.txt is the 1.6.0 name: rename it to expected_devices.txt.'),
    ('config/ciclo.csv', 'config/lifecycle.csv', 'config\\ciclo.csv is the 1.6.0 name: rename it to lifecycle.csv.'),
    ('entrada/', 'input/', 'entrada\\ is the 1.6.0 name: move its files to input\\ and delete entrada\\.'),
    ('salida/', 'output/', 'salida\\ is the 1.6.0 name of output\\: if it has llave_seudonimos.txt, move that key to '
                           'output\\pseudonym_key.txt; the rest of salida\\ can be kept in another folder. Then '
                           'delete salida\\ from this folder.'),
    ('output/llave_seudonimos.txt', 'output/pseudonym_key.txt',
     'output\\llave_seudonimos.txt is the 1.6.0 name: rename it to pseudonym_key.txt.'),
)
NOMBRES_VIEJOS_FIN = 'Nothing was processed; run again after that.'

# Captura sintética de check.py: un equipo de laboratorio, rangos de documentación (RFC 5737), sin secretos.
CAPTURA_NOMBRE = 'lab-sw-01.txt'
CAPTURA = '''lab-sw-01#show version
Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)
ROM: Bootstrap program is C2960X boot loader
lab-sw-01 uptime is 1 week, 2 days, 3 hours, 4 minutes
System image file is "flash:c2960x-universalk9-mz.152-7.E8.bin"
cisco WS-C2960X-24TS-L (APM86XXX) processor (revision D0) with 524288K bytes of memory.
Processor board ID LAB0000X001
Model number                    : WS-C2960X-24TS-L
System serial number            : LAB0000X001
Configuration register is 0xF

lab-sw-01#show running-config
Building configuration...

Current configuration : 512 bytes
!
version 15.2
hostname lab-sw-01
!
interface GigabitEthernet1/0/1
 description enlace-lab
 switchport mode access
 switchport access vlan 10
!
interface Vlan10
 ip address 192.0.2.10 255.255.255.0
!
ip default-gateway 192.0.2.1
ntp server 198.51.100.5
logging host 203.0.113.50
!
line vty 0 4
 transport input ssh
!
end

lab-sw-01#exit
'''


class ErrorConfig(Exception):
    """Error de configuración, de entrada o de la verificación previa: mensaje claro para el cliente y código 1.

    Vive aquí y no en orquestador.py para que este módulo no lo importe (orquestador lo reexporta).
    161-B: codigo es el código de motivo (motivos.py); str() sigue siendo el texto."""

    def __init__(self, codigo, texto):
        Exception.__init__(self, texto)
        self.codigo = codigo


def ruta_larga(raiz):
    """W-05: RUTA_LARGA_TEXTO con el largo de la carpeta del kit si pasa de RUTA_LARGA (en Windows); si no, ''."""
    n = len(os.path.abspath(raiz))
    return RUTA_LARGA_TEXTO % n if EN_WINDOWS and n > RUTA_LARGA else ''


def verificar(raiz, entrada):
    """Corre las tres comprobaciones en orden. Devuelve (archivos verificados o None sin SHA256SUMS.txt, MB libres).

    entrada: carpeta cuyo tamaño fija el espacio necesario (None en check.py, que no lee input/)."""
    n = copia_integra(raiz)
    salida = os.path.join(raiz, 'output')
    escritura(salida)
    libre = espacio(salida, tamano(entrada))
    return n, libre


def copia_integra(raiz):
    """Cada archivo de SHA256SUMS.txt fuera de config/ existe y coincide. Devuelve cuántos (None si no hay lista)."""
    sumas = os.path.join(raiz, SUMAS)
    if not os.path.isfile(sumas):
        return None
    try:
        with open(sumas, 'rb') as fh:
            lineas = fh.read().decode('ascii').splitlines()   # CRLF o LF
    except (OSError, UnicodeDecodeError):
        raise ErrorConfig('PRE-01', COPIA_DANADA % SUMAS)
    n = 0
    for linea in lineas:
        if not linea.strip():
            continue
        esperado, _, rel = linea.partition(' ')
        rel = rel.lstrip(' *')   # «hash  ruta» o «hash *ruta» (sha256sum)
        partes = rel.split('/')
        if len(esperado) != 64 or not rel or rel.startswith('/') or '..' in partes or ':' in rel or '\\' in rel:
            raise ErrorConfig('PRE-01', COPIA_DANADA % SUMAS)
        if partes[0] == 'config':
            continue
        if sha256(os.path.join(raiz, *partes)) != esperado.lower():
            raise ErrorConfig('PRE-01', COPIA_DANADA % rel)
        n += 1
    return n


def sha256(ruta):
    """SHA-256 en hexadecimal, o None si el archivo falta o no se puede leer."""
    h = hashlib.sha256()
    try:
        with open(ruta, 'rb') as fh:
            for bloque in iter(lambda: fh.read(1 << 20), b''):
                h.update(bloque)
    except OSError:
        return None
    return h.hexdigest()


def escritura(salida):
    """Crea output/ si falta; escribe, relee y borra un archivo de prueba (se borra aunque algo falle)."""
    prueba = netcap.fs_path(os.path.join(salida, PRUEBA))
    datos = b'ConfigParser: write test\r\n' + os.urandom(16)
    try:
        os.makedirs(netcap.fs_path(salida), exist_ok=True)
        bien = False
        try:
            with open(prueba, 'wb') as fh:
                fh.write(datos)
            with open(prueba, 'rb') as fh:
                if fh.read() != datos:
                    raise OSError('relectura distinta')
            bien = True
        finally:
            _borrar(prueba, estricto=bien)
    except OSError as exc:
        raise ErrorConfig('PRE-02', SIN_ESCRITURA % (salida, type(exc).__name__))


def _borrar(ruta, estricto):
    """Borra el archivo de prueba. Que no exista no es falla; que no se pueda borrar lo es solo si lo demás salió
    bien (estricto); si ya hubo una falla, se intenta en silencio para no tapar su tipo."""
    try:
        os.remove(ruta)
    except FileNotFoundError:
        pass
    except OSError:
        if estricto:
            raise


def espacio(salida, tamano_entrada):
    """MB libres en la unidad de output/; falla si son menos que máx(200 MB, 4 × entrada)."""
    try:
        libre = shutil.disk_usage(salida).free
    except OSError as exc:
        raise ErrorConfig('PRE-02', SIN_ESCRITURA % (salida, type(exc).__name__))
    necesario = max(MINIMO_MB * MB, FACTOR_ENTRADA * tamano_entrada)
    if libre < necesario:
        raise ErrorConfig('PRE-03', SIN_ESPACIO % (unidad(salida), libre // MB, -(-necesario // MB)))
    return libre // MB


def unidad(ruta):
    """La unidad de Windows (C:, \\\\servidor\\recurso); en Linux, la ruta misma."""
    return os.path.splitdrive(ruta)[0] or ruta


def tamano(carpeta):
    """Bytes de todos los archivos bajo carpeta (0 si es None o no existe; los ilegibles no cuentan)."""
    if carpeta is None:
        return 0
    total = 0
    for base, _, nombres in os.walk(netcap.fs_path(carpeta)):   # AUD-11
        for nombre in nombres:
            try:
                total += os.path.getsize(os.path.join(base, nombre))
            except OSError:
                pass
    return total


def nombres_viejos(raiz):
    """EN-P2 (R4): las entradas de NOMBRES_VIEJOS que existen en el kit (las carpetas, solo si son carpetas)."""
    def existe(rel):
        ruta = os.path.join(raiz, *rel.rstrip('/').split('/'))
        return os.path.isdir(ruta) if rel.endswith('/') else os.path.lexists(ruta)
    return [v for v in NOMBRES_VIEJOS if existe(v[0])]


def revisar_nombres_viejos(raiz):
    """EN-P2 (R4): ErrorConfig CFG-11, que nombra cada nombre viejo encontrado y su nombre nuevo. Antes de leer
    config/: así nunca conviven dos nombres."""
    viejos = nombres_viejos(raiz)
    if viejos:
        raise ErrorConfig('CFG-11', ' '.join([texto for _, _, texto in viejos] + [NOMBRES_VIEJOS_FIN]))
    revisar_parecidos(raiz)


def _forma(nombre):
    """1.8.0 (C-15): el nombre sin lo que se equivoca sin querer: mayúsculas, extensiones (también dobles), separadores, la
    «s» del plural y lo que Windows agrega a una copia («zones_map (1).csv», «zones_map - copy.csv»)."""
    base, antes = nombre.lower(), None
    while base != antes:
        antes = base
        base = base.split(' - ')[0].split('(')[0].strip()
        if os.path.splitext(base)[1] in EXTENSIONES:
            base = os.path.splitext(base)[0]
    return ''.join(c for c in base if c.isalnum() and c != 's')


def parecidos(raiz):
    """1.8.0 (C-15): [(archivo de config/, nombre correcto, existe el correcto)], en orden, de los que casi tienen el nombre
    de uno de EXACTOS. No cuentan los ejemplos (.example), los nombres de la 1.6.0, los respaldos (.bak) ni los ocultos."""
    carpeta = os.path.join(raiz, 'config')
    formas = dict((_forma(n), n) for n in EXACTOS)
    try:
        nombres = sorted(os.listdir(carpeta))
    except OSError:
        return []
    out = []
    for nombre in nombres:
        bueno = formas.get(_forma(nombre))
        ruta = os.path.join(carpeta, nombre)
        if bueno is None or nombre == bueno or nombre.startswith(('.', '~')) or not os.path.isfile(ruta):
            continue
        exacto = os.path.join(carpeta, bueno)
        hay = os.path.isfile(exacto)
        if hay and nombre.lower() == bueno and os.path.samefile(ruta, exacto):
            continue   # Windows: Zones_Map.csv es el mismo archivo
        out.append((nombre, bueno, hay))
    return out


def _mal_nombrado(texto):
    """PRE-06, un solo motivo: un archivo de config/ no se usa por su nombre (los destinatarios tienen su texto, D45)."""
    raise ErrorConfig('PRE-06', texto)


def revisar_parecidos(raiz):
    """1.8.0 (C-15): ErrorConfig PRE-06, que nombra cada archivo parecido y el nombre correcto, si el correcto no está: sin
    zones_map.csv se pierden hallazgos y solo se nota en la línea «Configuration:». Si está, o es de SOLO_AVISO, un aviso."""
    encontrados = parecidos(raiz)
    faltan = [(CASI_BIEN_LIBRO if n.lower().strip().endswith(('.xlsx', '.xls')) else CASI_BIEN) % (n, bueno)
              for n, bueno, hay in encontrados if not hay and bueno not in SOLO_AVISO]
    if faltan:
        _mal_nombrado(' '.join(faltan + [CASI_BIEN_FIN]))
    for nombre, bueno, _hay in encontrados:
        print(SOBRA % (nombre, bueno))


def _parecido(carpeta):
    """D45 (corrección N2): el primer archivo de carpeta (en orden) cuyo nombre en minúsculas contiene «recipients»
    o «destinatarios» y no es age_recipients.txt (nombre exacto) ni el ejemplo (sin distinguir mayúsculas); p. ej.
    age-recipients.txt, recipients.txt, Age_Recipients.txt.txt o «age destinatarios.txt». None si no hay. EN-P2: los
    nombres de la 1.6.0 tampoco cuentan: age_destinatarios.txt lo nombra CFG-11 (no lo tapa PRE-06) y su ejemplo
    puede quedar tras un parche si el cliente lo editó."""
    try:
        nombres = sorted(os.listdir(carpeta))
    except OSError:
        return None
    for nombre in nombres:
        minusculas = nombre.lower()
        if (('recipients' in minusculas or 'destinatarios' in minusculas)
                and nombre not in (DESTINATARIOS, DESTINATARIOS_160) and minusculas not in (EJEMPLO, EJEMPLO_160)
                and os.path.isfile(os.path.join(carpeta, nombre))):
            return nombre
    return None


def destinatarios(raiz):
    """D45: None si no existe config/age_recipients.txt ni otro con nombre casi igual (este da ErrorConfig); si
    existe, autoprueba del cifrado y lectura de las llaves (ESPEC_CIFRADO_160.md §6). Devuelve (llaves públicas,
    avisos). Falla: ErrorConfig con texto fijo."""
    ruta = os.path.join(raiz, 'config', DESTINATARIOS)
    if not os.path.exists(ruta):
        parecido = _parecido(os.path.dirname(ruta))
        if parecido is not None:
            _mal_nombrado(NOMBRE_PARECIDO % parecido)
        return None
    try:
        cifrado.autoprueba()
    except cifrado.ErrorAutoprueba as exc:
        raise ErrorConfig('PRE-04', AUTOPRUEBA_FALLA % exc.args[0])
    except Exception as exc:
        raise ErrorConfig('PRE-04', AUTOPRUEBA_FALLA % type(exc).__name__)
    try:
        return cifrado.leer_destinatarios(ruta)
    except cifrado.ErrorDestinatarios as exc:
        raise ErrorConfig('PRE-05', exc.args[0])


def escribir_captura(carpeta):
    """Escribe la captura sintética en carpeta (la crea). Falla de escritura: ErrorConfig con su texto."""
    try:   # W-04: la ruta de la captura pasa de 260 caracteres con el kit en una carpeta de unos 190
        os.makedirs(netcap.fs_path(carpeta))
        with open(netcap.fs_path(os.path.join(carpeta, CAPTURA_NOMBRE)), 'w', encoding='ascii', newline='\n') as fh:
            fh.write(CAPTURA)
    except OSError as exc:
        raise ErrorConfig('PRE-02', SIN_ESCRITURA % (carpeta, type(exc).__name__))
