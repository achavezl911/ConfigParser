# -*- coding: utf-8 -*-
"""Comprobación local y de CI (1.6.0, D42): el único guion de comprobación. Solo biblioteca estándar.

Uso, desde cualquier carpeta:  python tools/ci_local.py

Pasos, todos con el mismo intérprete (sys.executable):
  1. suite: python -m unittest discover -s tests -t .
  2. selftest: python motor/netcap_parser.py --selftest --samples tests/netcap/samples
  3. entrega: tools/armar_entrega.py dos veces en carpetas temporales; los dos zips deben ser idénticos.
  4. comprobar (D44): extrae la entrega en una ruta con espacios y acentos y corre comprobar.py: código 0, «READY»,
     un export.zip en salida/comprobacion_*/resultado/ y entrada/ vacía.
  5. procesar: extrae la entrega en una ruta con espacios y acentos, copia las muestras a entrada/ y corre
     procesar.py: código 0 o 2 y salida/<corrida>/export.zip con su .sha256 (que debe coincidir).
  6. cifrado (D45): genera una identidad con tools/llaves.py (en la carpeta temporal, fuera de la entrega), extrae
     la entrega en una ruta con espacios y acentos, escribe config/age_destinatarios.txt con su llave pública y la
     captura sintética de comprobar en entrada/, y corre procesar.py: código 0 o 2 y un export.zip.age que empieza
     con «age-encryption.org/v1», con su .sha256 (que debe coincidir) y sin .tmp; tools/descifrar.py lo abre con
     la identidad, comprueba export.zip.sha256 y lo descifrado es igual a export.zip.
  7. parche (161-F, EP12 y EP15): tests/test_parche_invariante.py, sin omitir: kit base sintético de b714045, parche
     de tools/armar_parche.py aplicado con aplicar_parche.sh, igual al kit completo destino; y la cadena.

Cada paso es una función que devuelve (bien, detalle); un paso que falla no impide correr los demás. Las carpetas
temporales se borran al terminar. Imprime un resumen «paso: OK/FALLA» y devuelve 0 solo si todos pasan.
Los procesos hijos escriben su consola en UTF-8 (PYTHONIOENCODING) para que la salida capturada se lea igual en
Linux y en Windows; no cambia la codificación de los archivos que leen o escriben. Llevan CONFIGPARSER_CI_LOCAL=1: las
pruebas del aplicador de parches que necesitan la base 1.6.0 (historia de git) fallan en lugar de omitirse (161-E1).
"""

import contextlib
import glob
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
import zipfile

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUESTRAS = os.path.join(RAIZ, 'tests', 'netcap', 'samples', 'inputs')
RUTA_RARA = 'ConfigParser prueba ñá'
LIMITE_S = 1800   # por proceso hijo
CODIGOS_PROCESAR = (0, 2)
INTRO_AGE = b'age-encryption.org/v1\n'


@contextlib.contextmanager
def temporal():
    """Carpeta temporal que se borra al salir, pase lo que pase."""
    tmp = tempfile.mkdtemp(prefix='ci_local_')
    try:
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def correr(args, cwd=RAIZ):
    """Corre [sys.executable] + args; devuelve (código, salida combinada como texto)."""
    env = dict(os.environ, PYTHONIOENCODING='utf-8', CONFIGPARSER_CI_LOCAL='1')   # 161-E1: sin omitir el parche
    r = subprocess.run([sys.executable] + list(args), cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LIMITE_S)
    return r.returncode, r.stdout.decode('utf-8', 'replace')


def _ultima(texto, inicio):
    """Última línea de texto que empieza con inicio ('' si no hay)."""
    lineas = [ln.strip() for ln in texto.splitlines() if ln.strip().startswith(inicio)]
    return lineas[-1] if lineas else ''


def _mostrar(titulo, texto):
    """Ante una falla, la salida del proceso hijo queda en la consola (en CI es el registro)."""
    print('--- %s: salida ---' % titulo)
    print(texto.rstrip())
    print('--- fin ---')


def paso_suite():
    codigo, salida = correr(['-m', 'unittest', 'discover', '-s', 'tests', '-t', '.'])
    final = [ln.strip() for ln in salida.splitlines() if ln.strip().startswith(('OK', 'FAILED'))]
    detalle = '%s; %s; código %d' % (_ultima(salida, 'Ran '), final[-1] if final else 'sin resultado', codigo)
    if codigo != 0:
        _mostrar('suite', salida)
    return codigo == 0, detalle


def paso_selftest():
    codigo, salida = correr([os.path.join('motor', 'netcap_parser.py'), '--selftest', '--samples',
                             os.path.join('tests', 'netcap', 'samples')])
    detalle = '%s; código %d' % (_ultima(salida, 'Resultado:') or 'sin resultado', codigo)
    if codigo != 0:
        _mostrar('selftest', salida)
    return codigo == 0, detalle


def armar(destino):
    """Arma la entrega en destino; devuelve la ruta del zip o None (y muestra la salida) si falla."""
    codigo, salida = correr([os.path.join('tools', 'armar_entrega.py'), destino])
    zips = glob.glob(os.path.join(destino, 'ConfigParser_v*.zip'))
    if codigo != 0 or len(zips) != 1:
        _mostrar('armar_entrega', salida)
        return None
    return zips[0]


def _sha(ruta):
    with open(ruta, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def paso_entrega():
    with temporal() as tmp:
        z1 = armar(os.path.join(tmp, 'd1'))
        z2 = armar(os.path.join(tmp, 'd2'))
        if not z1 or not z2:
            return False, 'armar_entrega falló'
        if os.path.basename(z1) != os.path.basename(z2):
            return False, 'nombres distintos: %s y %s' % (os.path.basename(z1), os.path.basename(z2))
        s1, s2 = _sha(z1), _sha(z2)
        if s1 != s2:
            return False, '%s no es reproducible (%s… y %s…)' % (os.path.basename(z1), s1[:12], s2[:12])
        return True, '%s idéntico en las dos corridas (%s…)' % (os.path.basename(z1), s1[:12])


def extraer(tmp):
    """Arma la entrega y la extrae en tmp/RUTA_RARA; devuelve la carpeta del producto o None si armar falló."""
    zpath = armar(os.path.join(tmp, 'dist'))
    if not zpath:
        return None
    destino = os.path.join(tmp, RUTA_RARA)
    with zipfile.ZipFile(zpath) as zf:
        zf.extractall(destino)
    return os.path.join(destino, os.path.splitext(os.path.basename(zpath))[0])


def paso_comprobar():
    with temporal() as tmp:
        raiz = extraer(tmp)
        if not raiz:
            return False, 'armar_entrega falló'
        if not os.path.isfile(os.path.join(raiz, 'comprobar.py')):
            return False, 'la entrega no trae comprobar.py'
        codigo, salida = correr(['comprobar.py'], cwd=raiz)
        zips = glob.glob(os.path.join(raiz, 'salida', 'comprobacion_*', 'resultado', 'export.zip'))
        entrada = os.path.join(raiz, 'entrada')
        problemas = []
        if codigo != 0:
            problemas.append('código %d' % codigo)
        if not _ultima(salida, 'READY:'):   # EN-D: antes «LISTO:»
            problemas.append('sin «READY»')
        if len(zips) != 1:
            problemas.append('%d export.zip' % len(zips))
        if not os.path.isdir(entrada) or os.listdir(entrada):
            problemas.append('entrada/ no quedó vacía')
        if problemas:
            _mostrar('comprobar.py', salida)
            return False, '%s (en «%s»)' % ('; '.join(problemas), RUTA_RARA)
        return True, 'código 0, «READY» y export.zip en «%s»' % RUTA_RARA


def paso_procesar():
    with temporal() as tmp:
        raiz = extraer(tmp)
        if not raiz:
            return False, 'armar_entrega falló'
        entrada = os.path.join(raiz, 'entrada')
        if not os.path.isfile(os.path.join(raiz, 'procesar.py')) or not os.path.isdir(entrada):
            return False, 'la entrega no trae procesar.py y entrada/'
        muestras = sorted(n for n in os.listdir(MUESTRAS) if os.path.isfile(os.path.join(MUESTRAS, n)))
        for nombre in muestras:
            shutil.copy(os.path.join(MUESTRAS, nombre), entrada)
        codigo, salida = correr(['procesar.py'], cwd=raiz)
        zips = glob.glob(os.path.join(raiz, 'salida', '*', 'export.zip'))
        problemas = []
        if codigo not in CODIGOS_PROCESAR:
            problemas.append('código %d' % codigo)
        if len(zips) != 1:
            problemas.append('%d export.zip' % len(zips))
        elif not os.path.isfile(zips[0] + '.sha256'):
            problemas.append('export.zip sin .sha256')
        else:
            with open(zips[0] + '.sha256', encoding='utf-8') as fh:
                if fh.read().split()[:1] != [_sha(zips[0])]:
                    problemas.append('el .sha256 no coincide con export.zip')
        if problemas:
            _mostrar('procesar.py', salida)
            return False, '%s (en «%s», %d muestras)' % ('; '.join(problemas), RUTA_RARA, len(muestras))
        return True, 'código %d; export.zip y .sha256 en «%s» (%d muestras)' % (codigo, RUTA_RARA, len(muestras))


def _motor():
    """Las primitivas del cifrado y la verificación previa del producto (la captura sintética)."""
    if RAIZ not in sys.path:
        sys.path.insert(0, RAIZ)
    from motor import cifrado_primitivas, previa
    return cifrado_primitivas, previa


def _descifrar(identidad, age, destino):
    """I (D45): tools/descifrar.py abre export.zip.age, comprueba export.zip.sha256 y da los bytes de export.zip."""
    codigo, salida = correr([os.path.join(RAIZ, 'tools', 'descifrar.py'), identidad, age, destino])
    problemas = []
    if codigo != 0 or 'Huella: coincide con export.zip.sha256' not in salida:
        problemas.append('descifrar.py: código %d' % codigo)
    elif _sha(destino) != _sha(age[:-4]):
        problemas.append('lo descifrado no es igual a export.zip')
    if problemas:
        _mostrar('descifrar.py', salida)
    return problemas


def paso_cifrado():
    _, previa = _motor()
    with temporal() as tmp:
        identidad = os.path.join(tmp, 'identidad.txt')   # fuera de la entrega extraída, como en la oficina
        codigo, salida = correr([os.path.join(RAIZ, 'tools', 'llaves.py'), 'generar', identidad])
        destinatario = salida.strip()
        if codigo != 0 or not destinatario.startswith('age1'):
            _mostrar('llaves.py generar', salida)
            return False, 'llaves.py generar: código %d' % codigo
        raiz = extraer(tmp)
        if not raiz:
            return False, 'armar_entrega falló'
        with open(os.path.join(raiz, 'config', 'age_destinatarios.txt'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('# generado por ci_local.py\n%s\n' % destinatario)
        with open(os.path.join(raiz, 'entrada', previa.CAPTURA_NOMBRE), 'w', encoding='ascii', newline='\n') as fh:
            fh.write(previa.CAPTURA)
        codigo, salida = correr(['procesar.py'], cwd=raiz)
        ages = glob.glob(os.path.join(raiz, 'salida', '*', 'export.zip.age'))
        problemas = []
        if codigo not in CODIGOS_PROCESAR:
            problemas.append('código %d' % codigo)
        if len(ages) != 1:
            problemas.append('%d export.zip.age' % len(ages))
        else:
            with open(ages[0], 'rb') as fh:
                if fh.read(len(INTRO_AGE)) != INTRO_AGE:
                    problemas.append('export.zip.age no empieza con age-encryption.org/v1')
            if not os.path.isfile(ages[0] + '.sha256'):
                problemas.append('export.zip.age sin .sha256')
            else:
                with open(ages[0] + '.sha256', encoding='utf-8') as fh:
                    if fh.read().split()[:1] != [_sha(ages[0])]:
                        problemas.append('el .sha256 no coincide con export.zip.age')
            problemas += _descifrar(identidad, ages[0], os.path.join(tmp, 'descifrado.zip'))
        if glob.glob(os.path.join(raiz, 'salida', '*', '*.tmp')):
            problemas.append('quedó un .tmp')
        if not _ultima(salida, 'Encryption: export.zip.age'):   # EN-D
            problemas.append('sin la línea «Encryption: export.zip.age»')
        if problemas:
            _mostrar('procesar.py (cifrado)', salida)
            return False, '%s (en «%s»)' % ('; '.join(problemas), RUTA_RARA)
        return True, ('código %d; export.zip.age (age-encryption.org/v1) y su .sha256 en «%s»; descifrado con '
                      'tools/descifrar.py = export.zip' % (codigo, RUTA_RARA))


def paso_parche():
    """161-F: el invariante del parche (EP12) y la cadena (EP15); con CONFIGPARSER_CI_LOCAL=1 no se omiten."""
    codigo, salida = correr(['-m', 'unittest', '-v', 'tests.test_parche_invariante'])
    hechos = [e for e in ('test_ep12', 'test_ep15')
              if any(ln.startswith(e) and ln.rstrip().endswith('... ok') for ln in salida.splitlines())]
    bien = codigo == 0 and len(hechos) == 2 and 'skipped' not in salida
    if not bien:
        _mostrar('invariante del parche', salida)
        return False, 'EP12/EP15: código %d; pasan %s' % (codigo, ', '.join(hechos) or 'ninguno')
    return True, 'EP12 (parchado = kit completo destino, lista byte a byte) y EP15 (cadena), sin omitir'


def main():
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
    pasos = [('suite', paso_suite), ('selftest', paso_selftest), ('entrega', paso_entrega),
             ('comprobar', paso_comprobar), ('procesar', paso_procesar), ('cifrado', paso_cifrado),
             ('parche', paso_parche)]
    resultados = []
    for nombre, paso in pasos:
        print('== %s ...' % nombre, flush=True)
        try:
            bien, detalle = paso()
        except subprocess.TimeoutExpired:
            bien, detalle = False, 'tiempo agotado (%d s)' % LIMITE_S
        except Exception as exc:   # un paso roto es una FALLA, no una traza que corta el resumen
            traceback.print_exc()
            bien, detalle = False, 'excepción %s' % type(exc).__name__
        print('   %s' % ('OK' if bien else 'FALLA'), flush=True)
        resultados.append((nombre, bien, detalle))
    print('\nResumen (Python %s):' % sys.version.split()[0])
    for nombre, bien, detalle in resultados:
        print('  %s: %s (%s)' % (nombre, 'OK' if bien else 'FALLA', detalle))
    todos = all(bien for _, bien, _ in resultados)
    print('Resultado: %s' % ('OK' if todos else 'FALLA'))
    return 0 if todos else 1


if __name__ == '__main__':
    sys.exit(main())
