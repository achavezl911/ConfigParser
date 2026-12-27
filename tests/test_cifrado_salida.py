# -*- coding: utf-8 -*-
"""Salida cifrada en formato age (1.6.0, D45, micro cambio H): criterios (c) a (i) del contrato, sobre corridas.

Corridas del orquestador (procesar y comprobar) en un árbol temporal con la captura sintética de comprobar y
destinatarios generados en la prueba; lo cifrado se abre con el descifrador de test_cifrado.py. Las fallas se
simulan parcheando motor.cifrado (open, cifrar_archivo, verificar_archivo), motor.orquestador (open) y
motor.netcap.pipeline (autochequeo). Además: la llave de archivo no aparece en ningún archivo ni en la consola.
Solo datos sintéticos. Los criterios (a), (b), (j) y (k) están en test_cifrado.py.

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
"""

import base64
import builtins
import contextlib
import errno
import glob
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import cifrado as C  # noqa: E402
from motor import cifrado_primitivas as P  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor import previa as PR  # noqa: E402
from motor import traza as TR  # noqa: E402
from motor.netcap import pipeline  # noqa: E402
from tests.test_cifrado import (A_DESTINATARIO, B_DESTINATARIO, ORDEN_BAJO, _escribir, _leer,  # noqa: E402
                                descifrar, generar, publica_de, secreto_de)


def _orq(funcion, raiz):
    """Corre O.main u O.comprobar con la consola capturada: (código, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        codigo = funcion(raiz)
    return codigo, out.getvalue(), err.getvalue()


def _antes_del_cierre(out):
    """Líneas de la consola antes del bloque «CIERRE DE SITIO» (D47), que va al final con su línea en blanco."""
    lineas = out.splitlines()
    return lineas[:lineas.index(O.CIERRE_TITULO) - 1] if O.CIERRE_TITULO in lineas else lineas


class _Arbol(unittest.TestCase):
    """Árbol mínimo (sin SHA256SUMS.txt) con la captura sintética en input/ y, si se pide, destinatarios."""

    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='cifrado_arbol_')
        self.addCleanup(shutil.rmtree, self.raiz, True)
        _escribir(os.path.join(self.raiz, 'input', PR.CAPTURA_NOMBRE), PR.CAPTURA)
        self.archivo = os.path.join(self.raiz, 'config', PR.DESTINATARIOS)

    def destinatarios(self, n):
        """Escribe config/age_recipients.txt con n llaves generadas (y comentarios); devuelve las llaves."""
        llaves = [generar() for _ in range(n)]
        _escribir(self.archivo, '# destinatarios sintéticos\n\n' + ''.join(d + '\n' for _, d, _ in llaves))
        return llaves

    def corrida(self, salida=None):
        """La carpeta de la única corrida (o comprobación) y su contenido."""
        carpetas = [c for c in glob.glob(os.path.join(glob.escape(self.raiz), 'output', '*')) if os.path.isdir(c)]
        self.assertEqual(len(carpetas), 1, carpetas)
        carpeta = carpetas[0]
        if os.path.basename(carpeta).startswith('check_'):
            carpeta = os.path.join(carpeta, 'result')
        return carpeta, sorted(os.listdir(carpeta))

    def assert_zip_intacto(self, carpeta, out):
        """export.zip coincide con su .sha256 y con el SHA-256 de la consola."""
        sha = hashlib.sha256(_leer(os.path.join(carpeta, 'export.zip'))).hexdigest()
        self.assertEqual(_leer(os.path.join(carpeta, 'export.zip.sha256')), ('%s  export.zip\n' % sha).encode())
        self.assertIn('SHA-256: %s\n' % sha, out)

    def assert_cifrado(self, codigo_esperado, llaves, funcion=O.main):
        codigo, out, err = _orq(funcion, self.raiz)
        self.assertEqual(codigo, codigo_esperado, out + err)
        carpeta, nombres = self.corrida()
        self.assertEqual(nombres, ['export', 'export.zip', 'export.zip.age', 'export.zip.age.sha256',
                                   'export.zip.sha256', 'local_only'])
        self.assert_zip_intacto(carpeta, out)
        age = os.path.join(carpeta, 'export.zip.age')
        cifrado, claro = _leer(age), _leer(os.path.join(carpeta, 'export.zip'))
        sha = hashlib.sha256(cifrado).hexdigest()
        self.assertEqual(_leer(age + '.sha256'), ('%s  export.zip.age\n' % sha).encode())
        for _, _, identidad in llaves:
            self.assertEqual(descifrar(cifrado, secreto_de(identidad)), claro)
        n = len(llaves)
        bloque = [O.CIFRADO_SI % (n, 'recipient' if n == 1 else 'recipients'), O.CIFRADO_SHA % sha, O.LLEVAR]
        if n == 1:
            bloque.append('Warning [PRE-11]: %s.' % C.AVISO_UNO)   # 161-C
        lineas = out.splitlines()
        i = lineas.index(bloque[0])
        self.assertEqual(lineas[i:i + len(bloque)], bloque)
        self.assertEqual(sum(1 for ln in lineas if ln.startswith('Encryption:')), 1)
        self.assertEqual(lineas[i - 1], 'Read export/00_README_REVIEW.md before sending')
        self.assertIn('Configuration: %s; ' % PR.DESTINATARIOS, out)
        self.assertNotIn('ERROR', err)
        return out, err, carpeta

    def assert_codigo_1(self, mensaje, motivo='PRE-05'):
        """Procesar y comprobar: código 1 con el mensaje y su código de motivo (161-B), antes de procesar (output/
        vacía). Devuelve la consola."""
        consola = ''
        for funcion in (O.main, O.comprobar):
            with self.subTest(funcion=funcion.__name__):
                codigo, out, err = _orq(funcion, self.raiz)
                consola += out + err
                self.assertEqual(codigo, 1, out + err)
                self.assertEqual(err, 'ERROR [%s]: %s\n' % (motivo, mensaje))
                # previa la crea; 161-C: con output/last_error.txt y el código, nada más
                self.assertEqual(os.listdir(os.path.join(self.raiz, 'output')), [TR.ULTIMO])
                with open(os.path.join(self.raiz, 'output', TR.ULTIMO), encoding='utf-8') as fh:
                    self.assertTrue(fh.read().startswith('error %s · ' % motivo))
                self.assertNotIn('Pre-check: passed', out)
        return consola


class TestC_SinDestinatarios(_Arbol):
    """(c) Sin config/age_recipients.txt: la salida es la de antes y la consola dice «Encryption: no»."""

    def test_c_sin_archivo(self):
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        carpeta, nombres = self.corrida()
        self.assertEqual(nombres, ['export', 'export.zip', 'export.zip.sha256', 'local_only'])
        self.assert_zip_intacto(carpeta, out)
        lineas = _antes_del_cierre(out)
        self.assertEqual(lineas[-1], 'Encryption: no (there is no config/age_recipients.txt)')
        self.assertEqual(lineas[-2], 'Read export/00_README_REVIEW.md before sending')
        self.assertEqual(sum(1 for ln in lineas if 'Encryption' in ln or '.age' in ln), 1)
        self.assertIn('Configuration: (none); ', out)
        self.assertEqual(err, '')


class TestD_ConDestinatarios(_Arbol):
    """(d) Con destinatarios válidos: .age, .age.sha256, aviso de qué se lleva, código 0 y sin .tmp; comprobar
    también cifra. La llave de archivo no aparece en ningún archivo ni en la consola."""

    def test_d_procesar(self):
        llaves = self.destinatarios(2)
        devueltas = []
        real = C.cifrar_archivo

        def espia(*a, **k):
            devueltas.append(real(*a, **k))
            return devueltas[-1]
        with mock.patch('motor.cifrado.cifrar_archivo', side_effect=espia):
            out, err, carpeta = self.assert_cifrado(0, llaves)
        self.assertEqual(len(devueltas), 1)
        llave = devueltas[0]
        formas = [llave, llave.hex().encode(), llave.hex().upper().encode(), base64.b64encode(llave).rstrip(b'=')]
        for forma in formas:
            self.assertNotIn(forma.decode('latin-1'), out + err)
        for base, _, nombres in os.walk(os.path.join(self.raiz, 'output')):
            for nombre in nombres:
                datos = _leer(os.path.join(base, nombre))
                for forma in formas:
                    self.assertNotIn(forma, datos, nombre)

    def test_d_comprobar(self):
        llaves = self.destinatarios(2)
        out, _, carpeta = self.assert_cifrado(0, llaves, funcion=O.comprobar)
        self.assertEqual(out.splitlines()[-1], PR.LISTO)
        self.assertTrue(os.path.basename(os.path.dirname(carpeta)).startswith('check_'))


class TestE_Codigo2(_Arbol):
    """(e) Corrida con código 2 (un docx dañado): se cifra y el código sigue en 2."""

    def test_e_codigo_2(self):
        _escribir(os.path.join(self.raiz, 'input', 'danado.docx'), b'PK\x03\x04 no es un zip')
        self.assert_cifrado(2, self.destinatarios(3))


class TestF_ReglasDelArchivo(_Arbol):
    """(f) Cada regla de ESPEC §6: código 1 antes de procesar, sin carpeta de salida, en procesar y en comprobar."""

    def assert_rechazo(self, contenido, mensaje):
        _escribir(self.archivo, contenido)
        return self.assert_codigo_1(mensaje)

    def linea(self, n, texto, motivo):
        """Mensaje esperado: los primeros 8 caracteres, con «?» en lo que no es ASCII imprimible."""
        return C.ERROR_LINEA % (n, ''.join(c if 32 <= ord(c) <= 126 else '?' for c in texto[:8]), motivo)

    def test_f_mal_formada(self):
        _, d, _ = generar()
        publica = publica_de(d)
        malas = ('age1abc', d[:-1] + ('q' if d[-1] != 'q' else 'p'), d.upper(), d[:20] + d[20:].upper(), d + 'q',
                 P.bech32_codificar('agf', publica), P.bech32_codificar('age', publica[:31]),
                 P.bech32_codificar('age', publica + b'\0'), 'age1 ' + d[5:], 'ágé1' + d[4:], 'x' * 70)
        for mala in malas:
            with self.subTest(linea=mala):
                self.assert_rechazo('# uno\n\n%s\n' % mala, self.linea(3, mala, C.MOTIVO_FORMA))

    def test_f_post_cuantica(self):
        pq = 'age1pq1' + 'q' * 1950
        self.assert_rechazo('%s\n' % pq, self.linea(1, pq, C.MOTIVO_PQ))
        self.assertIn('tools/llaves.py generar', C.MOTIVO_PQ)
        self.assertIn('age-keygen -pq=false', C.MOTIVO_PQ)

    def test_f_llaves_de_prueba(self):
        _, d, _ = generar()
        for prueba in (B_DESTINATARIO, A_DESTINATARIO):
            with self.subTest(llave=prueba[:8]):
                self.assert_rechazo('%s\n%s\n' % (d, prueba), self.linea(2, prueba, C.MOTIVO_PRUEBA))

    def test_f_orden_bajo(self):
        for punto in ORDEN_BAJO:
            self.assertEqual(P.x25519(os.urandom(32), punto), bytes(32))
            texto = P.bech32_codificar('age', punto)
            with self.subTest(punto=texto[:12]):
                self.assert_rechazo('  %s  \n' % texto, self.linea(1, texto, C.MOTIVO_ORDEN_BAJO))

    def test_f_sin_lineas_utiles(self):
        for contenido in ('', '\n\n', '# solo comentarios\n   \n\t# otro\n', '﻿# con BOM\n'):
            with self.subTest(contenido=contenido):
                self.assert_rechazo(contenido, C.ERROR_VACIO)

    def test_f_llave_privada(self):
        """Una identidad AGE-SECRET-KEY-1… (o en minúsculas) pegada: motivo propio y solo su prefijo fijo."""
        _, d, identidad = generar()
        for privada in (identidad, identidad.lower()):
            with self.subTest(muestra=privada[:8]):
                consola = self.assert_rechazo('# uno\n%s\n  %s  \n' % (d, privada),
                                              self.linea(3, privada, C.MOTIVO_PRIVADA))
                self.assertIn('("%s")' % privada[:8], consola)
                self.assertNotIn(privada[8:16], consola)
                self.assertNotIn(identidad[16:].lower(), consola.lower())
                for base, _, nombres in os.walk(os.path.join(self.raiz, 'output')):
                    self.assertEqual([n for n in nombres if n != TR.ULTIMO], [], base)   # 161-C
        self.assertEqual(C.MOTIVO_PRIVADA, 'is a PRIVATE key: it must not be on this computer. Delete it from this '
                         'file and from this computer, and keep only the public keys (age1…).')

    def test_f_mas_de_20(self):
        llaves = [generar()[1] for _ in range(21)]
        self.assert_rechazo('\n'.join(llaves) + '\n', C.ERROR_DEMASIADOS % 21)

    def test_f_ilegible(self):
        self.assert_rechazo(b'\xff\xfeage1', C.ERROR_LEER % 'UnicodeDecodeError')
        os.remove(self.archivo)
        os.makedirs(self.archivo)   # una carpeta con el nombre del archivo
        for funcion in (O.main, O.comprobar):
            codigo, out, err = _orq(funcion, self.raiz)
            self.assertEqual(codigo, 1, out + err)
            self.assertTrue(err.startswith('ERROR [PRE-05]: Could not read config/age_recipients.txt ('), err)

    def test_f_autoprueba_falla(self):
        _escribir(self.archivo, generar()[1] + '\n')
        with mock.patch.object(C, 'KAT1_SHA256', '0' * 64):
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 1, out + err)
        self.assertEqual(err, 'ERROR [PRE-04]: %s\n' % (PR.AUTOPRUEBA_FALLA % 'kat1'))
        self.assertEqual(os.listdir(os.path.join(self.raiz, 'output')), [TR.ULTIMO])   # 161-C

    def test_lectura_valida(self):
        """BOM, CRLF, espacios, comentarios y duplicadas: 20 distintas son el máximo y se usan en orden."""
        llaves = [generar()[1] for _ in range(20)]
        contenido = '﻿# comentario\r\n\r\n' + ''.join('  %s\t\r\n' % d for d in llaves) + llaves[0] + '\r\n'
        _escribir(self.archivo, contenido)
        leidas, avisos = C.leer_destinatarios(self.archivo)
        self.assertEqual(leidas, [publica_de(d) for d in llaves])
        self.assertEqual(avisos, [])
        _escribir(self.archivo, '%s\n%s\n' % (llaves[0], llaves[0]))
        self.assertEqual(C.leer_destinatarios(self.archivo), ([publica_de(llaves[0])], [C.AVISO_UNO]))
        self.assertIsNone(PR.destinatarios(os.path.join(self.raiz, 'otra')))


class TestF_NombreCasiIgual(_Arbol):
    """(f) Sin el nombre exacto, otro archivo de config/ cuyo nombre contiene «recipients» o «destinatarios» (sin
    distinguir mayúsculas) y no es el ejemplo: código 1 antes de procesar, en procesar y en comprobar (corrección N2:
    antes solo los que empezaban por age_destinatarios). Con el nombre exacto, los demás no cuentan. EN-P2: el nombre
    de la 1.6.0 da CFG-11 (tests/test_nombres_160.py)."""

    def otro(self, nombre, contenido=None):
        _escribir(os.path.join(self.raiz, 'config', nombre), generar()[1] + '\n' if contenido is None else contenido)

    def test_f_texto_fijo(self):
        self.assertEqual(PR.NOMBRE_PARECIDO % 'x', 'There is a recipients file with another name (x). Rename it to '
                         'age_recipients.txt (Windows may hide the .txt extension) and run again.')

    def ejemplo(self):
        self.otro(PR.EJEMPLO, _leer(os.path.join(RAIZ, 'config', PR.EJEMPLO)))

    def test_f_nombre_casi_igual(self):
        self.ejemplo()
        for nombre in ('age_recipients.txt.txt', 'Age_Recipients.TXT', 'AGE_DESTINATARIOS - copia.txt'):
            with self.subTest(nombre=nombre):
                self.otro(nombre)
                if not os.path.exists(self.archivo):   # en Windows, Age_Recipients.TXT es el nombre exacto
                    self.assert_codigo_1(PR.NOMBRE_PARECIDO % nombre, 'PRE-06')
                os.remove(os.path.join(self.raiz, 'config', nombre))
        # EN-P6: donde no se distinguen mayúsculas (Windows), Age_Destinatarios.TXT ES config/age_destinatarios.txt,
        # el nombre de la 1.6.0, y CFG-11 va antes que PRE-06; donde se distinguen (Linux), es un nombre parecido.
        nombre = 'Age_Destinatarios.TXT'
        with self.subTest(nombre=nombre):
            self.otro(nombre)
            if os.path.exists(os.path.join(self.raiz, 'config', 'age_destinatarios.txt')):
                texto = [t for v, _, t in PR.NOMBRES_VIEJOS if v == 'config/age_destinatarios.txt'][0]
                self.assert_codigo_1('%s %s' % (texto, PR.NOMBRES_VIEJOS_FIN), 'CFG-11')
            else:
                self.assert_codigo_1(PR.NOMBRE_PARECIDO % nombre, 'PRE-06')
            os.remove(os.path.join(self.raiz, 'config', nombre))

    def test_f_nombre_parecido_n2(self):
        """N2 (AUD-02b): con guion, sin «age_», con espacio o con mayúsculas y .txt.txt; el texto lleva ese nombre."""
        self.ejemplo()
        for nombre in ('age-destinatarios.txt', 'destinatarios.txt', 'Age_Destinatarios.txt.txt',
                       'age destinatarios.txt', 'age-recipients.txt', 'recipients.txt',   # EN-P2: el nombre nuevo
                       'Age_Recipients.txt.txt'):
            with self.subTest(nombre=nombre):
                self.otro(nombre)
                self.assertFalse(os.path.exists(self.archivo))
                self.assertIn('(%s)' % nombre, self.assert_codigo_1(PR.NOMBRE_PARECIDO % nombre, 'PRE-06'))
                os.remove(os.path.join(self.raiz, 'config', nombre))

    def test_f_solo_el_ejemplo(self):
        self.ejemplo()
        codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 0, out + err)
        self.assertEqual(_antes_del_cierre(out)[-1], 'Encryption: no (there is no config/age_recipients.txt)')
        self.assertEqual(self.corrida()[1], ['export', 'export.zip', 'export.zip.sha256', 'local_only'])

    def test_f_exacto_y_casi_igual(self):
        llaves = self.destinatarios(2)
        self.otro('age_recipients.txt.txt')
        self.assert_cifrado(0, llaves)


class TestG_FallaDelCifrado(_Arbol):
    """(g) Falla al escribir el .tmp y verificación que no coincide (simuladas): código 4, sin .tmp ni .age y
    export.zip intacto. Una interrupción durante el cifrado borra el .tmp y da código 1."""

    def assert_codigo_4(self, tipo, parche):
        self.destinatarios(2)
        with parche:
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, O.CODIGO_CIFRADO, out + err)
        carpeta, nombres = self.corrida()
        self.assertEqual(nombres, ['export', 'export.zip', 'export.zip.sha256', 'local_only'])
        self.assert_zip_intacto(carpeta, out)
        self.assertEqual(err, 'ERROR [COR-01]: %s\n' % (O.NO_CIFRADO % (tipo, carpeta)))   # 161-C
        self.assertNotIn('Encryption:', out)
        self.assertNotIn('Internal ERROR', err)
        return carpeta

    def test_g_falla_al_escribir_el_tmp(self):
        parciales = []

        class Lleno:
            """El .tmp acepta el encabezado y el nonce y luego el disco se llena."""

            def __init__(self, ruta, fh):
                self.ruta, self.fh, self.n = ruta, fh, 0

            def write(self, datos):
                self.n += 1
                if self.n > 2:
                    self.fh.flush()
                    parciales.append(os.path.getsize(self.ruta))
                    raise OSError(errno.ENOSPC, 'simulado')
                return self.fh.write(datos)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.fh.close()

        def abrir(ruta, modo='r', *a, **k):
            fh = builtins.open(ruta, modo, *a, **k)
            return Lleno(ruta, fh) if ruta.endswith('.age.tmp') and 'w' in modo else fh
        self.assert_codigo_4('OSError', mock.patch('motor.cifrado.open', create=True, side_effect=abrir))
        self.assertEqual(len(parciales), 1)
        self.assertGreater(parciales[0], 0)   # hubo un .tmp a medias y se borró

    def test_g_verificacion_no_coincide(self):
        real = C.verificar_archivo

        def alterar_y_verificar(ruta, llave, sha):
            with open(ruta, 'r+b') as fh:   # el disco devuelve un byte distinto
                fh.seek(-20, os.SEEK_END)
                b = fh.read(1)
                fh.seek(-20, os.SEEK_END)
                fh.write(bytes((b[0] ^ 1,)))
            return real(ruta, llave, sha)
        self.assert_codigo_4('ErrorVerificacion',
                             mock.patch('motor.cifrado.verificar_archivo', side_effect=alterar_y_verificar))

    def test_g_falla_el_sha256_del_age(self):
        def abrir(ruta, *a, **k):
            if ruta.endswith('.age.sha256'):
                raise PermissionError('simulado')
            return builtins.open(ruta, *a, **k)
        self.assert_codigo_4('PermissionError', mock.patch('motor.orquestador.open', create=True, side_effect=abrir))

    def test_g_interrupcion(self):
        self.destinatarios(1)
        tmps = []

        def interrumpir(ruta, llave, sha):
            tmps.append(os.path.isfile(ruta))
            raise KeyboardInterrupt
        with mock.patch('motor.cifrado.verificar_archivo', side_effect=interrumpir):
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 1, out + err)
        self.assertEqual(tmps, [True])
        carpeta, nombres = self.corrida()
        self.assertEqual(nombres, ['local_only'])   # 1.8.0 (D-153): no queda un paquete en claro
        self.assertEqual(err, 'Interrupted.\n')


class TestH_Codigo3(_Arbol):
    """(h) Código 3 (el autochequeo encontró un secreto, simulado): no hay paquete y no se cifra."""

    def test_h_codigo_3(self):
        self.destinatarios(2)
        real = pipeline.SecretValueCheck.leaks

        def con_fuga(checker, hits):
            return real(checker, hits) or [('tables/devices.csv', 2, 'password', 8, 'Zq9vLx7K')]
        with mock.patch.object(pipeline.SecretValueCheck, 'leaks', autospec=True, side_effect=con_fuga), \
                mock.patch('motor.cifrado.cifrar_archivo') as cifrar:
            codigo, out, err = _orq(O.main, self.raiz)
        self.assertEqual(codigo, 3, out + err)
        cifrar.assert_not_called()
        _, nombres = self.corrida()
        self.assertEqual(nombres, ['local_only'])
        self.assertNotIn('Cifrado', out)


class TestI_UnDestinatario(_Arbol):
    """(i) Un solo destinatario: se cifra, con el aviso, y el código es 0."""

    def test_i_uno(self):
        self.assert_cifrado(0, self.destinatarios(1))


if __name__ == '__main__':
    unittest.main()
