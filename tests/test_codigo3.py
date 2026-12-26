# -*- coding: utf-8 -*-
"""1.6.0 (D46): el código 3 dice qué archivos apartar y qué hacer (ARQUITECTURA_160 §12, criterios a-f).

Fuga atribuible sin debilitar el producto: la prueba parchea raw_candidate_redact en el módulo que la usa
(motor.netcap.segmentacion, que redacta la salida cruda) para que deje pasar las líneas con VALOR, VALOR_B o
VALOR_C, candidatos a secreto ('key <valor>' en show users) que solo traen los archivos elegidos. El valor sigue
registrado como candidato en su línea de la fuente (y no entre los que se depuran), así que el autochequeo lo halla en
raw_sanitized/ en esa misma línea (fuga) y line_maps lo atribuye a su archivo. Las demás líneas pasan por la redacción original.
"""

import contextlib
import io
import os
import shutil
import tempfile
import types
import unittest
from unittest import mock

from tests import test_orquestador as T
from motor.netcap import corrida, segmentacion
from motor.netcap.cli import print_console_summary
from motor.netcap.constantes import SECRET_FILES_HEAD, SECRET_NOTIFY, SECRET_UNATTRIBUTED, SECRET_WHAT_TO_DO
from motor.netcap.pipeline import Options, _secret_guidance, run_pipeline
from motor.netcap.redaccion.autochequeo import SecretValueCheck

# Candidatos que el parche deja pasar en la salida cruda, uno por archivo (el registro guarda hasta 256 posiciones
# por valor; más allá de eso un acierto es ambiguo, no fuga).
VALOR, VALOR_B, VALOR_C = 'Wq7Zr4Kx', 'Hj5Tn2Px', 'Yd8Lc6Vm'
OTRO = 'Mn3Bv8Lq'       # candidato del tercer archivo en (a): se redacta como siempre
FIXTURES = os.path.join(T.HERE, 'netcap', 'fixtures_v12', 'inputs')
_redactar = segmentacion.raw_candidate_redact


def deja_pasar(run, text):
    hay = [v for v in (VALOR, VALOR_B, VALOR_C) if v in text]
    for v in hay:   # tampoco lo depura el resto del paquete: queda solo como candidato
        run.secret_candidates[v] = run.secret_values.pop(v, None) or run.secret_candidates[v]
    return text if hay else _redactar(run, text)


def captura(host, valor, n=1):
    usuarios = ''.join('    %d       admin      10.0.0.%d      key %s\n' % (i, i % 250 + 1, valor) for i in range(n))
    return ('%s#show clock\n*10:00:00.000 UTC Mon Jan 1 2024\n%s#show users\n'
            '    Line       User       Host(s)      Idle\n%s%s#exit\n' % (host, host, usuarios, host))


def partes(valor):
    return set(valor[i:i + 4] for i in range(len(valor) - 3))


def implicados(consola):
    lineas = consola.splitlines()
    i = next(k for k, ln in enumerate(lineas) if ln.startswith('Input files involved ('))
    nombres = []
    for ln in lineas[i + 1:]:
        if not ln.startswith('  - '):
            break
        nombres.append(ln[4:])
    return lineas[i], nombres


class Base(T.Base):
    def escribir(self, nombre, texto):
        os.makedirs(self.entrada, exist_ok=True)
        with open(os.path.join(self.entrada, nombre), 'w', encoding='utf-8') as fh:
            fh.write(texto)

    def correr_parche(self):
        with mock.patch.object(segmentacion, 'raw_candidate_redact', deja_pasar):
            code, out, err = self.correr()
        return code, out.replace('\r\n', '\n'), err

    def bitacora(self):
        with open(os.path.join(self.corridas()[-1], 'local_only', 'run.log'), encoding='utf-8') as fh:
            return fh.read()

    def sin_paquete(self):
        sal = self.corridas()[-1]
        self.assertFalse(os.path.exists(os.path.join(sal, 'export')))
        self.assertFalse(os.path.exists(os.path.join(sal, 'export.zip')))

    def sin_valor(self, *textos):
        """(e) ni entero ni en parte: ninguna subcadena de 4 caracteres de los valores."""
        for t in textos:
            for v in (VALOR, VALOR_B, VALOR_C, OTRO):
                for p in partes(v):
                    self.assertNotIn(p, t)


class TestCodigo3(Base):
    def tres(self, n=1):
        self.escribir('a_lab-c3-a.txt', captura('lab-c3-a', VALOR, n))
        self.escribir('b_lab-c3-b.txt', captura('lab-c3-b', VALOR_B, n))
        self.escribir('c_lab-c3-c.txt', captura('lab-c3-c', VALOR_C if n > 1 else OTRO, n))

    def test_a_b_e_dos_de_tres_y_luego_paquete(self):
        self.tres()
        code, out, err = self.correr_parche()
        self.assertEqual(code, 3, out + err)
        self.sin_paquete()
        cab, nombres = implicados(out)
        self.assertEqual(cab, SECRET_FILES_HEAD % 2)
        self.assertEqual(nombres, ['a_lab-c3-a.txt', 'b_lab-c3-b.txt'])
        self.assertIn(SECRET_WHAT_TO_DO, out.splitlines())
        self.assertNotIn('Matches with no attributable input file', out)
        self.assertNotIn(SECRET_NOTIFY, out)
        log = self.bitacora()
        for linea in [cab] + ['  - ' + n for n in nombres] + [SECRET_WHAT_TO_DO]:
            self.assertIn(linea, log.splitlines())
        self.sin_valor(out, err, log)
        # (b) quitados esos dos, la corrida da paquete con el tercero (el parche sigue puesto)
        for n in nombres:
            os.remove(os.path.join(self.entrada, n))
        code, out, err = self.correr_parche()
        self.assertIn(code, (0, 2), out + err)
        sal = self.corridas()[-1]
        self.assertTrue(os.path.isfile(os.path.join(sal, 'export.zip')))
        self.assertNotIn('Input files involved', out)
        self.sin_valor(out, err, self.bitacora())

    def test_c_mas_de_200_coincidencias(self):
        self.tres(n=201)   # 201 por archivo: las 200 mostradas salen de un solo archivo
        code, out, err = self.correr_parche()
        self.assertEqual(code, 3, out + err)
        self.sin_paquete()
        self.assertEqual(sum(1 for ln in out.splitlines() if ln.startswith('  - raw_sanitized/')), 200)
        mostrados = set(ln.split('/')[1] for ln in out.splitlines() if ln.startswith('  - raw_sanitized/'))
        self.assertEqual(len(mostrados), 1)
        cab, nombres = implicados(out)
        self.assertEqual(cab, SECRET_FILES_HEAD % 3)
        self.assertEqual(nombres, ['a_lab-c3-a.txt', 'b_lab-c3-b.txt', 'c_lab-c3-c.txt'])
        self.assertIn(SECRET_WHAT_TO_DO, out.splitlines())
        self.sin_valor(out, err, self.bitacora())

    def test_f_desbordamiento(self):
        self.escribir('lab-ov.txt', '\n'.join(['lab-ov#show logging'] + ['%d key Kq%06dz' % (i, i) for i in range(30)]
                                              + ['lab-ov#']) + '\n')
        with mock.patch.object(corrida.Run, 'SECRET_REGISTRY_CAP', 10):
            code, out, err = self.correr_parche()
        self.assertEqual(code, 3, out + err)
        self.sin_paquete()
        fijo = 'more than 10 possible secrets in the source: the check cannot be guaranteed'
        self.assertIn('  - ' + fijo, out.splitlines())
        self.assertIn(SECRET_NOTIFY, out.splitlines())
        self.assertNotIn('What to do', out)
        log = self.bitacora()
        self.assertIn(SECRET_NOTIFY, log.splitlines())
        self.assertNotIn('What to do', log)
        self.assertNotIn('Kq0000', out + log)


class TestNoAtribuible(unittest.TestCase):
    def test_d_prueba_negativa(self):
        """La fuga inyectada de la prueba negativa (reports/summary.md) no se atribuye a ningún archivo."""
        work = tempfile.mkdtemp(prefix='cp3_')
        try:
            inp = os.path.join(work, 'in')
            os.makedirs(inp)
            shutil.copy(os.path.join(FIXTURES, 'sec_asa_fw1.txt'), inp)
            out = os.path.join(work, 'out')
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                run = run_pipeline(Options([inp], out, quiet=True, inject_secret_for_test=True))
                print_console_summary(run)
            consola = buf.getvalue()
            self.assertEqual(run.exit_code, 3)
            self.assertFalse(os.path.exists(os.path.join(out, 'export')))
            cab, nombres = implicados(consola)
            self.assertEqual((cab, nombres), (SECRET_FILES_HEAD % 0, []))
            n = len(run.secret_scan['hits'])
            self.assertIn(SECRET_UNATTRIBUTED % n, consola.splitlines())
            self.assertNotIn('What to do', consola)
            with open(os.path.join(out, 'local_only', 'run.log'), encoding='utf-8') as fh:
                log = fh.read()
            self.assertIn(SECRET_UNATTRIBUTED % n, log.splitlines())
            self.assertNotIn('What to do', log)
            valor = sorted(run.secret_values)[0]
            for p in partes(valor):
                self.assertNotIn(p, consola + log)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_atribucion_por_salida(self):
        """Solo line_maps y el origen único de una salida externa atribuyen; el resto (y la duda) no."""
        class Checker(object):
            line_maps = {'raw_sanitized/d/a_10.txt': ('a.txt', [None, 10, 11]),
                         'configs_sanitized/d.txt': ('b.txt', None),
                         'raw_sanitized/d/x_1.txt': ('x%s.txt' % VALOR, [None, 1])}

            def contains_value(self, text):
                return VALOR in text
        chk = Checker()
        chk._source_pos = types.MethodType(SecretValueCheck._source_pos, chk)
        info = types.SimpleNamespace(name='p.pdf')
        run = types.SimpleNamespace(external=[{'info': info, 'outputs': ['acp/p.xlsx']}],
                                    files=[types.SimpleNamespace(name=n) for n in ('p.pdf', 'b.txt', 'a.txt')])

        def guia(*rels):
            return _secret_guidance(run, [(r, ln, 't', 8, None) for r, ln in rels], chk, False)
        self.assertEqual(guia(('raw_sanitized/d/a_10.txt', 2), ('configs_sanitized/d.txt', 7),
                              ('acp/p.xlsx!xl/sharedStrings.xml', 1)),
                         [SECRET_FILES_HEAD % 3, '  - p.pdf', '  - b.txt', '  - a.txt', SECRET_WHAT_TO_DO])
        for rel, ln in (('raw_sanitized/d/a_10.txt', 1),            # encabezado del bloque: sin línea de fuente
                        ('tables/files.csv', 3), ('reports/summary.md', 1), ('netcap_x.xlsx!xl/sheet1.xml', 1),
                        ('report.html', 1), ('manifest.json', 1), ('local_only/run.log', 1),
                        ('raw_sanitized/d/x_1.txt', 2)):             # el nombre del archivo contiene el valor
            self.assertEqual(guia(('raw_sanitized/d/a_10.txt', 3), (rel, ln)),
                             [SECRET_FILES_HEAD % 1, '  - a.txt', SECRET_UNATTRIBUTED % 1], rel)
        self.assertEqual(_secret_guidance(run, [], chk, True), [SECRET_NOTIFY])


if __name__ == '__main__':
    unittest.main()
