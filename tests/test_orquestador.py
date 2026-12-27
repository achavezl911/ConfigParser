# -*- coding: utf-8 -*-
"""Pruebas del flujo completo de ConfigParser (process.py -> motor/orquestador.py -> Netcap + ACP).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
Cada prueba arma una copia del producto en una carpeta temporal (process.py, motor/, config/, input/).
"""

import contextlib
import csv
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(HERE)
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from motor import netcap_parser as N  # noqa: E402
from motor import orquestador as O  # noqa: E402
from motor.manejador_acp import NO_ES_ACP, ManejadorACP  # noqa: E402

MUESTRAS = os.path.join(HERE, 'netcap', 'samples')
ACP = os.path.join(HERE, 'acp', 'fixture', 'acp_sintetico.pdf')
NAT = os.path.join(HERE, 'acp', 'fixture', 'nat_sintetico.pdf')
LIMPIAS = ['01_ftd_lab-ftd-01.txt', '08_fmc_connection_events_lab-ftd-01.csv']   # código 0 por sí solas
IP_COMUN = '10.10.10.21'           # aparece en 08_fmc_... y en el ACP sintético
SECRETO = 'CANARY-ftd-failover-key'  # valor que Netcap redacta en 01_ftd_...


def _texto(path, encoding='utf-8'):
    with open(path, encoding=encoding) as fh:
        return fh.read()


def _miembros_zip(path):
    """{nombre: texto} de cada miembro de export.zip, incluido el interior de cada .xlsx (nombre!miembro)."""
    out = {}
    with zipfile.ZipFile(path) as z:
        for n in z.namelist():
            d = z.read(n)
            if n.endswith('.xlsx'):
                with zipfile.ZipFile(io.BytesIO(d)) as x:
                    for m in x.namelist():
                        out['%s!%s' % (n, m)] = x.read(m).decode('utf-8', 'replace')
            else:
                out[n] = d.decode('utf-8', 'replace')
    return out


def _sha_arbol(d):
    out = {}
    for root, _dirs, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            with open(p, 'rb') as fh:
                out[os.path.relpath(p, d)] = hashlib.sha256(fh.read()).hexdigest()
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.raiz = tempfile.mkdtemp(prefix='cp_')
        shutil.copy(os.path.join(RAIZ, 'process.py'), self.raiz)
        shutil.copytree(os.path.join(RAIZ, 'motor'), os.path.join(self.raiz, 'motor'),
                        ignore=shutil.ignore_patterns('__pycache__'))
        os.makedirs(os.path.join(self.raiz, 'config'))
        self.entrada = os.path.join(self.raiz, 'input')

    def tearDown(self):
        shutil.rmtree(self.raiz, ignore_errors=True)

    def poner(self, *rutas):
        os.makedirs(self.entrada, exist_ok=True)
        for r in rutas:
            if not os.path.isabs(r):
                r = os.path.join(MUESTRAS, 'inputs', r)
            shutil.copy(r, self.entrada)

    def config(self, nombre, texto):
        with open(os.path.join(self.raiz, 'config', nombre), 'w', encoding='utf-8') as fh:
            fh.write(texto)

    def correr(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = O.main(self.raiz)
        return code, out.getvalue(), err.getvalue()

    def corridas(self):
        base = os.path.join(self.raiz, 'output')
        return sorted(os.path.join(base, d) for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))

    def seudonimizar(self):
        """1.2.0 (D20): la seudonimización ya no es el valor por defecto; se activa en config/options.ini."""
        self.config('options.ini', '[general]\npseudonymize = yes\n')

    def mapa(self, salida):
        with open(os.path.join(salida, 'local_only', 'pseudonym_map.csv'), encoding='utf-8-sig') as fh:
            return dict(r for r in csv.reader(fh))


class TestEntradaYConfig(Base):
    def test_entrada_inexistente_se_crea(self):
        code, out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertTrue(os.path.isdir(self.entrada))
        self.assertIn('There are no files', err)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output')))

    def test_entrada_vacia_ignora_ocultos(self):
        os.makedirs(os.path.join(self.entrada, '.oculta'))
        for n in ('.gitkeep', '~$borrador.docx', '.oculta/x.txt'):
            open(os.path.join(self.entrada, n), 'w').close()
        code, _out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn('There are no files', err)

    def test_deteccion_de_cada_archivo_de_config(self):
        cfg = os.path.join(self.raiz, 'config')
        shutil.copy(os.path.join(MUESTRAS, 'maps', 'zones_map.csv'), cfg)
        shutil.copy(os.path.join(MUESTRAS, 'maps', 'networks_map.csv'), cfg)
        shutil.copy(os.path.join(HERE, 'netcap', 'fixtures_v12', 'inputs', 'p6_lifecycle.csv'),
                    os.path.join(cfg, 'lifecycle.csv'))
        with open(os.path.join(cfg, 'logo.png'), 'wb') as fh:
            fh.write(b'\x89PNG\r\n\x1a\n' + b'\0' * 16)
        self.config('options.ini', '[general]\norganization = Org de prueba\nproject = -Proyecto\n'
                                    'pseudonymize = no\n')
        for n in ('zones_map.example.csv', 'networks_map.example.csv'):
            self.config(n, 'basura que no se lee\n')
        args, usados, seudo = O.leer_config(cfg)
        self.assertEqual(usados, ['zones_map.csv', 'networks_map.csv', 'lifecycle.csv', 'logo.png', 'options.ini'])
        self.assertFalse(seudo)
        self.assertIn('--org-label=Org de prueba', args)
        self.assertIn('--project-label=-Proyecto', args)
        for b in ('--zones', '--networks', '--lifecycle', '--logo'):
            self.assertIn(b, args)
        self.poner(*LIMPIAS)
        code, out, _ = self.correr()
        self.assertIn('Configuration: zones_map.csv, networks_map.csv, lifecycle.csv, logo.png, options.ini; '
                      'pseudonymization: no', out)
        self.assertIn(code, (0, 2))
        man = json.loads(_texto(os.path.join(self.corridas()[0], 'export', 'manifest.json')))
        self.assertEqual((man['arguments']['zones'], man['arguments']['networks']),
                         ('zones_map.csv', 'networks_map.csv'))
        self.assertEqual(man['ip_addresses'], 'real')
        html = _texto(os.path.join(self.corridas()[0], 'export', 'report.html'), 'utf-8')
        self.assertIn('Org de prueba', html)

    def test_sin_config_ip_reales_por_defecto(self):
        args, usados, seudo = O.leer_config(os.path.join(self.raiz, 'config'))
        self.assertEqual((args, usados, seudo), ([], [], False))

    def test_opciones_invalidas(self):
        casos = ['[general]\npseudonymize = maybe\n', '[general]\ncolor = azul\n', '[otra]\nx = 1\n',
                 'sin seccion = 1\n']
        self.poner(*LIMPIAS)
        for texto in casos:
            self.config('options.ini', texto)
            code, _out, err = self.correr()
            self.assertEqual(code, 1, texto)
            self.assertIn('options.ini', err)
            self.assertNotIn('Traceback', err)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output')))

    def test_claves_viejas_dicen_la_nueva(self):
        # EN-G: las claves de la 1.6.0 ya no se aceptan; CFG-03 dice cuál es la nueva. «si» ya no vale (CFG-04)
        ini = os.path.join(self.raiz, 'config', 'options.ini')
        for vieja, nueva in sorted(O.CLAVES_VIEJAS.items()):
            self.config('options.ini', '[general]\n%s = no\n' % vieja)
            with self.assertRaises(O.ErrorConfig) as cm:
                O.leer_opciones(ini)
            self.assertEqual((cm.exception.codigo, str(cm.exception)),
                             ('CFG-03', 'config/options.ini: unknown option %s: it is now %s.' % (vieja, nueva)))
        self.config('options.ini', '[general]\ncolor = azul\n')
        with self.assertRaises(O.ErrorConfig) as cm:
            O.leer_opciones(ini)
        self.assertEqual(str(cm.exception), 'config/options.ini: unknown option color: valid options: organization, '
                                            'project, pseudonymize.')
        for valor, codigo in (('si', 'CFG-04'), ('sí', 'CFG-04'), ('YES', None), ('no', None)):
            self.config('options.ini', '[general]\npseudonymize = %s\n' % valor)
            if codigo:
                with self.assertRaises(O.ErrorConfig) as cm:
                    O.leer_opciones(ini)
                self.assertEqual((cm.exception.codigo, str(cm.exception)),
                                 (codigo, 'config/options.ini: pseudonymize must be "yes" or "no".'))
            else:
                self.assertEqual(O.leer_opciones(ini), ([], valor == 'YES'))

    def test_opciones_ini_del_kit(self):
        # EN-G: el options.ini del paquete, con una opción activada, da las claves nuevas a Netcap
        with open(os.path.join(RAIZ, 'config', 'options.ini'), encoding='utf-8') as fh:
            texto = fh.read()
        self.assertEqual(O.leer_opciones(self._ini(texto)), ([], False))
        activado = texto.replace('; organization = ', 'organization = ').replace('; pseudonymize = no',
                                                                                 'pseudonymize = yes')
        self.assertEqual(O.leer_opciones(self._ini(activado)), (['--org-label=Example organization'], True))

    def _ini(self, texto):
        self.config('options.ini', texto)
        return os.path.join(self.raiz, 'config', 'options.ini')

    def test_ciclo_viejo_y_nuevo(self):
        # EN-G: lifecycle.csv con encabezados y valores en inglés; el de la 1.6.0 (español) se lee igual, sin aviso
        nuevo = ('type,value,end_of_sale,end_of_support,note\nmodel,C9300-48P,2030-01-31,2035-01-31,lab\n'
                 'version,17.9,2027-06-30,2028-06-30,\n')
        viejo = ('tipo,valor,fin_venta,fin_soporte,nota\nmodelo,C9300-48P,2030-01-31,2035-01-31,lab\n'
                 'version,17.9,2027-06-30,2028-06-30,\n')
        leidos = []
        for texto in (nuevo, viejo):
            self.config('lifecycle.csv', texto)
            O.validar_mapa(os.path.join(self.raiz, 'config'), 'lifecycle.csv')
            leidos.append(N.load_lifecycle(os.path.join(self.raiz, 'config', 'lifecycle.csv')))
        self.assertEqual(leidos[0], leidos[1])
        self.assertEqual([(r['tipo'], r['valor'], r['fin_soporte']) for r in leidos[0]],
                         [('model', 'C9300-48P', '2035-01-31'), ('version', '17.9', '2028-06-30')])
        with open(os.path.join(RAIZ, 'config', 'lifecycle.example.csv'), encoding='utf-8') as fh:
            self.assertEqual(fh.readline().strip(), 'type,value,end_of_sale,end_of_support,note')

    def test_mapa_invalido_cita_el_archivo_de_config(self):
        self.poner(*LIMPIAS)
        self.config('zones_map.csv', 'device,interface_or_zone,domain\n*,OUTSIDE,MARTE\n')
        code, _out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn('config/zones_map.csv', err)
        self.assertNotIn('--zones', err)

    def test_llave_invalida(self):
        self.poner(*LIMPIAS)
        self.seudonimizar()
        os.makedirs(os.path.join(self.raiz, 'output'))
        with open(os.path.join(self.raiz, 'output', O.LLAVE), 'w') as fh:
            fh.write('no es hex\n')
        code, _out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn(O.LLAVE, err)

    def test_traducir_dice_las_claves_en_ingles(self):
        """EN-P3: traducir nombra las claves de options.ini de hoy, no las de la 1.6.0."""
        msg = O.traducir('--org-label too long; --project-label too long; --zones bad')
        self.assertEqual(msg, 'organization (config/options.ini) too long; project (config/options.ini) too long; '
                              'config/zones_map.csv bad')
        for viejo in O.CLAVES_VIEJAS:
            self.assertNotIn(viejo, msg)


class TestNombreDelExcel(Base):
    """180-A: el Excel lleva el sello de la carpeta de la corrida (hora local); lo de dentro sigue en UTC."""

    HORA_LOCAL = datetime.datetime(2026, 12, 22, 23, 30, 5)

    def reloj(self):
        falso = mock.Mock(wraps=datetime)
        falso.datetime.now.return_value = self.HORA_LOCAL
        return mock.patch.object(O, 'datetime', falso)

    def excel(self, *partes):
        export = os.path.join(self.raiz, 'output', *(partes + ('export',)))
        man = json.loads(_texto(os.path.join(export, 'manifest.json')))
        nombres = [n for n in os.listdir(export) if n.endswith('.xlsx')]
        self.assertEqual([o['path'] for o in man['outputs'] if re.match(r'netcap_.*xlsx', o['path'])], nombres)
        self.assertNotIn('2026-12-22T23:30:05', json.dumps(man))   # la hora del paquete no sale del sello
        return nombres

    def test_procesar(self):
        self.poner(LIMPIAS[0])
        with self.reloj():
            for carpeta in ('20261222_233005', '20261222_233005_2'):   # la segunda, en el mismo segundo
                code, out, err = self.correr()
                self.assertEqual(code, 0, out + err)
                self.assertEqual(self.excel(carpeta), ['netcap_20261222_233005.xlsx'])

    def test_comprobar(self):
        with self.reloj(), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(O.comprobar(self.raiz), 0)
        self.assertEqual(self.excel('check_20261222_233005', 'result'), ['netcap_20261222_233005.xlsx'])

    def test_netcap_directo_en_utc(self):
        self.poner(LIMPIAS[0])
        run = N.run_pipeline(N.Options([self.entrada], os.path.join(self.raiz, 'output', 'd'), quiet=True))
        self.assertEqual(self.excel('d'), [run.started.strftime('netcap_%Y%m%d-%H%M%S.xlsx')])


class TestCorrida(Base):
    def test_codigo_0_y_paquete_unico(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        self.seudonimizar()
        cache = os.path.join(self.raiz, 'motor', 'netcap', '__pycache__')   # un .py en __pycache__ no es del producto
        os.makedirs(cache, exist_ok=True)
        with open(os.path.join(cache, 'sobrante.py'), 'w', encoding='utf-8') as fh:
            fh.write('')
        antes = _sha_arbol(self.entrada)
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self.assertEqual(_sha_arbol(self.entrada), antes)   # input/ intacta
        s = self.corridas()[0]
        self.assertTrue(os.path.isfile(os.path.join(s, 'export', 'acp', 'acp_sintetico.xlsx')))
        man = json.loads(_texto(os.path.join(s, 'export', 'manifest.json')))
        self.assertIn('acp/acp_sintetico.xlsx', [o['path'] for o in man['outputs']])
        self.assertEqual((man['product'], man['product_version']), ('ConfigParser', '1.8.0'))
        self.assertEqual(man['engine_versions'], {'netcap_parser': '1.10.0', 'fmc_acp': '1.2.1'})
        claves = sorted(man['product_files_sha256'])
        producto = ['process.py']
        for root, _dirs, files in os.walk(os.path.join(self.raiz, 'motor')):
            if '__pycache__' not in root.split(os.sep):
                producto += [os.path.relpath(os.path.join(root, f), self.raiz).replace(os.sep, '/')
                             for f in files if f.endswith('.py')]
        self.assertEqual(claves, sorted(producto))
        for rel in ('process.py', 'motor/orquestador.py', 'motor/netcap_parser.py', 'motor/netcap/__init__.py',
                    'motor/netcap/util.py', 'motor/netcap/parsers/cisco.py'):
            self.assertIn(rel, claves)
        self.assertFalse([k for k in claves if '__pycache__' in k])
        self.assertIn('script_sha256', man)
        with zipfile.ZipFile(os.path.join(s, 'export.zip')) as z:
            nombres = z.namelist()
            self.assertIn('export/acp/acp_sintetico.xlsx', nombres)
            self.assertFalse([n for n in nombres if 'local_only' in n or 'llave' in n or 'pseudonym' in n])
            xlsx = z.read('export/acp/acp_sintetico.xlsx')
        # misma IP -> mismo seudónimo en las capturas y en el ACP; ninguna IP real en el ACP
        tok = self.mapa(s)[IP_COMUN]
        with zipfile.ZipFile(io.BytesIO(xlsx)) as x:
            sst = x.read('xl/sharedStrings.xml').decode('utf-8')
        self.assertIn(tok, sst)
        self.assertNotIn(IP_COMUN, sst)
        flows = _texto(os.path.join(s, 'export', 'tables', 'flows.csv'), 'utf-8-sig')
        self.assertIn(tok, flows)
        self.assertNotIn(IP_COMUN, flows)
        for rel in ('reports/summary.md', '00_README_REVIEW.md', 'report.html'):
            self.assertIn('acp/acp_sintetico.xlsx', _texto(os.path.join(s, 'export', rel), 'utf-8'),
                          rel)
        self.assertIn('ACP reports: 1 (OK 1, WARNING 0, ERROR 0)', out)
        self.assertNotIn(self.raiz, _texto(os.path.join(s, 'export', 'manifest.json'), 'utf-8'))
        # la llave persistente nunca va en el paquete
        self.assertTrue(os.path.isfile(os.path.join(self.raiz, 'output', O.LLAVE)))

    def test_codigo_2_con_nat(self):
        self.poner(*LIMPIAS)
        self.poner(NAT)
        code, out, _ = self.correr()
        self.assertEqual(code, 2)
        self.assertIn('nat_sintetico.pdf: skipped_unsupported', out)
        files = _texto(os.path.join(self.corridas()[0], 'export', 'tables', 'files.csv'), 'utf-8-sig')
        self.assertIn(NO_ES_ACP, [r['message'] for r in csv.DictReader(io.StringIO(files))])
        todo = ''.join(_miembros_zip(os.path.join(self.corridas()[0], 'export.zip')).values())
        for marca in ('NAT Policy Report', 'NAT-Laboratorio', 'NAT-Salida'):   # contenido del PDF NAT
            self.assertNotIn(marca, todo)

    def test_carpeta_nueva_y_llave_persistente(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        self.seudonimizar()
        self.correr()
        with mock.patch.object(O, 'datetime') as dt:   # misma hora: sufijo _2
            dt.datetime.now.return_value.strftime.return_value = os.path.basename(self.corridas()[0])
            code, out, _ = self.correr()
        self.assertEqual(code, 0)
        a, b = self.corridas()
        self.assertEqual(b, a + '_2')
        self.assertIn('(reused)', out)
        self.assertEqual(self.mapa(a)[IP_COMUN], self.mapa(b)[IP_COMUN])
        with open(os.path.join(self.raiz, 'output', O.LLAVE)) as fh:
            llave = fh.read()
        with open(os.path.join(b, 'local_only', 'pseudonym_key.txt')) as fh:
            self.assertEqual(fh.read(), llave)

    def test_sin_seudonimizar_no_crea_llave(self):
        self.poner(*LIMPIAS)
        self.config('options.ini', '[general]\npseudonymize = no\n')
        code, _, _ = self.correr()
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output', O.LLAVE)))

    def _con_manejador(self, clase):
        with mock.patch.object(O, 'ManejadorACP', clase):
            return self.correr()

    def test_secreto_redactado_en_el_acp(self):
        class Inyecta(ManejadorACP):
            def procesar(self, ruta, nombre):
                res = ManejadorACP.procesar(self, ruta, nombre)
                res['carga']['rep'].rules[0].fields['Comments'] = ['clave ' + SECRETO]
                return res
        self.poner(*LIMPIAS)
        self.poner(ACP)
        code, out, err = self._con_manejador(Inyecta)
        self.assertEqual(code, 0, out + err)
        with zipfile.ZipFile(os.path.join(self.corridas()[0], 'export', 'acp', 'acp_sintetico.xlsx')) as z:
            sst = z.read('xl/sharedStrings.xml').decode('utf-8')
        self.assertNotIn(SECRETO, sst)
        self.assertIn('&lt;REDACTED:', sst)

    def test_secreto_sin_redactar_en_acp_codigo_3(self):
        class Fuga(ManejadorACP):
            def procesar(self, ruta, nombre):
                res = ManejadorACP.procesar(self, ruta, nombre)
                res['carga']['rep'].rules[0].fields['Comments'] = ['clave ' + SECRETO]
                return res

            def escribir(self, carga, transformar):   # simula un manejador que no aplica la redacción
                return ManejadorACP.escribir(self, carga, None)
        self.poner(*LIMPIAS)
        self.poner(ACP)
        code, out, _ = self._con_manejador(Fuga)
        self.assertEqual(code, 3)
        s = self.corridas()[0]
        self.assertFalse(os.path.exists(os.path.join(s, 'export')))
        self.assertFalse(os.path.exists(os.path.join(s, 'export.zip')))
        self.assertIn('acp/acp_sintetico.xlsx', out)
        self.assertNotIn(SECRETO, out)

    def test_ctrl_c_no_deja_paquete(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        orig = N.write_zip

        def zip_interrumpido(src, dst):
            orig(src, dst)   # el zip ya existe cuando llega la interrupción
            raise KeyboardInterrupt
        with mock.patch('motor.netcap.pipeline.write_zip', zip_interrumpido):
            code, out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn('Interrupted', err)   # el de Netcap (EN-E)
        self.assertNotIn('Traceback', out + err)
        s = self.corridas()[0]
        self.assertFalse(os.path.exists(os.path.join(s, 'export')))
        self.assertFalse(os.path.exists(os.path.join(s, 'export.zip')))
        self.assertFalse(os.path.exists(os.path.join(s, 'export.zip.sha256')))

    def test_ctrl_c_al_procesar_un_archivo(self):
        self.poner(*LIMPIAS)
        with mock.patch.object(N.FileProcessor, 'process', side_effect=KeyboardInterrupt):
            code, _out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(os.path.join(self.corridas()[0], 'export')))

    def test_error_interno_sin_traza(self):
        self.poner(*LIMPIAS)
        with mock.patch('motor.netcap.pipeline.build_html_report', side_effect=ValueError('CANARY-contenido')):
            code, out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn('Internal ERROR: ValueError', err)
        self.assertNotIn('CANARY', out + err)
        self.assertNotIn('Traceback', out + err)
        self.assertFalse(os.path.exists(os.path.join(self.corridas()[0], 'export')))

    def test_procesar_py_de_punta_a_punta(self):
        """process.py como lo corre el cliente (sin TTY: no espera Enter)."""
        import subprocess   # solo en la prueba: el producto nunca lanza procesos
        self.poner(*LIMPIAS)
        p = subprocess.run([sys.executable, os.path.join(self.raiz, 'process.py')], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tempfile.gettempdir(), timeout=600)
        self.assertEqual(p.returncode, 0, p.stderr.decode('utf-8', 'replace'))
        self.assertNotIn(b'Press Enter', p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'motor', '__pycache__')))
        self.assertEqual(sorted(os.listdir(self.raiz)), ['config', 'input', 'motor', 'output', 'process.py'])


class TestIpRealesPorDefecto(Base):
    """D20 (1.2.0): sin options.ini el paquete lleva las IP reales y lo avisa; con seudonimizar = si, ninguna IP
    real queda en el paquete, tampoco en el inventario de IP ni dentro de los .xlsx."""

    AVISO_CONSOLA = 'pseudonymization: no (the package has the real IP addresses)'

    def _inventario(self, s):
        return list(csv.DictReader(io.StringIO(_texto(os.path.join(s, 'export', 'tables', 'ip_inventory.csv'),
                                                      'utf-8-sig'))))

    def test_por_defecto_ip_reales_y_aviso(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self.assertIn('Configuration: (none); ' + self.AVISO_CONSOLA, out)
        self.assertNotIn('Pseudonym key', out)
        self.assertRegex(out, r'IP inventory: \d+ unique hosts and \d+ unique networks \(\d+ rows\)')
        s = self.corridas()[0]
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output', O.LLAVE)))
        self.assertFalse(os.path.exists(os.path.join(s, 'local_only', 'pseudonym_map.csv')))
        man = json.loads(_texto(os.path.join(s, 'export', 'manifest.json')))
        self.assertEqual(man['ip_addresses'], 'real')
        self.assertIn('tables/ip_inventory.csv', [o['path'] for o in man['outputs']])
        leeme = _texto(os.path.join(s, 'export', '00_README_REVIEW.md'))
        self.assertIn('**Warning: this package contains the real IP addresses.**', leeme)
        self.assertIn('pseudonymize = yes in config/options.ini', leeme)
        html = _texto(os.path.join(s, 'export', 'report.html'))
        self.assertIn('<div class="notice ip-real" id="notice-ip"><b>Warning: this package contains the real IP '
                      'addresses.</b>', html)
        inv = self._inventario(s)
        self.assertTrue([r for r in inv if r['ip'] == IP_COMUN and r['role'] == 'flow_source'])
        self.assertTrue([r for r in inv if r['role'] == 'acp_object'])   # el ACP sintético es un equipo virtual

    def test_llave_previa_no_se_toca(self):
        self.poner(*LIMPIAS)
        os.makedirs(os.path.join(self.raiz, 'output'))
        llave = os.path.join(self.raiz, 'output', O.LLAVE)
        with open(llave, 'w') as fh:
            fh.write('0' * 64 + '\n')
        os.utime(llave, (1000000000, 1000000000))
        code, out, _ = self.correr()
        self.assertEqual(code, 0)
        self.assertIn(self.AVISO_CONSOLA, out)
        self.assertEqual(_texto(llave), '0' * 64 + '\n')
        self.assertEqual(os.stat(llave).st_mtime, 1000000000)
        with open(llave, 'w') as fh:   # una llave inválida tampoco se lee sin seudonimización
            fh.write('no es hex\n')
        self.assertEqual(self.correr()[0], 0)

    def test_secreto_con_ip_sin_seudonimizar(self):
        """La IPv4 dentro de un secreto redactado (C1) no entra al inventario ni a ninguna salida."""
        os.makedirs(self.entrada)
        with open(os.path.join(self.entrada, 'lab-sw-90.txt'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CAPTURA_SW90)
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        s = self.corridas()[0]
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertEqual(sorted(n for n, txt in miembros.items() if '10.20.30.40' in txt or 'K-' in txt), [])
        inv = self._inventario(s)
        # las tres están a la vista en la captura; la virtual es la de 'standby 1 ip 10.90.10.1' (D-87)
        self.assertEqual(sorted((r['ip'], r['role']) for r in inv),
                         [('10.90.10.0', 'connected_network'), ('10.90.10.1', 'vip'), ('10.90.10.2', 'interface')])
        self.assertFalse([r for r in inv if '10.20.30.40' in ' '.join(map(str, r.values()))])

    def test_seudonimizar_si_sin_ip_reales(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        self.correr()   # primero con IP reales: el inventario da la lista de direcciones a buscar
        reales = set(r['ip'] for r in self._inventario(self.corridas()[0]))
        self.assertIn(IP_COMUN, reales)
        antes = _miembros_zip(os.path.join(self.corridas()[0], 'export.zip'))   # la búsqueda sí las encuentra
        for pref in ('export/netcap_', 'export/acp/', 'export/tables/ip_inventory.csv'):
            self.assertTrue([n for n, txt in antes.items() if n.startswith(pref) and set(N.find_ipv4(txt)) & reales],
                            pref)
        self.seudonimizar()
        with mock.patch.object(O, 'datetime') as dt:
            dt.datetime.now.return_value.strftime.return_value = '20990101_000000'
            code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self.assertIn('pseudonymization: yes', out)
        self.assertIn('Pseudonym key', out)
        s = self.corridas()[-1]
        reales |= set(self.mapa(s))
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertTrue([n for n in miembros if n.startswith('export/netcap_') and '.xlsx!' in n])
        self.assertTrue([n for n in miembros if n.startswith('export/acp/') and '.xlsx!' in n])
        con = sorted((n, ip) for n, txt in miembros.items() for ip in set(N.find_ipv4(txt)) & reales)
        self.assertEqual(con, [])
        inv = self._inventario(s)
        self.assertTrue(inv)
        self.assertTrue(all(r['ip'].startswith('N') for r in inv), [r['ip'] for r in inv][:5])
        self.assertTrue(all(r['network'].startswith('N') for r in inv if r['network']))
        self.assertIn(self.mapa(s)[IP_COMUN], [r['ip'] for r in inv])
        man = json.loads(miembros['export/manifest.json'])
        self.assertEqual(man['ip_addresses'], 'pseudonymized')
        self.assertIn('**The IP addresses in this package are pseudonymized.**',
                      miembros['export/00_README_REVIEW.md'])
        self.assertIn('class="notice ip-pseudo"', miembros['export/report.html'])
        self.assertNotIn('contains the real IP addresses', miembros['export/report.html'])


CAPTURA_SW90 = """lab-sw-90#show running-config
Building configuration...
!
hostname lab-sw-90
!
interface Vlan10
 description enlace K-10.20.30.40-z reusada
 ip address 10.90.10.2 255.255.255.0
 standby 1 ip 10.90.10.1
 standby 1 authentication K-10.20.30.40-z
!
end

lab-sw-90#exit
"""
SECRETO_IP = 'K-10.20.30.40-z'


class TestSecretoConIp(Base):
    """C1: un secreto que contiene una IPv4 no debe filtrarse por partes con la seudonimización (activada en
    config/options.ini desde la 1.2.0)."""

    def setUp(self):
        Base.setUp(self)
        self.seudonimizar()
        os.makedirs(self.entrada)
        with open(os.path.join(self.entrada, 'lab-sw-90.txt'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CAPTURA_SW90)

    def _sin_fragmentos(self):
        s = self.corridas()[0]
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertTrue([n for n in miembros if '.xlsx!' in n])
        con = sorted(n for n, txt in miembros.items() if 'K-' in txt)
        self.assertEqual(con, [])
        # tampoco en export/ fuera del zip ni con escape XML
        for root, _d, files in os.walk(os.path.join(s, 'export')):
            for f in files:
                with open(os.path.join(root, f), 'rb') as fh:
                    self.assertNotIn(b'10.20.30.40', fh.read())

    def test_captura_sin_fragmentos_del_secreto(self):
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self._sin_fragmentos()

    def test_secreto_reusado_en_celda_acp(self):
        class Inyecta(ManejadorACP):
            def procesar(self, ruta, nombre):
                res = ManejadorACP.procesar(self, ruta, nombre)
                res['carga']['rep'].rules[0].fields['Comments'] = ['clave ' + SECRETO_IP + ' reusada']
                res['carga']['rep'].policy['Description'] = SECRETO_IP
                return res
        self.poner(ACP)
        with mock.patch.object(O, 'ManejadorACP', Inyecta):
            code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self._sin_fragmentos()
        sst = _miembros_zip(os.path.join(self.corridas()[0], 'export.zip'))[
            'export/acp/acp_sintetico.xlsx!xl/sharedStrings.xml']
        self.assertIn('clave &lt;REDACTED:', sst)

    def test_forma_seudonimizada_en_acp_codigo_3(self):
        """Red de seguridad: si una salida seudonimiza antes de redactar, el autochequeo la detecta."""
        class Inyecta(ManejadorACP):
            def procesar(self, ruta, nombre):
                res = ManejadorACP.procesar(self, ruta, nombre)
                res['carga']['rep'].rules[0].fields['Comments'] = ['clave ' + SECRETO_IP]
                return res

        def orden_viejo(run, pseudo):   # el orden de la 1.3.0 previa: seudónimo y luego redacción
            return lambda t: N.scrub_text(run, pseudo.apply(t) if t else t, False)
        self.poner(ACP)
        with mock.patch.object(O, 'ManejadorACP', Inyecta), mock.patch('motor.netcap.pipeline.external_transform', orden_viejo):
            code, out, _ = self.correr()
        self._fallo_cerrado(code, out, 'acp/acp_sintetico.xlsx')

    def test_forma_seudonimizada_en_excel_netcap_codigo_3(self):
        orig = N.XlsxWriter.__init__

        def sin_scrub_de_celda(self_, pseudo=None, scrub=None, scrub_cell=None):
            orig(self_, pseudo, scrub=scrub, scrub_cell=None)   # el comportamiento de la 1.2.x
        with mock.patch.object(N.XlsxWriter, '__init__', sin_scrub_de_celda):
            code, out, _ = self.correr()
        self._fallo_cerrado(code, out, 'netcap_')

    def _fallo_cerrado(self, code, out, donde):
        self.assertEqual(code, 3, out)
        s = self.corridas()[0]
        for n in ('export', 'export.zip', 'export.zip.sha256'):
            self.assertFalse(os.path.exists(os.path.join(s, n)), n)
        self.assertIn('Secret check: FAILED', out)
        self.assertIn(donde, out)
        self.assertNotIn('10.20.30.40', out)
        self.assertNotIn('K-N', out)


CAPTURA_SW91 = """lab-sw-91#show running-config
Building configuration...
!
hostname lab-sw-91
!
username operador privilege 15 password 0 Zq9vLx7Kp3
username lector privilege 1 password 0 Tz4q9
!
interface Vlan11
 description enlace Zq9vLx7Kp3. reusada
 ip address 10.91.11.2 255.255.255.0
!
interface Vlan12
 description respaldo Zq9vLx7Kp3, anterior
!
interface Vlan13
 description Zq9vLx7Kp3-viejo
!
interface Vlan14
 description Zq9vLx7Kp3_bk
!
interface Vlan15
 description (Zq9vLx7Kp3)
!
interface Vlan16
 description "Zq9vLx7Kp3"
!
interface Vlan17
 description claveZq9vLx7Kp3
!
interface Vlan18
 description corto Tz4q9. y (Tz4q9) y Tz4q9-b
!
interface Vlan19
 description pegado codigoTz4q9 y Tz4q9x
!
end

lab-sw-91#exit
"""
SECRETO_LARGO = 'Zq9vLx7Kp3'   # 10 caracteres: cuenta cualquier aparición
SECRETO_CORTO = 'Tz4q9'        # 5 caracteres: cuenta si no lo continúa un alfanumérico ASCII


class TestFronteraDeSecretos(Base):
    """C5: la frontera de la redacción ya no depende de . - _ ni de comillas o paréntesis; con 8 caracteres o más,
    cualquier aparición se redacta."""

    def setUp(self):
        Base.setUp(self)
        os.makedirs(self.entrada)
        with open(os.path.join(self.entrada, 'lab-sw-91.txt'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CAPTURA_SW91)

    def test_ninguna_aparicion_en_el_paquete(self):
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        s = self.corridas()[0]
        # 1.8.0 (C-14): nada en la captura es solo de Cisco. El código 2 es por ese aviso y por ninguno más
        registro = _texto(os.path.join(s, 'local_only', 'run.log'))
        avisos = [x for x in registro.splitlines() if x.startswith('WARNING: ')]
        self.assertEqual(len(avisos), 1, avisos)
        self.assertIn('Device lab-sw-91: the platform could not be identified from its configuration (lab-sw-91.txt)', avisos[0])
        self.assertNotIn(SECRETO_LARGO, registro + out + err)
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertTrue([n for n in miembros if '.xlsx!' in n])
        self.assertEqual(sorted(n for n, t in miembros.items() if SECRETO_LARGO in t), [])
        for root, _d, files in os.walk(os.path.join(s, 'export')):
            for f in files:
                with open(os.path.join(root, f), 'rb') as fh:
                    self.assertNotIn(SECRETO_LARGO.encode(), fh.read(), f)
        san = miembros['export/configs_sanitized/lab-sw-91.txt']
        for forma in ('enlace <REDACTED:user_password>. reusada', 'respaldo <REDACTED:user_password>, anterior',
                      '<REDACTED:user_password>-viejo', '<REDACTED:user_password>_bk', '(<REDACTED:user_password>)',
                      '"<REDACTED:user_password>"', 'description clave<REDACTED:user_password>'):
            self.assertIn(forma, san)
        # el corto: separado por . ( ) - se redacta; pegado a letras o dígitos, no
        linea = [l for l in san.splitlines() if 'description corto' in l][0]
        self.assertNotIn(SECRETO_CORTO, linea)
        self.assertEqual(linea.count('<REDACTED:'), 3)
        self.assertIn('description pegado codigo%s y %sx' % (SECRETO_CORTO, SECRETO_CORTO), san)
        for nombre in ('export/tables/interfaces.csv',):
            self.assertNotIn(SECRETO_LARGO, miembros[nombre])
        self.assertTrue([n for n in miembros if n.startswith('export/devices/') and n.endswith('.md')])

    def test_aparicion_con_punto_sin_redactar_codigo_3(self):
        class Fuga(ManejadorACP):
            def procesar(self, ruta, nombre):
                res = ManejadorACP.procesar(self, ruta, nombre)
                res['carga']['rep'].rules[0].fields['Comments'] = ['clave %s. reusada' % SECRETO_LARGO]
                return res

            def escribir(self, carga, transformar):   # simula un manejador que no aplica la redacción
                return ManejadorACP.escribir(self, carga, None)
        self.poner(ACP)
        with mock.patch.object(O, 'ManejadorACP', Fuga):
            code, out, _ = self.correr()
        self.assertEqual(code, 3, out)
        s = self.corridas()[0]
        for n in ('export', 'export.zip', 'export.zip.sha256'):
            self.assertFalse(os.path.exists(os.path.join(s, n)), n)
        self.assertIn('Secret check: FAILED', out)
        self.assertIn('acp/acp_sintetico.xlsx', out)
        self.assertNotIn(SECRETO_LARGO, out)


TECH = os.path.join(HERE, 'netcap', 'fixtures_v130', 'inputs')


class TestShowTech(Base):
    """1.3.0 (D22-D25): salidas de show tech-support en subcarpetas de input/, sin extensión."""

    def poner_en(self, carpeta, origen, nombre):
        d = os.path.join(self.entrada, *carpeta.split('/'))
        os.makedirs(d, exist_ok=True)
        shutil.copy(os.path.join(TECH, origen), os.path.join(d, nombre))

    def _tres(self):
        self.poner_en('Sitio Norte', 'a_tech_ios122_sin_prompt.txt', 'switch_core')
        self.poner_en('Sitio Norte/IDF 2', 'b_tech_iosxe16_con_prompt.txt', 'tech_idf')
        self.poner_en('Calidad', 'c_tech_mayusculas_sin_prompt_final.txt', 'sh-tech')

    def _tabla(self, s, nombre):
        return list(csv.DictReader(io.StringIO(_texto(os.path.join(s, 'export', 'tables', nombre), 'utf-8-sig'))))

    def test_tres_show_tech_codigo_0(self):
        self._tres()
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self.assertIn('Input files: 3 (parsed 3, skipped or with errors 0)', out)
        self.assertIn('Devices: 3', out)
        self.assertIn('tech_section=20', out)
        self.assertNotIn('Details per file', out)
        s = self.corridas()[0]
        self.assertEqual(sorted((f['file'], f['status'], f['devices']) for f in self._tabla(s, 'files.csv')),
                         [('Calidad/sh-tech', 'parsed', 'lab-sw-63'),
                          ('Sitio Norte/IDF 2/tech_idf', 'parsed', 'lab-sw-62'),
                          ('Sitio Norte/switch_core', 'parsed', 'lab-sw-61')])
        self.assertEqual(sorted(d['device_id'] for d in self._tabla(s, 'devices.csv')),
                         ['lab-sw-61', 'lab-sw-62', 'lab-sw-63'])
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertEqual([n for n, t in miembros.items() if 'Zq7-Inventada-Logging-4417' in t], [])

    def test_con_texto_sin_prompt_codigo_2_y_motivo(self):
        self._tres()
        self.poner_en('Calidad', 'd_texto_sin_prompt.txt', 'captura')
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertIn('Devices: 3', out)
        # 1.6.1 (161-H): el motivo es el texto fijo del veredicto del perfil de estructura
        self.assertIn('  - Calidad/captura: skipped_unsupported\n      %s\n'
                      % N.wrap_words(N.MESSAGES['other'], 104)[0], out)
        self.assertIn('Details per file: export/tables/files.csv', out)
        self.assertNotIn('Notas de la ventana', out + err)   # nunca el contenido del archivo
        s = self.corridas()[0]
        fila = [f for f in self._tabla(s, 'files.csv') if f['file'] == 'Calidad/captura'][0]
        self.assertEqual((fila['message'], fila['profile']), (N.MESSAGES['other'], 'other'))
        self.assertEqual(fila['profile_counts'], 'lines=8;nonblank=6;max_len=<=200;cmd_bare=0;cmd_decorated=1;'
                                                 'prefixed_prompt=0;config_sig=0;json_xml=0')


class TestPdfAjeno(Base):
    """C2: un PDF que no es un Access Control Policy Report no entra al paquete."""

    MARCA = 'CANARY-pdf-ajeno'

    def _pdf(self, nombre, html, *opciones):
        import subprocess   # solo en la prueba
        if not shutil.which('htmldoc'):
            self.skipTest('htmldoc no está instalado')
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, 'x.html'), 'w', encoding='utf-8') as fh:
                fh.write(html)
            subprocess.run(['htmldoc'] + list(opciones) + ['-f', os.path.join(tmp, nombre), 'x.html'], cwd=tmp,
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.poner(os.path.join(tmp, nombre))
        finally:
            shutil.rmtree(tmp)

    def _comprobar(self, nombre):
        self.poner(*LIMPIAS)
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertIn('%s: skipped_unsupported' % nombre, out)
        self.assertNotIn('ACP reports', out)
        s = self.corridas()[0]
        self.assertFalse(os.path.exists(os.path.join(s, 'export', 'acp')))
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertEqual([n for n, txt in miembros.items() if self.MARCA in txt or 'Contrato' in txt], [])
        files = _texto(os.path.join(s, 'export', 'tables', 'files.csv'), 'utf-8-sig')
        self.assertIn(NO_ES_ACP, [r['message'] for r in csv.DictReader(io.StringIO(files))])

    def test_pdf_ajeno_una_pagina(self):
        self._pdf('ajeno1.pdf', '<html><body><h1>Contrato de servicios</h1><p>Texto %s.</p></body></html>'
                  % self.MARCA, '--webpage')
        self._comprobar('ajeno1.pdf')

    def test_pdf_ajeno_varias_paginas(self):
        cuerpo = ''.join('<h1>Capitulo %d</h1>%s' % (i, '<p>Contrato %s parrafo %d.</p>' % (self.MARCA, i) * 60)
                         for i in range(4))
        self._pdf('ajeno2.pdf', '<html><head><title>Contrato</title></head><body>%s</body></html>' % cuerpo,
                  '--book', '--toclevels', '2')
        self._comprobar('ajeno2.pdf')


class TestPausa(unittest.TestCase):
    def test_sin_tty_no_espera(self):
        with mock.patch('builtins.input') as inp, mock.patch.object(sys, 'stdin', io.StringIO()):
            O.pausa()
        inp.assert_not_called()

    def test_con_tty_espera_y_tolera_eof_y_ctrl_c(self):
        tty = mock.Mock()
        tty.isatty.return_value = True
        for efecto in (None, EOFError, KeyboardInterrupt):
            with mock.patch('builtins.input', side_effect=efecto) as inp, \
                    mock.patch.object(sys, 'stdin', tty), mock.patch.object(sys, 'stdout', tty):
                O.pausa()
            inp.assert_called_once()


class TestRevisionTextos(Base):
    """EN-J: correcciones de la revisión de textos que tocan código (TX-01, TX-20, TX-29, TX-36)."""
    MUESTRAS3 = ('01_ftd_lab-ftd-01.txt', '02_asa_lab-asa-01.txt', '03_iosxe_lab-core-01.txt')

    def test_tx36_llave_de_160_da_los_mismos_seudonimos(self):
        """La llave de una 1.6.0 (fixture hecho con main), copiada a output/pseudonym_key.txt como pide la
        reinstalación, se reutiliza tal cual."""
        fix = os.path.join(HERE, 'fixtures_llave160')
        self.poner(*self.MUESTRAS3)
        self.seudonimizar()
        os.makedirs(os.path.join(self.raiz, 'output'))
        shutil.copy(os.path.join(fix, 'llave_seudonimos.txt'), os.path.join(self.raiz, 'output', 'pseudonym_key.txt'))
        code, out, _err = self.correr()
        self.assertEqual(code, 0)
        self.assertIn('(reused)', out)
        with open(os.path.join(fix, 'pseudonym_map_160.csv'), encoding='utf-8-sig') as fh:
            previo = dict(r for r in csv.reader(fh))
        self.assertGreater(len(previo), 50)
        self.assertEqual(self.mapa(self.corridas()[-1]), previo)

    def test_tx01_tabla_contents(self):
        """missing_commands.txt por nombre exacto; raw_sanitized/ es salida cruda redactada; sin marcas internas."""
        self.poner(*self.MUESTRAS3)
        code, _out, _err = self.correr()
        self.assertIn(code, (0, 2))
        with open(os.path.join(self.corridas()[-1], 'export', '00_README_REVIEW.md'), encoding='utf-8') as fh:
            texto = fh.read()
        contenido = texto[texto.index('## Contents'):texto.index('## Approval')]
        filas = [[c.strip() for c in ln.strip('|').split('|')] for ln in contenido.splitlines()
                 if ln.startswith('| ') and not ln.startswith('| File ')]
        desc = dict((f[0], f[2]) for f in filas)
        self.assertEqual(desc['missing_commands.txt'], 'list of the missing read-only commands')
        crudos = [r for r in desc if r.startswith('raw_sanitized/')]
        self.assertTrue(crudos)
        for r in crudos:
            self.assertEqual(desc[r], 'metadata of the redacted raw output' if r.endswith('.meta.json')
                             else 'redacted raw output', r)
        self.assertEqual([r for r, d in desc.items() if d == 'list of the missing read-only commands'],
                         ['missing_commands.txt'])
        self.assertEqual([r for r, d in desc.items() if not d], [])   # TX-35: ninguna sin descripción
        self.assertNotIn('phase 2', contenido)
        self.assertNotIn('(1.5.0)', contenido)
        self.assertIn('version, SHA-256 and result of the secret check', contenido)

    def test_tx20_cobertura_fuera_de_diff(self):
        """El motivo de cobertura cambió (sin --zones): checks_coverage no entra en --diff, LEGACY_VALUES no cambia."""
        from motor.netcap import comparacion
        self.assertNotIn('checks_coverage', [t for _c, t, _k, _f in comparacion.DIFF_KEYS])
        self.assertNotIn('checks_coverage', comparacion.LEGACY_VALUES)

    def test_tx29_singular(self):
        from motor.netcap import inventario_ip
        from motor.netcap.politicas import acp
        tablas = {'ip_inventory': [{'ip': '10.0.0.1', 'prefix_len': '', 'type': 'host'},
                                    {'ip': '10.0.0.0', 'prefix_len': '24', 'type': 'network'}]}
        self.assertEqual(inventario_ip.inventario_linea(tablas),
                         'IP inventory: 1 unique host and 1 unique network (2 rows)')
        vista = {'acp': {'disable': False}}
        self.assertEqual(acp.acp_check_reason(None, [vista], 'FW-01'), 'evaluated from the PDF (1 rule)')
        self.assertEqual(acp.acp_check_reason(None, [vista, vista], 'FW-01'), 'evaluated from the PDF (2 rules)')


if __name__ == '__main__':
    unittest.main()
