# -*- coding: utf-8 -*-
"""Pruebas del flujo completo de ConfigParser (procesar.py -> motor/orquestador.py -> Netcap + ACP).

Ejecutar desde la raíz del repositorio:  python -m unittest discover -s tests -t .
Cada prueba arma una copia del producto en una carpeta temporal (procesar.py, motor/, config/, entrada/).
"""

import contextlib
import csv
import hashlib
import io
import json
import os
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
        shutil.copy(os.path.join(RAIZ, 'procesar.py'), self.raiz)
        shutil.copytree(os.path.join(RAIZ, 'motor'), os.path.join(self.raiz, 'motor'),
                        ignore=shutil.ignore_patterns('__pycache__'))
        os.makedirs(os.path.join(self.raiz, 'config'))
        self.entrada = os.path.join(self.raiz, 'entrada')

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
        base = os.path.join(self.raiz, 'salida')
        return sorted(os.path.join(base, d) for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))

    def seudonimizar(self):
        """1.2.0 (D20): la seudonimización ya no es el valor por defecto; se activa en config/opciones.ini."""
        self.config('opciones.ini', '[general]\nseudonimizar = si\n')

    def mapa(self, salida):
        with open(os.path.join(salida, 'local_only', 'pseudonym_map.csv'), encoding='utf-8-sig') as fh:
            return dict(r for r in csv.reader(fh))


class TestEntradaYConfig(Base):
    def test_entrada_inexistente_se_crea(self):
        code, out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertTrue(os.path.isdir(self.entrada))
        self.assertIn('There are no files', err)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida')))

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
                    os.path.join(cfg, 'ciclo.csv'))
        with open(os.path.join(cfg, 'logo.png'), 'wb') as fh:
            fh.write(b'\x89PNG\r\n\x1a\n' + b'\0' * 16)
        self.config('opciones.ini', '[general]\norganizacion = Org de prueba\nproyecto = -Proyecto\n'
                                    'seudonimizar = no\n')
        for n in ('zones_map.ejemplo.csv', 'networks_map.ejemplo.csv'):
            self.config(n, 'basura que no se lee\n')
        args, usados, seudo = O.leer_config(cfg)
        self.assertEqual(usados, ['zones_map.csv', 'networks_map.csv', 'ciclo.csv', 'logo.png', 'opciones.ini'])
        self.assertFalse(seudo)
        self.assertIn('--org-label=Org de prueba', args)
        self.assertIn('--project-label=-Proyecto', args)
        for b in ('--zones', '--networks', '--lifecycle', '--logo'):
            self.assertIn(b, args)
        self.poner(*LIMPIAS)
        code, out, _ = self.correr()
        self.assertIn('Configuration: zones_map.csv, networks_map.csv, ciclo.csv, logo.png, opciones.ini; '
                      'pseudonymization: no', out)
        self.assertIn(code, (0, 2))
        man = json.loads(_texto(os.path.join(self.corridas()[0], 'export', 'manifest.json')))
        self.assertEqual((man['arguments']['zones'], man['arguments']['networks']),
                         ('zones_map.csv', 'networks_map.csv'))
        self.assertEqual(man['ip_addresses'], 'reales')
        html = _texto(os.path.join(self.corridas()[0], 'export', 'reporte.html'), 'utf-8')
        self.assertIn('Org de prueba', html)

    def test_sin_config_ip_reales_por_defecto(self):
        args, usados, seudo = O.leer_config(os.path.join(self.raiz, 'config'))
        self.assertEqual((args, usados, seudo), ([], [], False))

    def test_opciones_invalidas(self):
        casos = ['[general]\nseudonimizar = tal vez\n', '[general]\ncolor = azul\n', '[otra]\nx = 1\n',
                 'sin seccion = 1\n']
        self.poner(*LIMPIAS)
        for texto in casos:
            self.config('opciones.ini', texto)
            code, _out, err = self.correr()
            self.assertEqual(code, 1, texto)
            self.assertIn('opciones.ini', err)
            self.assertNotIn('Traceback', err)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida')))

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
        os.makedirs(os.path.join(self.raiz, 'salida'))
        with open(os.path.join(self.raiz, 'salida', O.LLAVE), 'w') as fh:
            fh.write('no es hex\n')
        code, _out, err = self.correr()
        self.assertEqual(code, 1)
        self.assertIn(O.LLAVE, err)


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
        self.assertEqual(_sha_arbol(self.entrada), antes)   # entrada/ intacta
        s = self.corridas()[0]
        self.assertTrue(os.path.isfile(os.path.join(s, 'export', 'acp', 'acp_sintetico.xlsx')))
        man = json.loads(_texto(os.path.join(s, 'export', 'manifest.json')))
        self.assertIn('acp/acp_sintetico.xlsx', [o['path'] for o in man['outputs']])
        self.assertEqual((man['product'], man['product_version']), ('ConfigParser', '1.6.1'))
        self.assertEqual(man['engine_versions'], {'netcap_parser': '1.9.1', 'fmc_acp': '1.2.0'})
        claves = sorted(man['product_files_sha256'])
        producto = ['procesar.py']
        for root, _dirs, files in os.walk(os.path.join(self.raiz, 'motor')):
            if '__pycache__' not in root.split(os.sep):
                producto += [os.path.relpath(os.path.join(root, f), self.raiz).replace(os.sep, '/')
                             for f in files if f.endswith('.py')]
        self.assertEqual(claves, sorted(producto))
        for rel in ('procesar.py', 'motor/orquestador.py', 'motor/netcap_parser.py', 'motor/netcap/__init__.py',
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
        for rel in ('reports/resumen.md', '00_LEEME_REVISION.md', 'reporte.html'):
            self.assertIn('acp/acp_sintetico.xlsx', _texto(os.path.join(s, 'export', rel), 'utf-8'),
                          rel)
        self.assertIn('Reportes ACP: 1 (CORRECTO 1, ADVERTENCIA 0, ERROR 0)', out)
        self.assertNotIn(self.raiz, _texto(os.path.join(s, 'export', 'manifest.json'), 'utf-8'))
        # la llave persistente nunca va en el paquete
        self.assertTrue(os.path.isfile(os.path.join(self.raiz, 'salida', O.LLAVE)))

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
        with open(os.path.join(self.raiz, 'salida', O.LLAVE)) as fh:
            llave = fh.read()
        with open(os.path.join(b, 'local_only', 'pseudonym_key.txt')) as fh:
            self.assertEqual(fh.read(), llave)

    def test_sin_seudonimizar_no_crea_llave(self):
        self.poner(*LIMPIAS)
        self.config('opciones.ini', '[general]\nseudonimizar = no\n')
        code, _, _ = self.correr()
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida', O.LLAVE)))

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
        self.assertIn('Interrumpido', err)   # el de Netcap (EN-E)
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
        self.assertIn('ERROR interno: ValueError', err)
        self.assertNotIn('CANARY', out + err)
        self.assertNotIn('Traceback', out + err)
        self.assertFalse(os.path.exists(os.path.join(self.corridas()[0], 'export')))

    def test_procesar_py_de_punta_a_punta(self):
        """procesar.py como lo corre el cliente (sin TTY: no espera Enter)."""
        import subprocess   # solo en la prueba: el producto nunca lanza procesos
        self.poner(*LIMPIAS)
        p = subprocess.run([sys.executable, os.path.join(self.raiz, 'procesar.py')], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tempfile.gettempdir(), timeout=600)
        self.assertEqual(p.returncode, 0, p.stderr.decode('utf-8', 'replace'))
        self.assertNotIn(b'Press Enter', p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'motor', '__pycache__')))
        self.assertEqual(sorted(os.listdir(self.raiz)), ['config', 'entrada', 'motor', 'procesar.py', 'salida'])


class TestIpRealesPorDefecto(Base):
    """D20 (1.2.0): sin opciones.ini el paquete lleva las IP reales y lo avisa; con seudonimizar = si, ninguna IP
    real queda en el paquete, tampoco en el inventario de IP ni dentro de los .xlsx."""

    AVISO_CONSOLA = 'pseudonymization: no (the package has the real IP addresses)'

    def _inventario(self, s):
        return list(csv.DictReader(io.StringIO(_texto(os.path.join(s, 'export', 'tables', 'inventario_ip.csv'),
                                                      'utf-8-sig'))))

    def test_por_defecto_ip_reales_y_aviso(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        code, out, err = self.correr()
        self.assertEqual(code, 0, out + err)
        self.assertIn('Configuration: (none); ' + self.AVISO_CONSOLA, out)
        self.assertNotIn('Pseudonym key', out)
        self.assertRegex(out, r'Inventario de IP: \d+ hosts y \d+ redes únicos \(\d+ filas\)')
        s = self.corridas()[0]
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'salida', O.LLAVE)))
        self.assertFalse(os.path.exists(os.path.join(s, 'local_only', 'pseudonym_map.csv')))
        man = json.loads(_texto(os.path.join(s, 'export', 'manifest.json')))
        self.assertEqual(man['ip_addresses'], 'reales')
        self.assertIn('tables/inventario_ip.csv', [o['path'] for o in man['outputs']])
        leeme = _texto(os.path.join(s, 'export', '00_LEEME_REVISION.md'))
        self.assertIn('**Aviso: este paquete contiene las direcciones IP reales.**', leeme)
        self.assertIn('seudonimizar = si en config/opciones.ini', leeme)
        html = _texto(os.path.join(s, 'export', 'reporte.html'))
        self.assertIn('<div class="aviso ip-reales" id="aviso-ip"><b>Aviso: este paquete contiene las direcciones '
                      'IP reales.</b>', html)
        inv = self._inventario(s)
        self.assertTrue([r for r in inv if r['ip'] == IP_COMUN and r['rol'] == 'flujo_origen'])
        self.assertTrue([r for r in inv if r['rol'] == 'objeto_acp'])   # el ACP sintético es un equipo virtual

    def test_llave_previa_no_se_toca(self):
        self.poner(*LIMPIAS)
        os.makedirs(os.path.join(self.raiz, 'salida'))
        llave = os.path.join(self.raiz, 'salida', O.LLAVE)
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
        self.assertEqual(sorted(set(r['ip'] for r in inv)), ['10.90.10.0', '10.90.10.2'])

    def test_seudonimizar_si_sin_ip_reales(self):
        self.poner(*LIMPIAS)
        self.poner(ACP)
        self.correr()   # primero con IP reales: el inventario da la lista de direcciones a buscar
        reales = set(r['ip'] for r in self._inventario(self.corridas()[0]))
        self.assertIn(IP_COMUN, reales)
        antes = _miembros_zip(os.path.join(self.corridas()[0], 'export.zip'))   # la búsqueda sí las encuentra
        for pref in ('export/netcap_', 'export/acp/', 'export/tables/inventario_ip.csv'):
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
        self.assertTrue(all(r['red'].startswith('N') for r in inv if r['red']))
        self.assertIn(self.mapa(s)[IP_COMUN], [r['ip'] for r in inv])
        man = json.loads(miembros['export/manifest.json'])
        self.assertEqual(man['ip_addresses'], 'seudonimizadas')
        self.assertIn('**Las direcciones IP de este paquete están seudonimizadas.**',
                      miembros['export/00_LEEME_REVISION.md'])
        self.assertIn('class="aviso ip-seudo"', miembros['export/reporte.html'])
        self.assertNotIn('contiene las direcciones IP reales', miembros['export/reporte.html'])


CAPTURA_SW90 = """lab-sw-90#show running-config
Building configuration...
!
hostname lab-sw-90
!
interface Vlan10
 description enlace clave K-10.20.30.40-z reusada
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
    config/opciones.ini desde la 1.2.0)."""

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
        self.assertIn('Verificación de secretos: FALLÓ', out)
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
 description clave Zq9vLx7Kp3. reusada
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
        self.assertEqual(code, 0, out + err)
        s = self.corridas()[0]
        miembros = _miembros_zip(os.path.join(s, 'export.zip'))
        self.assertTrue([n for n in miembros if '.xlsx!' in n])
        self.assertEqual(sorted(n for n, t in miembros.items() if SECRETO_LARGO in t), [])
        for root, _d, files in os.walk(os.path.join(s, 'export')):
            for f in files:
                with open(os.path.join(root, f), 'rb') as fh:
                    self.assertNotIn(SECRETO_LARGO.encode(), fh.read(), f)
        san = miembros['export/configs_sanitized/lab-sw-91.txt']
        for forma in ('clave <REDACTED:user_password>. reusada', 'respaldo <REDACTED:user_password>, anterior',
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
        self.assertIn('Verificación de secretos: FALLÓ', out)
        self.assertIn('acp/acp_sintetico.xlsx', out)
        self.assertNotIn(SECRETO_LARGO, out)


TECH = os.path.join(HERE, 'netcap', 'fixtures_v130', 'inputs')


class TestShowTech(Base):
    """1.3.0 (D22-D25): salidas de show tech-support en subcarpetas de entrada/, sin extensión."""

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
        self.assertIn('Archivos de entrada: 3 (procesados 3, omitidos o con error 0)', out)
        self.assertIn('Equipos: 3', out)
        self.assertIn('tech_section=20', out)
        self.assertNotIn('Detalle por archivo', out)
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
        self.assertIn('Equipos: 3', out)
        # 1.6.1 (161-H): el motivo es el texto fijo del veredicto del perfil de estructura
        self.assertIn('  - Calidad/captura: skipped_unsupported\n      %s\n'
                      % N.wrap_words(N.MESSAGES['other'], 104)[0], out)
        self.assertIn('Detalle por archivo: export/tables/files.csv', out)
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
        self.assertNotIn('Reportes ACP', out)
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


if __name__ == '__main__':
    unittest.main()
