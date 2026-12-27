# -*- coding: utf-8 -*-
"""1.6.0 (D47): cierre de sitio (ARQUITECTURA_160 §13, criterios a-g).

Avance en la lectura de Netcap (reloj simulado parcheando motor.netcap.corrida._now), bloque «CIERRE DE SITIO» del
orquestador, config/expected_devices.txt y local_only/console.txt. Solo muestras sintéticas (lab-*, example.com).
"""

import collections
import contextlib
import csv
import datetime
import glob
import io
import os
import re
import sys
import types
import unittest
import zipfile
from unittest import mock

from tests import test_orquestador as T
from tests.test_codigo3 import VALOR, captura, deja_pasar, partes
from tests.test_cifrado import generar
from motor import orquestador as O
from motor import previa as PR
from motor.netcap import cli, corrida, pipeline, segmentacion

HORA = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
CON_FALTANTES = ['02_asa_lab-asa-01.txt', '04_edgeos_lab-wan-r1.txt', '07_pfsense_lab-pf-01.txt']
DOS = ['02_asa_lab-asa-01.txt', '03_iosxe_lab-core-01.txt']   # equipos lab-asa-01 y lab-core-01


def bloque(texto):
    """Líneas del bloque «CIERRE DE SITIO» (desde el título), o [] si no hay."""
    lineas = texto.replace('\r\n', '\n').splitlines()
    return lineas[lineas.index(O.CIERRE_TITULO):] if O.CIERRE_TITULO in lineas else []


def plano(lineas):
    """El bloque en una sola línea: deshace el corte de las listas largas (se cortan por espacios)."""
    return ' '.join(ln.strip() for ln in lineas)


def faltantes_del_archivo(path):
    """{equipo: comandos} de export/missing_commands.txt (las notas y los encabezados empiezan con ! o #)."""
    cuenta, equipo = collections.Counter(), None
    with open(path, encoding='utf-8') as fh:
        for ln in fh.read().splitlines():
            m = re.match(r'^[!#] ===== (\S+) \(', ln)
            if m:
                equipo = m.group(1)
            elif ln.startswith('# ===== Exports'):
                equipo = None
            elif ln and not ln.startswith(('!', '#')) and equipo:
                cuenta[equipo] += 1
    return cuenta


def tabla(salida, nombre):
    with open(os.path.join(salida, 'export', 'tables', nombre + '.csv'), encoding='utf-8-sig', newline='') as fh:
        return list(csv.DictReader(fh))


class Reloj(object):
    """Reloj simulado: cada llamada avanza `paso` segundos."""

    def __init__(self, paso):
        self.t, self.paso = HORA, datetime.timedelta(seconds=paso)

    def __call__(self):
        t, self.t = self.t, self.t + self.paso
        return t


class Base(T.Base):
    def esperados(self, datos):
        with open(os.path.join(self.raiz, 'config', O.ESPERADOS), 'wb') as fh:
            fh.write(datos if isinstance(datos, bytes) else datos.encode('utf-8'))

    def escribir(self, nombre, texto):
        os.makedirs(self.entrada, exist_ok=True)
        with open(os.path.join(self.entrada, nombre), 'w', encoding='utf-8') as fh:
            fh.write(texto)

    def correr_unido(self, funcion=O.main):
        """Salida y error en un mismo flujo, como en la ventana: (código, texto)."""
        texto = io.StringIO()
        with contextlib.redirect_stdout(texto), contextlib.redirect_stderr(texto):
            code = funcion(self.raiz)
        return code, texto.getvalue()

    def consola(self, carpeta=None):
        with open(os.path.join(carpeta or self.corridas()[-1], 'local_only', O.CONSOLA), encoding='utf-8',
                  newline='') as fh:
            return fh.read()

    def consolas(self):
        return glob.glob(os.path.join(glob.escape(self.raiz), 'output', '**', O.CONSOLA), recursive=True)

    def hora_fija(self):
        """Hora de corrida fija (determinismo de export/) en las opciones que arma el orquestador."""
        real = O._opciones

        def fija(raiz, args):
            opts = real(raiz, args)
            opts.run_time = HORA
            return opts
        return mock.patch.object(O, '_opciones', fija)


class TestA_Bloque(Base):
    """(a) Muestra con comandos faltantes: el bloque trae los conteos de missing_commands.txt, en orden."""

    def test_a_conteos_de_comandos_faltantes(self):
        self.poner(*CON_FALTANTES)
        self.escribir('danado.docx', 'PK\x03\x04 no es un zip')
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        sal = self.corridas()[-1]
        archivo = faltantes_del_archivo(os.path.join(sal, 'export', 'missing_commands.txt'))
        self.assertEqual(len(archivo), 3)
        b = bloque(out)
        self.assertEqual(b[:3], [O.CIERRE_TITULO, '-' * len(O.CIERRE_TITULO),
                                 O.CIERRE_EQUIPOS % len(tabla(sal, 'devices'))])
        self.assertEqual(b[3], O.CIERRE_FALTAN % (sum(archivo.values()), 3, 'devices'))
        self.assertEqual(b[4:7], ['  %s: %d' % kv for kv in sorted(archivo.items())])
        cobertura = tabla(sal, 'checks_coverage')
        self.assertEqual(b[7:9], [O.CIERRE_EXPORTS % 1, '  lab-pf-01'])   # de su config.xml solo hay unas líneas (grep)
        self.assertEqual(b[9], O.CIERRE_NO_EVALUADAS % (sum(1 for c in cobertura if c['evaluated'] == 'no'),
                                                        len(cobertura)))
        # 1.8.0 (D-135): sin mapa, el destino de esa regla no tiene dominio; da su hallazgo, y la cobertura lo dice
        self.assertEqual([(c['device_id'], c['check'], c['reason']) for c in cobertura if c['reason'].startswith('partly')],
                         [('lab-pf-01', 'FW-04', 'partly evaluated: 1 rule without a domain: USER_RULE: Legacy telnet')])
        self.assertEqual(b[10:], [O.CIERRE_EN_PARTE % 1, O.CIERRE_OMITIDOS % 1, '  - danado.docx', O.CIERRE_ANTES])
        self.assertEqual(out.replace('\r\n', '\n').splitlines()[-len(b) - 1:], [''] + b)   # al final
        self.assertNotIn('Expected devices', out)

    def test_a_sin_faltantes_un_equipo(self):
        run = types.SimpleNamespace(tables={'devices': [{'device_id': 'lab-x-01', 'platform': 'cisco_ios'}],
                                            'checks_coverage': []}, devices=[], files=[], _missing_rows=[])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            O._cierre(run, None)
        self.assertIn(O.CIERRE_NO_FALTAN + '\n' + O.CIERRE_NO_EVALUADAS % (0, 0) + '\n' + O.CIERRE_OMITIDOS % 0 +
                      '\n' + O.CIERRE_ANTES + '\n', out.getvalue())

    def test_a_mas_de_30(self):
        """Más de 30 equipos con faltantes (o nombres en una lista): 30 en orden y «… y N más»."""
        ids = ['lab-k-%02d' % i for i in range(35, 0, -1)]
        archivos = [types.SimpleNamespace(name='f%02d.txt' % i, status='error') for i in range(32)]
        run = types.SimpleNamespace(
            tables={'devices': [{'device_id': d, 'platform': 'cisco_ios'} for d in ids],
                    'checks_coverage': [{'evaluated': 'no', 'reason': 'partly evaluated: show ip arp: cut'},
                                        {'evaluated': 'yes', 'reason': 'evaluated'}, {'evaluated': 'no', 'reason': 'no x'}]},
            devices=[], files=archivos, _missing_rows=[{'device_id': d} for d in ids for _ in range(2)])
        esperados = [('lab-x-%02d' % i, 'LAB-X-%02d' % i) for i in range(40)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            O._cierre(run, esperados)
        b = bloque(out.getvalue())
        i = b.index(O.CIERRE_FALTAN % (70, 35, 'devices'))
        self.assertEqual(b[i + 1:i + 32], ['  lab-k-%02d: 2' % n for n in range(1, 31)] + ['  … and 5 more'])
        self.assertEqual(b[i + 32], O.CIERRE_NO_EVALUADAS % (2, 3))
        self.assertEqual(b[i + 33], O.CIERRE_EN_PARTE % 1)   # 1.8.0
        self.assertEqual(b[i + 34:i + 66], [O.CIERRE_OMITIDOS % 32] + ['  - f%02d.txt' % n for n in range(30)] +
                         ['  … and 2 more'])
        todo = plano(b)
        self.assertIn(O.CIERRE_SIN_CAPTURA % (40, ', '.join('LAB-X-%02d' % n for n in range(30)) + ' … and 10 more'),
                      todo)
        self.assertIn(O.CIERRE_NO_ESPERADOS % (35, ', '.join('lab-k-%02d' % n for n in range(1, 31)) +
                                               ' … and 5 more'), todo)
        self.assertTrue(all(len(ln) <= 104 for ln in b if not ln.startswith('Before you leave')))


class TestB_Esperados(Base):
    """(b) Con lista de esperados: los dos renglones, bien calculados, con y sin dominio. No entra a export/."""

    def test_b_con_dominio_comentarios_y_bom(self):
        self.poner(*DOS)
        self.esperados('﻿# equipos del sitio\n\nLAB-ASA-01.example.com\r\nlab-sw-99.example.com  # falta\n'
                       '  lab-asa-01  \n')
        code, out, err = self.correr()
        self.assertIn(code, (0, 2), out + err)
        self.assertIn('Configuration: %s; ' % O.ESPERADOS, out)
        todo = plano(bloque(out))
        self.assertIn(O.CIERRE_SIN_CAPTURA % (1, 'lab-sw-99.example.com'), todo)
        self.assertIn(O.CIERRE_NO_ESPERADOS % (1, 'lab-core-01'), todo)
        self.assertEqual(bloque(out)[-1], O.CIERRE_ANTES)
        sal = self.corridas()[-1]
        for base, _dirs, nombres in os.walk(os.path.join(sal, 'export')):
            for n in nombres:
                with open(os.path.join(base, n), 'rb') as fh:
                    datos = fh.read()
                self.assertNotIn(b'lab-sw-99', datos, n)
                self.assertNotIn(O.ESPERADOS.encode(), datos, n)
        with zipfile.ZipFile(os.path.join(sal, 'export.zip')) as z:
            self.assertFalse([n for n in z.namelist() if 'esperados' in n or 'consola' in n])

    def test_b_sin_dominio_todos_presentes(self):
        self.poner(*DOS)
        self.esperados('lab-core-01\nLAB-ASA-01\n')
        code, out, err = self.correr()
        todo = plano(bloque(out))
        self.assertIn(O.CIERRE_SIN_CAPTURA % (0, O.CIERRE_NINGUNO), todo)
        self.assertIn(O.CIERRE_NO_ESPERADOS % (0, O.CIERRE_NINGUNO), todo)

    def test_b_nombres_con_puntos(self):
        """'GDL.SW.CORE' y 'GDL.SW.ACCESO' son dos; con dominio o sin él, el mismo."""
        self.esperados('GDL.SW.CORE\nGDL.SW.ACCESO\ncore.oficina.hotel\nsw1.uno.example\nsw1.dos.example\n')
        esperados = O.leer_esperados(os.path.join(self.raiz, 'config'))
        self.assertEqual([n for _k, n in esperados], ['GDL.SW.CORE', 'GDL.SW.ACCESO', 'core.oficina.hotel', 'sw1.uno.example', 'sw1.dos.example'])
        self.poner(*DOS)
        self.escribir('x.txt', ''.join('%s#show clock\n10:43:03.120 UTC Fri Dec 4 2026\n%s#exit\n' % (n, n) for n in ('GDL.SW.CORE', 'core')))
        _c, out, _e = self.correr()
        todo = plano(bloque(out))
        self.assertIn(O.CIERRE_SIN_CAPTURA % (3, 'GDL.SW.ACCESO, sw1.dos.example, sw1.uno.example'), todo)
        self.assertNotIn('gdl.sw.core', todo.split(O.CIERRE_NO_ESPERADOS.split('%')[0])[1])

    def test_b_el_principio_de_otro(self):
        """Capturar 'MTY' no es capturar 'MTY.SW03'; un nombre con cifras en el dominio es el mismo con él y sin él."""
        self.esperados('MTY\nMTY.SW03\nSW1\nsw2.planta2.local\n')
        self.assertEqual(len(O.leer_esperados(os.path.join(self.raiz, 'config'))), 4)
        self.poner(*DOS)
        self.escribir('x.txt', ''.join('%s#show clock\n10:43:03.120 UTC Fri Dec 4 2026\n%s#exit\n' % (n, n) for n in ('MTY', 'sw1.planta2.local', 'SW2')))
        _c, out, _e = self.correr()
        todo = plano(bloque(out))
        self.assertIn(O.CIERRE_SIN_CAPTURA % (1, 'MTY.SW03'), todo)
        self.assertIn(O.CIERRE_NO_ESPERADOS % (2, ''), todo)

    def test_b_lectura(self):
        self.esperados('﻿LAB-SW-01\nlab-sw-01.example.com\n# lab-sw-02\n\n   \nlab-sw-03.lab.example # x\n')
        self.assertEqual(O.leer_esperados(os.path.join(self.raiz, 'config')),
                         [('lab-sw-01', 'LAB-SW-01'), ('lab-sw-03', 'lab-sw-03.lab.example')])
        os.remove(os.path.join(self.raiz, 'config', O.ESPERADOS))
        self.assertIsNone(O.leer_esperados(os.path.join(self.raiz, 'config')))


class TestC_SinLista(Base):
    """(c) Sin la lista: sin esos renglones y export/ idéntico al de la corrida con la lista."""

    def test_c_export_identico(self):
        self.poner(*DOS)
        with self.hora_fija():
            _c1, sin, _e1 = self.correr()
            self.esperados('lab-asa-01\nlab-sw-99\n')
            _c2, con, _e2 = self.correr()
        self.assertIn(O.CIERRE_TITULO, sin)
        self.assertNotIn('Expected devices', sin)
        self.assertNotIn('Captured devices that were not', sin)
        self.assertNotIn(O.ESPERADOS, sin)
        self.assertIn(O.CIERRE_SIN_CAPTURA % (1, 'lab-sw-99'), con)
        a, b = self.corridas()
        self.assertEqual(T._sha_arbol(os.path.join(a, 'export')), T._sha_arbol(os.path.join(b, 'export')))


class TestI_Avisos(Base):
    """1.8.0 (COR-16): un código 2 por avisos o por un error interno se ve en la pantalla, antes de la ruta del paquete."""
    MENSAJE = 'mensaje-que-cita-la-captura'

    def lineas(self, out):
        """Las dos líneas, y nada en otro lugar: van justo antes de Package."""
        todas = out.replace('\r\n', '\n').splitlines()
        i = todas.index(next(x for x in todas if x.startswith('Package: ')))
        j = todas.index(next(x for x in todas if x.startswith('Secret check by value: OK')))
        fuera = '\n'.join(todas[:j] + todas[i:])
        self.assertNotIn('Internal errors:', fuera)
        self.assertNotIn('Warnings:', fuera)
        return todas[j + 1:i]

    def avisos(self):
        with open(os.path.join(self.corridas()[-1], 'local_only', 'run.log'), encoding='utf-8') as fh:
            return sum(1 for x in fh if x.startswith('WARNING: '))

    def fallar(self, *malos):
        real = pipeline.finalize_device

        def doble(run, dev):
            if dev.device_id in malos:
                raise ValueError(self.MENSAJE)
            return real(run, dev)
        return mock.patch.object(pipeline, 'finalize_device', doble)

    def test_codigo_0_igual_que_antes(self):
        self.poner(*DOS)
        with self.hora_fija(), mock.patch.object(O, 'sello', lambda _c: '20260102_030405'):
            code, out, err = self.correr()
            with mock.patch.object(cli, 'warning_lines', lambda run: []):   # la pantalla de antes
                _code, antes, _err = self.correr()
        self.assertEqual((code, self.avisos()), (0, 0), out + err)
        self.assertEqual(self.lineas(out), [])
        a, b = (os.path.basename(c) for c in self.corridas())
        quitar = lambda t, c: re.sub(r'free space: \d+ MB', 'free space', t.replace(c, 'X'))   # noqa: E731
        self.assertEqual(quitar(out, a), quitar(antes, b))

    def test_codigo_2_por_aviso(self):
        self.poner(*DOS)   # y otra captura de lab-core-01 que la contradice
        with open(os.path.join(T.MUESTRAS, 'inputs', DOS[1]), encoding='utf-8') as fh:
            texto = fh.read()
        cambiada = re.sub(r'(?m)^( ip address 10\.\d+\.\d+\.)\d+ ', r'\g<1>77 ', texto, count=1)
        self.assertNotEqual(cambiada, texto)
        self.escribir('otra.txt', cambiada)
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertIn(O.CIERRE_OMITIDOS % 0, out)
        self.assertGreater(self.avisos(), 0)
        self.assertEqual(self.lineas(out), ['Warnings: %d. Look for WARNING in local_only/run.log' % self.avisos()])
        self.assertNotIn('Internal errors', out)

    def test_codigo_2_por_error_interno(self):
        self.poner(*DOS)
        with self.fallar('lab-core-01'):
            code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertEqual(self.lineas(out), [
            'Internal errors: 1 (lab-core-01). See "Internal errors" in export/reports/summary.md',
            'Warnings: %d. Look for WARNING in local_only/run.log' % self.avisos()])
        self.assertNotIn(self.MENSAJE, out + err)
        self.assertNotIn('ValueError', out + err)
        with open(os.path.join(self.corridas()[-1], 'export', 'reports', 'summary.md'), encoding='utf-8') as fh:
            self.assertIn('## Internal errors (1)', fh.read())

    def test_equipo_que_no_dice_su_marca(self):
        """Sin show version ni configuración: código 2, aviso, y el cierre lo nombra y le cuenta show version; también si está solo."""
        self.escribir('sin_marca.txt', 'lab-x-09#show ip interface brief\nInterface  IP-Address  OK? Method Status  Protocol\n'
                                       'Vlan1      10.74.1.2   YES NVRAM  up      up\nlab-x-09#exit\n')
        for otros in ((), DOS):
            with self.subTest(otros):
                self.poner(*otros)
                code, out, err = self.correr()
                self.assertEqual(code, 2, out + err)
                self.assertEqual(self.lineas(out), ['Warnings: 1. Look for WARNING in local_only/run.log'])
                self.assertIn('  lab-x-09: 1', bloque(out))
                with open(os.path.join(self.corridas()[-1], 'export', 'missing_commands.txt'), encoding='utf-8') as fh:
                    self.assertRegex(fh.read(), r'(?m)^! ===== lab-x-09 \(unknown\) =====\n! .*\nshow version$')

    def test_el_nombre_es_el_del_paquete(self):
        """Con seudónimos, un equipo llamado como su IP sale en esa línea igual que en summary.md."""
        self.seudonimizar()
        self.escribir('uno.txt', '10.74.0.1#show version\nCisco IOS Software, Version 15.2(4)E10\n10.74.0.1#show clock\n'
                                 '10:00:00.000 UTC Mon Dec 14 2026\n10.74.0.1#\n')
        with self.fallar('10.74.0.1'):
            code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        linea = self.lineas(out)[0]
        self.assertNotIn('10.74.0.1', linea)
        with open(os.path.join(self.corridas()[-1], 'export', 'reports', 'summary.md'), encoding='utf-8') as fh:
            self.assertIn('| Device %s |' % re.search(r'\((.+)\)\. See', linea).group(1), fh.read())

    def test_si_falla_el_armado_de_las_lineas(self):
        """El código sigue en 2, el paquete se cifra y una línea fija manda a run.log, que dice solo el tipo."""
        self.poner(*DOS)
        self.config(PR.DESTINATARIOS, generar()[1] + '\n' + generar()[1] + '\n')
        with self.fallar('lab-core-01'), mock.patch.object(cli, 'warning_lines', side_effect=KeyError(self.MENSAJE)):
            code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertEqual(self.lineas(out.replace(cli.WARNINGS_FAILED, 'fija')), ['fija'])
        self.assertIn('Encryption: export.zip.age (2 recipients)', out)
        sal = self.corridas()[-1]
        self.assertTrue(os.path.isfile(os.path.join(sal, 'export.zip.age')))
        self.assertTrue(os.path.isfile(os.path.join(sal, 'export.zip.age.sha256')))
        with open(os.path.join(sal, 'local_only', 'run.log'), encoding='utf-8') as fh:
            log = fh.read()
        self.assertEqual(log.splitlines()[-1], 'WARNING: the lines about the warnings could not be built for the console '
                                               '(exception type: KeyError)')
        self.assertNotIn(self.MENSAJE, out + err + log)

    def test_los_nombres(self):
        """Sin repetir, depurados, sin el lugar de la salida que falló, y hasta MAX_NAMES."""
        def run(*donde, como=lambda t: t):
            return types.SimpleNamespace(failed_steps=[{'where': x, 'step': 's'} for x in donde], warnings=0, as_in_package=como)
        self.assertEqual(cli.warning_lines(run()), [])
        self.assertEqual(cli.warning_lines(run('Device b', 'Device a, output at x.txt:7', 'Device b', 'All devices', 'File p.pdf')),
                         ['Internal errors: 5 (All devices, File p.pdf, a, b). See "Internal errors" in export/reports/summary.md'])
        tapa = run('Device sw-Zx7k', como=lambda t: t.replace('Zx7k', '<REDACTED>'))
        self.assertIn('(sw-<REDACTED>)', cli.warning_lines(tapa)[0])
        muchos = ' '.join(x.strip() for x in cli.warning_lines(run(*['Device d%02d' % n for n in range(33)])))
        self.assertIn('d29, … and 3 more). See', muchos)
        self.assertNotIn('d30', muchos)


class TestD_Consola(Base):
    """(d) local_only/console.txt coincide con lo impreso (salida y error); sin el secreto de la entrada; la
    pantalla y la pausa no cambian; sin carpeta de la corrida no se escribe."""

    def test_d_igual_a_lo_impreso_y_sin_secreto(self):
        self.poner('01_ftd_lab-ftd-01.txt')   # trae T.SECRETO, que Netcap redacta
        with open(os.path.join(T.MUESTRAS, 'inputs', '01_ftd_lab-ftd-01.txt'), encoding='utf-8') as fh:
            self.assertIn(T.SECRETO, fh.read())
        texto, vistos = io.StringIO(), []
        with mock.patch.object(O, 'pausa', lambda: vistos.append((sys.stdout, sys.stderr))):
            with contextlib.redirect_stdout(texto), contextlib.redirect_stderr(texto):
                code = O.main(self.raiz)
                restaurados = (sys.stdout, sys.stderr)
        self.assertEqual(code, 0, texto.getvalue())
        self.assertEqual(vistos, [(texto, texto)])   # la pausa ve la consola original
        self.assertEqual(restaurados, (texto, texto))
        consola = self.consola()
        self.assertEqual(consola, texto.getvalue())
        self.assertTrue(consola.startswith('ConfigParser '))
        self.assertTrue(consola.endswith(O.CIERRE_ANTES + '\n'))
        self.assertNotIn(T.SECRETO, consola)
        self.assertTrue(re.search(r'Redactions: [1-9]\d* secrets', consola))
        with zipfile.ZipFile(os.path.join(self.corridas()[-1], 'export.zip')) as z:
            self.assertFalse([n for n in z.namelist() if O.CONSOLA in n])

    def test_d_salida_y_error_separados(self):
        self.poner('01_ftd_lab-ftd-01.txt')
        self.escribir('danado.docx', 'PK\x03\x04 no es un zip')
        code, out, err = self.correr()
        self.assertEqual(code, 2, out + err)
        self.assertEqual(self.consola(), out + err)   # sin error impreso: el orden no importa

    def test_d_codigo_1_sin_carpeta(self):
        code, _out, _err = self.correr()   # input/ vacía
        self.assertEqual(code, 1)
        self.assertEqual(self.consolas(), [])

    def test_d_codigo_1_con_carpeta(self):
        self.poner('01_ftd_lab-ftd-01.txt')
        with mock.patch.object(corrida.Run, 'process_file', side_effect=KeyboardInterrupt):
            code, texto = self.correr_unido()
        self.assertEqual(code, 1)
        self.assertIn('Interrupted (KeyboardInterrupt)', texto)
        self.assertEqual(self.consola(), texto)
        self.assertNotIn(O.CIERRE_TITULO, texto)

    def test_d_codigo_4(self):
        self.poner('01_ftd_lab-ftd-01.txt')
        with open(os.path.join(self.raiz, 'config', PR.DESTINATARIOS), 'w', encoding='utf-8') as fh:
            fh.write(generar()[1] + '\n' + generar()[1] + '\n')
        with mock.patch('motor.cifrado.cifrar_archivo', side_effect=OSError):
            code, texto = self.correr_unido()
        self.assertEqual(code, O.CODIGO_CIFRADO, texto)
        self.assertIn('The output could not be encrypted (OSError)', texto)
        self.assertEqual(self.consola(), texto)
        self.assertEqual(bloque(texto)[-1], O.CIERRE_ANTES)   # export.zip quedó en claro: hay paquete

    def test_d_comprobar(self):
        """comprobar: console.txt en result/ y sin cierre de sitio (la captura es sintética)."""
        self.esperados('lab-sw-99\n')
        code, texto = self.correr_unido(O.comprobar)
        self.assertEqual(code, 0, texto)
        self.assertIn('Configuration: %s; ' % O.ESPERADOS, texto)
        self.assertNotIn(O.CIERRE_TITULO, texto)
        self.assertEqual(len(self.consolas()), 1)
        self.assertEqual(self.consola(os.path.join(self.corridas()[-1], 'result')), texto)


class TestE_Avance(Base):
    """(e) Avance: con el reloj simulado aparece (5 s desde la última línea); en una corrida corta no."""

    def correr_reloj(self, paso, n):
        self.poner(*(['01_ftd_lab-ftd-01.txt'] + DOS + ['04_edgeos_lab-wan-r1.txt'])[:n])
        with mock.patch.object(corrida, '_now', Reloj(paso)):
            code, texto = self.correr_unido()
        self.assertIn(code, (0, 2), texto)
        lineas = texto.splitlines()
        avance = [ln for ln in lineas if ln.startswith('Processing file')]
        if avance:
            self.assertLess(lineas.index(avance[-1]), lineas.index('netcap_parser %s' % O.netcap.__version__))
        self.assertEqual(self.consola(), texto)
        return avance

    def test_e_cada_archivo(self):
        self.assertEqual(self.correr_reloj(6, 3), ['Processing file 2 of 3', 'Processing file 3 of 3'])

    def test_e_desde_la_ultima_linea(self):
        # t = 0 (comienzo), 3, 6 (línea), 9 (3 s desde la última: no)
        self.assertEqual(self.correr_reloj(3, 4), ['Processing file 3 of 4'])

    def test_e_corrida_corta(self):
        self.poner(*DOS)
        code, out, err = self.correr()
        self.assertNotIn('Processing file', out + err)

    def test_e_quiet(self):
        run = corrida.Run(types.SimpleNamespace(include_raw=False, quiet=True))
        out = io.StringIO()
        with mock.patch.object(corrida, '_now', Reloj(60)), contextlib.redirect_stdout(out):
            for i in range(1, 4):
                run.progress(i, 3)
        self.assertEqual(out.getvalue(), '')


class TestF_Codigo3(Base):
    """(f) Con código 3 no hay bloque y sí console.txt, sin el valor."""

    def test_f_codigo_3(self):
        self.escribir('a_lab-c3-a.txt', captura('lab-c3-a', VALOR))
        self.esperados('lab-c3-a\nlab-c3-z\n')
        with mock.patch.object(segmentacion, 'raw_candidate_redact', deja_pasar):
            code, texto = self.correr_unido()
        self.assertEqual(code, 3, texto)
        self.assertNotIn(O.CIERRE_TITULO, texto)
        self.assertNotIn('Expected devices', texto)
        consola = self.consola()
        self.assertEqual(consola, texto)
        self.assertIn('Secret check: FAILED', consola)
        for p in partes(VALOR):
            self.assertNotIn(p, consola)


class TestG_ListaInvalida(Base):
    """(g) Lista mal codificada, con bytes NUL o ilegible: código 1 antes de procesar (procesar y comprobar)."""

    def assert_codigo_1(self, motivo):
        for funcion in (O.main, O.comprobar):
            with self.subTest(funcion=funcion.__name__):
                code, out, err = self.correr() if funcion is O.main else self.correr_comprobar()
                self.assertEqual(code, 1, out + err)
                self.assertEqual(err, 'ERROR [CFG-05]: %s\n' % (O.ESPERADOS_ERROR % motivo))
                self.assertNotIn('Pre-check', out)
                self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output')))
                self.assertEqual(self.consolas(), [])

    def correr_comprobar(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = O.comprobar(self.raiz)
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        super(TestG_ListaInvalida, self).setUp()
        self.poner('01_ftd_lab-ftd-01.txt')

    def test_g_latin1(self):
        self.esperados('lab-sw-01\nlab-sw-02 sótano\n'.encode('latin-1'))
        self.assert_codigo_1('UnicodeDecodeError')

    def test_g_utf16(self):
        self.esperados('lab-sw-01\n'.encode('utf-16'))
        self.assert_codigo_1('NUL bytes: not UTF-8 text')

    def test_g_nul(self):
        self.esperados(b'lab-sw-01\n\x00\n')
        self.assert_codigo_1('NUL bytes: not UTF-8 text')

    def test_g_carpeta(self):
        os.makedirs(os.path.join(self.raiz, 'config', O.ESPERADOS))
        code, out, err = self.correr()
        self.assertEqual(code, 1, out + err)
        self.assertTrue(err.startswith('ERROR [CFG-05]: config/%s could not be read (' % O.ESPERADOS), err)
        self.assertFalse(os.path.exists(os.path.join(self.raiz, 'output')))


if __name__ == '__main__':
    unittest.main()
