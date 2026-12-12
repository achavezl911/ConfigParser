# -*- coding: utf-8 -*-
"""Documentos de la 1.6.1 (161-G; DISENO_DIAGNOSTICO_161.md D84 y D85, DISENO_PARCHES_161.md §4 y §5).

  - La guía de campo tiene las secciones de D84 («Aplicar un parche», «Parche a medias: no copie nada encima», «Si algo
    falla», «Reinstalar sin perder datos», la que citan los mensajes de copia dañada), la nota de D85 y una tabla con
    cada código de motor/motivos.py (PRE, CFG, COR y PAR), una fila por código, con qué hacer.
  - Ningún documento del kit ni de docs/ conserva los textos viejos: «vuelva a copiar la carpeta» (o el kit) ni una
    línea de consola citada como «ERROR: …» o «Aviso: …» sin código.
  - Las garantías de docs/ARQUITECTURA.md §3 y docs/CONTEXTO_IA.md §7 son la misma lista de 12, con la misma
    numeración; la 1, la 4, la 5 y la 12 dicen lo que fija el diseño.
"""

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
DEL_KIT = ('LEEME.txt', 'config/LEEME.txt', GUIA, 'docs/CONSTANCIA_CIFRADO.txt', 'parche/PARCHE.plantilla.txt')
VIEJOS = re.compile(r'(?i)vuelva a copiar la carpeta|volver a copiar (?:la carpeta|el kit)|[«"]ERROR: |[«"]Aviso: '
                    r'|Integridad de la copia: no verificada')
FILA = re.compile(r'^\| ((?:PRE|CFG|COR|PAR)-[0-9]{2}) \| ([^|]+) \| ([^|]+) \|$', re.M)


def leer(rel):
    with open(os.path.join(RAIZ, *rel.split('/')), encoding='utf-8') as fh:
        return fh.read().replace('\r\n', '\n')


def seccion(texto, titulo):
    """Texto de la sección «## <titulo>» hasta la siguiente de su nivel."""
    i = texto.index('\n## %s\n' % titulo)
    j = texto.find('\n## ', i + 1)
    return texto[i:j if j >= 0 else len(texto)]


def garantias(texto):
    """[(número, texto con los espacios normalizados)] de la lista numerada de la sección."""
    items = re.findall(r'^([0-9]+)\. (.*?)(?=^[0-9]+\. |^\S|\Z)', texto, re.M | re.S)
    return [(int(n), ' '.join(t.split())) for n, t in items]


class TestGuia(unittest.TestCase):
    def setUp(self):
        self.guia = leer(GUIA)

    def test_secciones_d84_y_nota_d85(self):
        titulos = re.findall(r'^## (?:[0-9]+\. )?(.+)$', self.guia, re.M)
        for titulo in ('Aplicar un parche', 'Parche a medias: no copie nada encima', 'Si algo falla',
                       'Reinstalar sin perder datos', 'Códigos de motivo'):
            self.assertIn(titulo, titulos)
        citada = re.search(r'section "([^"]+)"', previa.COPIA_DANADA).group(1)   # el mensaje de copia dañada
        # EN-D: el mensaje ya está en inglés y la guía sigue en español hasta EN-H, que debe titularla así
        self.assertEqual(citada, 'Reinstall without losing data')
        self.assertIn({'Reinstall without losing data': 'Reinstalar sin perder datos'}[citada], titulos)
        self.assertIn('En una carpeta de red no hay protección contra dos corridas a\nla vez.', self.guia)
        si_falla = seccion(self.guia, '9. Si algo falla')
        for parte in ('diagnostico.cmd', 'Qué mandar', 'salida\\ultimo_error.txt', '[ref …]', 'no se manda'):
            self.assertIn(parte, si_falla)
        ultimo = seccion(self.guia, '10. Reinstalar sin perder datos')
        for parte in ('**carpeta nueva**', '**Mover** (cortar y pegar) a la carpeta nueva `config\\`, `entrada\\` y '
                      '`salida\\`', 'último parche', 'hasta que `comprobar` dé «LISTO»'):
            self.assertIn(parte, ultimo)

    def test_tabla_con_todos_los_codigos_del_catalogo(self):
        filas = FILA.findall(seccion(self.guia, '11. Códigos de motivo'))
        codigos = [c for c, _, _ in filas]
        self.assertEqual(sorted(codigos), sorted(c for c, _ in motivos.CATALOGO))   # cada uno, una sola vez
        for codigo, que, hacer in filas:
            with self.subTest(codigo=codigo):
                self.assertTrue(que.strip() and hacer.strip())
        for codigo, _ in motivos.CATALOGO:
            self.assertIn(codigo, self.guia)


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

    def test_la_expresion_reconoce_los_viejos(self):
        for viejo in ('Vuelva a copiar la carpeta completa', 'volver a copiar el kit', '«ERROR: No se pudo cifrar',
                      '"ERROR: x"', '«Aviso: un solo destinatario', '"Integridad de la copia: no verificada"'):
            self.assertTrue(VIEJOS.search(viejo), viejo)
        for nuevo in ('«ERROR [COR-01]: No se pudo cifrar', '«Aviso [PRE-11]: un solo destinatario',
                      '«ERROR interno: … [ref …]»', 'Copiar la carpeta a la memoria USB'):
            self.assertFalse(VIEJOS.search(nuevo), nuevo)


class TestGarantias(unittest.TestCase):
    def test_misma_lista_en_los_dos_documentos(self):
        arq = garantias(seccion(leer('docs/ARQUITECTURA.md'), '3. Garantías que se conservan (no negociables)'))
        ctx = garantias(seccion(leer('docs/CONTEXTO_IA.md'), '7. Garantías e invariantes (no romper nunca)'))
        self.assertEqual([n for n, _ in arq], list(range(1, 13)))
        self.assertEqual(arq, ctx)
        g = dict(arq)
        self.assertIn('`parche/`', g[1])
        self.assertIn('El paquete de diagnóstico no pasa por el autochequeo: lo cubre el validador de plantillas', g[4])
        self.assertIn('Nunca una traza', g[5])
        self.assertIn('Vale también para la compuerta, el aplicador de parches y `diagnostico.py`', g[5])
        self.assertTrue(g[12].startswith('Un parche solo se aplica sobre una copia reconocida, o reparada con '
                                         'confirmación'))
        for parte in ('Nunca escribe en `salida/` ni en `entrada/` ni en la configuración del cliente',
                      'Deja el estado previo para revertir', 'Ningún estado intermedio ejecuta código mezclado'):
            self.assertIn(parte, g[12])


if __name__ == '__main__':
    unittest.main()
