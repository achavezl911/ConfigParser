# -*- coding: utf-8 -*-
"""Pruebas de ConfigParser. W-16 (1.6.1): los procesos hijo que lanzan las pruebas heredan PYTHONDONTWRITEBYTECODE=1,
así que no dejan __pycache__ en el árbol (con -I lo ignoran: esos ya llevan -B o sys.dont_write_bytecode)."""

import os

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
