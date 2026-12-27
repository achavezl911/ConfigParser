# -*- coding: utf-8 -*-
"""Informe HTML imprimible"""

import base64
import collections
import html
import html.parser
import re

from ..constantes import (CHECKS, CONFIDENTIAL, IP_PSEUDONYMIZED, IP_REAL, REPORT_SUBTITLE, REPORT_TITLE, SEVERITIES,
                          SEVERITY_LABEL, SHEET_COVERAGE, SHEET_MISSING, __version__)
from ..fuentes import PARTE
from ..politicas.acp import ACP_EVALUATED_PREFIX
from ..esquema import TABLE_COLUMNS
from ..util import _cell, fs_path, safe_name
from ..comandos_faltantes import export_rows, missing_command_rows, sin_lista_rows
from ..inventario_ip import inventario_linea
from ..resguardo import errores
from .exportador import external_rows
from .reportes import INTERNAL_COLUMNS, INTERNAL_ERRORS, ip_aviso


# =============================================================================
# v1.2.0: INFORME HTML IMPRIMIBLE (sección 5.2). Un solo archivo, sin recursos externos ni JavaScript.
# =============================================================================

HTML_CSS = """
:root{--text:#2B2F33;--muted:#4D5359;--accent:#E8672A;--accent-dark:#C8501A;--card:#F3F4F5;--line:#D9DCDF;
--line2:#E6E8EA;--white:#FFFFFF}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--white);color:var(--text);font:10.5pt/1.45 "IBM Plex Sans","Segoe UI",Arial,sans-serif}
main{max-width:8.5in;margin:0 auto;padding:0.4in 0.5in}
code,.mono{font-family:"IBM Plex Mono",Consolas,monospace;font-size:9pt}
h1,h2,h3,h4{break-after:avoid;page-break-after:avoid;color:var(--text);line-height:1.2}
h1{font-size:24pt;margin:0 0 6pt}
h2{font-size:15pt;margin:26pt 0 10pt;padding-bottom:4pt;border-bottom:3px solid var(--accent)}
h2 .num{color:var(--accent-dark);margin-right:8pt}
h3{font-size:12pt;margin:16pt 0 6pt;color:var(--muted)}
p{margin:4pt 0 8pt}
a{color:var(--accent-dark);text-decoration:none}
table{width:100%;border-collapse:collapse;margin:6pt 0 12pt;font-size:9pt}
thead{display:table-header-group}
th{background:var(--muted);color:var(--white);text-align:left;font-weight:600;padding:4pt 6pt;border:1px solid var(--line)}
td{padding:3pt 6pt;border:1px solid var(--line);vertical-align:top;word-break:break-word}
tbody tr:nth-child(even) td{background:var(--card)}
tr,.card{break-inside:avoid;page-break-inside:avoid}
.cover{min-height:8.4in;display:flex;flex-direction:column;justify-content:center;border-left:8px solid var(--accent);
padding-left:24pt;break-after:page;page-break-after:always}
.cover .sub{font-size:13pt;color:var(--muted)}
.cover .meta{margin-top:28pt;color:var(--muted)}
.cover img{max-height:70px;max-width:240px;margin-bottom:24pt}
.notice{margin-top:18pt;padding:8pt 10pt;border:2px solid var(--accent-dark);background:#FDF0E9}
.notice.ip-pseudo{border-color:var(--muted);background:var(--card)}
.toc ol{padding-left:18pt}.toc li{margin:2pt 0}
.kpis{display:flex;flex-wrap:wrap;gap:8pt;margin:8pt 0}
.kpi{flex:1 1 110px;background:var(--card);border:1px solid var(--line2);border-top:4px solid var(--accent);padding:8pt}
.kpi b{display:block;font-size:18pt}
.card{background:var(--card);border:1px solid var(--line2);border-left:5px solid var(--line);padding:5pt 9pt;margin:0 0 6pt}
.card h4{margin:0 0 2pt;font-size:10pt}
.card p{margin:2pt 0}
.card .meta{color:var(--muted);font-size:8.5pt}
.card .ev{font-size:8pt;color:var(--muted);word-break:break-word;overflow-wrap:anywhere}
.fid{white-space:nowrap;color:var(--muted);font-weight:400}
table.kv2 td:nth-child(odd){width:18%;color:var(--muted);font-weight:600}
div.compact,div.compact table,div.compact p,div.compact li{font-size:8.5pt}
.card dl{display:grid;grid-template-columns:120px 1fr;gap:2pt 8pt;margin:4pt 0 0}
.card dt{color:var(--muted);font-weight:600}.card dd{margin:0}
.sev{display:inline-block;padding:1pt 6pt;border-radius:3px;font-size:8.5pt;font-weight:600}
.sev-critical{background:#8F2C0B;color:#fff}.sev-high{background:var(--accent-dark);color:#fff}
.sev-medium{background:#F6D2BF;color:var(--text)}.sev-low{background:var(--card);color:var(--text);border:1px solid var(--line)}
.sev-informational{background:#fff;color:var(--muted);border:1px solid var(--line)}
.card.critical,.card.high{border-left-color:var(--accent-dark)}.card.medium{border-left-color:#F6D2BF}
.muted{color:var(--muted)}
table.kv td:first-child{width:32%;color:var(--muted);font-weight:600}
.card dd{word-break:break-word;overflow-wrap:anywhere}
.chart{margin:6pt 0 14pt}
table.frame{width:100%;border-collapse:collapse;margin:0;font-size:inherit}
table.frame>thead>tr>td,table.frame>tfoot>tr>td,table.frame>tbody>tr>td{border:0;padding:0;background:none}
table.frame>tbody>tr{break-inside:auto;page-break-inside:auto}
table.frame>tfoot{display:table-footer-group}
.runhead,.runfoot{display:none;font-size:8pt;color:var(--muted)}
.runhead{border-bottom:1px solid var(--line2);padding:0 0 3pt;margin-bottom:8pt}
.runfoot{border-top:1px solid var(--line2);padding:3pt 0 0;margin-top:8pt}
table.kv,table.short{break-inside:avoid;page-break-inside:avoid}
.device h3,.device h4{break-after:avoid;page-break-after:avoid}
table.findings td:first-child,table.findings th:first-child{white-space:nowrap;min-width:5.2em}
table.findings th,table.findings td:nth-child(2),table.findings td:nth-child(3){white-space:nowrap}
table.compact th{white-space:nowrap}
table.compact{font-size:8pt}
@page{size:letter;margin:0.8in}
@media print{
 main{max-width:none;padding:0}
 .runhead,.runfoot{display:block}
}
"""

GLOSSARY = [
    ('ACL', 'Access control list.'), ('ABR / ASBR', 'Area border router / autonomous system boundary router (OSPF).'),
    ('CARP / pfsync', 'pfSense high availability: virtual addresses and state synchronization.'),
    ('Domain', 'IT, OT, OT-DMZ, MGMT, EXTERNAL or THIRD-PARTY; UNKNOWN if it could not be resolved.'),
    ('INFERRED', 'Data deduced by heuristics (interface, file or label name), not by a map.'),
    ('LSDB', 'OSPF link-state database.'), ('NAT', 'Address translation.'),
    ('Occurrence', 'Each object that triggers a check; a finding groups those of one device.'),
    ('REDACTED', 'Secret value removed from the package; it is never written.'),
    ('SA', 'IPsec security association.'), ('validated=no', 'Parser not yet validated with real device output.'),
]
# 1.4.0: solo se agregan si la corrida evaluó alguna política del PDF de la ACP
ACP_GLOSSARY = [
    ('acp-<policy>', 'Virtual device (platform cisco_fmc_acp) with the rules of one policy of the FMC "Access '
                     'Control Policy Report" PDF; its targets are the Device Targets of the PDF.'),
    ('file.pdf:p.N', 'Reference to a rule or object of the ACP PDF: N is the PDF page (in captures the reference '
                     'is file:line).'),
    ('(disable)', 'Mark that administrators put in the name of a disabled rule. The PDF does not say whether the '
                  'rule is enabled: its findings are reported with informational severity.'),
]


def _h(v):
    return html.escape(_cell(v) if not isinstance(v, str) else v, quote=True)


def _html_table(columns, rows, headers=None, limit=None, cls=''):
    hdr = headers or columns
    out = ['<table%s><thead><tr>%s</tr></thead><tbody>' % (' class="%s"' % cls if cls else '',
                                                           ''.join('<th>%s</th>' % _h(h) for h in hdr))]
    shown = rows if limit is None else rows[:limit]
    for r in shown:
        out.append('<tr>%s</tr>' % ''.join('<td>%s</td>' % _h(r.get(c, '')) for c in columns))
    out.append('</tbody></table>')
    if limit is not None and len(rows) > limit:
        out.append('<p class="muted">Showing %d of %d rows; the full detail is in the Excel workbook and in '
                   'tables/.</p>' % (limit, len(rows)))
    return ''.join(out)


def _svg_bars(items, color_for=None, width=640, bar_h=18, label_w=150):
    """Gráfica de barras horizontales en SVG en línea: [(etiqueta, valor)]."""
    items = [(str(a), int(b)) for a, b in items]
    vmax = max([b for _a, b in items] + [1])
    h = len(items) * (bar_h + 6) + 6
    out = ['<svg class="chart" width="%d" height="%d" viewBox="0 0 %d %d" '
           'role="img">' % (width, h, width, h)]
    for i, (label, v) in enumerate(items):
        y = 6 + i * (bar_h + 6)
        w = int((width - label_w - 60) * v / float(vmax)) if v else 0
        fill = (color_for or (lambda x: '#E8672A'))(label)
        out.append('<text x="%d" y="%d" font-size="11" text-anchor="end" fill="#2B2F33">%s</text>'
                   % (label_w - 8, y + bar_h - 5, html.escape(label)))
        out.append('<rect x="%d" y="%d" width="%d" height="%d" fill="%s"/>' % (label_w, y, max(w, 1), bar_h, fill))
        out.append('<text x="%d" y="%d" font-size="11" fill="#4D5359">%d</text>' % (label_w + w + 6, y + bar_h - 5, v))
    out.append('</svg>')
    return ''.join(out)


SEV_COLOR = {'Critical': '#8F2C0B', 'High': '#C8501A', 'Medium': '#F0A57E', 'Low': '#B9BEC3', 'Informational': '#D9DCDF'}


def _md_to_html(md):
    """Markdown simple del LÉAME (títulos, listas, tablas y párrafos) a HTML."""
    out = []
    lines = md.split('\n')
    i = 0
    in_list = False
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('|') and i + 1 < len(lines) and re.match(r'^\|[-| ]+\|$', lines[i + 1]):
            hdr = [c.strip() for c in ln.strip('|').split('|')]
            rows = []
            i += 2
            while i < len(lines) and lines[i].startswith('|'):
                rows.append([c.strip().replace('\\|', '|') for c in lines[i].strip('|').split('|')])
                i += 1
            out.append('<table class="compact"><thead><tr>%s</tr></thead><tbody>%s</tbody></table>' % (
                ''.join('<th>%s</th>' % html.escape(h) for h in hdr),
                ''.join('<tr>%s</tr>' % ''.join('<td>%s</td>' % html.escape(c) for c in r) for r in rows)))
            continue
        if re.match(r'^\s*[-*] ', ln) or re.match(r'^\d+\. ', ln):
            if not in_list:
                out.append('<ul>')
                in_list = True
            txt = re.sub(r'^\s*(?:[-*]|\d+\.) (\[ \] )?', '', ln)
            out.append('<li>%s%s</li>' % ('&#9744; ' if '[ ]' in ln[:8] else '', html.escape(txt)))
            i += 1
            continue
        if in_list:
            out.append('</ul>')
            in_list = False
        m = re.match(r'^(#{1,4}) (.*)$', ln)
        if m:
            lvl = min(len(m.group(1)) + 2, 4)
            out.append('<h%d>%s</h%d>' % (lvl, html.escape(m.group(2)), lvl))
        elif ln.strip():
            out.append('<p>%s</p>' % html.escape(ln))
        i += 1
    if in_list:
        out.append('</ul>')
    return '\n'.join(out)


def build_html_report(run, tables, devices, leeme):
    """report.html: portada, control del documento, índice, resumen, hallazgos, equipos, cobertura y anexos."""
    opts = run.opts
    title = REPORT_TITLE
    short = 'netcap_parser %s' % __version__
    sev = collections.Counter(f['severity'] for f in tables['findings'])
    logo = ''
    if opts.logo:
        try:
            with open(fs_path(opts.logo), 'rb') as fh:
                data = fh.read(2 * 1024 * 1024)
            if data[:8] == b'\x89PNG\r\n\x1a\n':
                logo = '<img alt="logo" src="data:image/png;base64,%s"/>' % base64.b64encode(data).decode('ascii')
            else:
                run.warn('--logo is not a PNG (invalid signature): the report has no logo')
        except OSError:
            run.warn('--logo could not be read: the report has no logo')
            logo = ''
    sections = []
    n = [0]

    def sec(anchor, name, body, cls=''):
        n[0] += 1
        sections.append((anchor, '%d. %s' % (n[0], name)))
        return '<section id="%s"%s><h2><span class="num">%d</span>%s</h2>%s</section>' % (
            anchor, ' class="%s"' % cls if cls else '', n[0], html.escape(name), body)

    body = []
    # Control del documento
    inputs = ', '.join(f['file'] for f in tables['files'][:12]) + (' and %d more' % (len(tables['files']) - 12)
                                                                   if len(tables['files']) > 12 else '')
    ctrl = _html_table(['k', 'v'], [
        {'k': 'Title', 'v': title}, {'k': 'Tool version', 'v': __version__},
        {'k': 'Run date (UTC)', 'v': run.started_iso}, {'k': 'Generated by', 'v': 'netcap_parser'},
        {'k': 'Organization', 'v': opts.org_label or '(not set)'},
        {'k': 'Project', 'v': opts.project_label or '(not set)'},
        {'k': 'Scope', 'v': 'devices: %d, input files: %d' % (len(tables['devices']), len(tables['files']))},
        {'k': 'Inputs', 'v': inputs},
        {'k': 'IP addresses', 'v': IP_PSEUDONYMIZED if opts.pseudonymize else IP_REAL},
        {'k': 'Secret check', 'v': '%s (%s values checked)' % (run.secret_scan.get('result', ''),
                                                               run.secret_scan.get('values_checked', 0))},
    ], ['Field', 'Value'], cls='kv')
    body.append(sec('control', 'Document control', ctrl))
    # Resumen ejecutivo
    kpis = '<div class="kpis">' + ''.join('<div class="kpi"><b>%d</b>%s</div>' % (v, html.escape(k)) for k, v in (
        ('Devices', len(tables['devices'])), ('Findings', len(tables['findings'])),
        ('Occurrences', len(tables['finding_items'])),
        ('High or critical', sev.get('high', 0) + sev.get('critical', 0)),
        ('Commands parsed', sum(1 for c in tables['commands'] if c['status'] == 'parsed')))) + '</div>'
    by_dev = collections.Counter(f['device_id'] for f in tables['findings'])
    chart_sev = _svg_bars([(SEVERITY_LABEL[s], sev.get(s, 0)) for s in SEVERITIES], lambda l: SEV_COLOR.get(l, '#E8672A'))
    chart_dev = _svg_bars(sorted(by_dev.items(), key=lambda x: (-x[1], x[0]))[:15])
    kpis += '<p>%s.</p>' % _h(inventario_linea(tables))
    body.append(sec('summary', 'Executive summary', kpis + '<h3>Findings by severity</h3>' + chart_sev +
                    '<h3>Findings by device</h3>' + chart_dev))
    if errores(run):   # 1.8.0 (C-18)
        body.append(sec('internal-errors', 'Internal errors', '<p>%s</p>' % _h(INTERNAL_ERRORS) + _html_table(
            INTERNAL_COLUMNS[0], errores(run), INTERNAL_COLUMNS[1])))
    # Hallazgos en tarjetas
    def anchor(did):   # 1.8.0 (D-151): el nombre único del equipo; uno que no se capturó no tiene
        return _h(getattr(run, 'file_names', {}).get(did) or safe_name(did))
    cards = []
    for s in SEVERITIES:
        rows = [f for f in tables['findings'] if f['severity'] == s]
        if not rows:
            continue
        cards.append('<h3>%s (%d)</h3>' % (SEVERITY_LABEL[s], len(rows)))
        for f in rows:
            refs = [x for x in (f['evidence_ref'] or '').split(';') if x and x != '...']
            ev = '; '.join(refs[:3]) + (' and %d more (see the occurrences table)' % (len(refs) - 3) if len(refs) > 3 else '')
            cards.append('<div class="card %s" id="%s"><h4><span class="sev sev-%s">%s</span> <span class="fid">%s'
                         '</span> %s · %s</h4><p class="meta">Device <a href="#dev-%s">%s</a> · occurrences: %s · '
                         'confidence: %s · recommendation: %s</p><p>%s</p><p class="ev mono">Evidence: %s</p></div>'
                         % (s, _h(f['finding_id']), s, SEVERITY_LABEL[s], _h(f['finding_id']), _h(f['check']),
                            _h(CHECKS[f['check']][0]), anchor(f['device_id']), _h(f['device_id']),
                            _h(f['occurrences']), _h(f['confidence']), _h(f['recommendation_category']),
                            _h(f['description']), _h(ev)))
    body.append(sec('findings', 'Findings', ''.join(cards) or '<p>No findings.</p>'))
    # Por equipo
    dev_html = []
    for d in tables['devices']:
        did = d['device_id']
        pairs = [(k, d.get(c, '')) for k, c in (
            ('Platform', 'platform'), ('Platform source', 'platform_source'), ('Model', 'model'),
            ('Version', 'sw_version'), ('Serials', 'serials'), ('High availability', 'ha_mode'),
            ('Management IP', 'management_ip'), ('Complete configuration', 'config_complete'),
            ('Files', 'source_files'), ('Lifecycle', 'lifecycle'), ('Clock (offset s)', 'clock_offset_s'))
            if d.get(c, '') not in ('', None)]
        half = (len(pairs) + 1) // 2
        info_rows = [{'k1': pairs[i][0], 'v1': pairs[i][1], 'k2': pairs[i + half][0] if i + half < len(pairs) else '',
                      'v2': pairs[i + half][1] if i + half < len(pairs) else ''} for i in range(half)]
        info = _html_table(['k1', 'v1', 'k2', 'v2'], info_rows, ['Item', 'Value', 'Item', 'Value'], cls='kv2 short')
        fnd = [f for f in tables['findings'] if f['device_id'] == did]
        cmd = collections.Counter(c['status'] for c in tables['commands'] if c['device_id'] == did)
        dev_html.append('<section class="device" id="dev-%s"><h3>%s</h3>%s<h4>Findings (%d)</h4>%s<p class="muted">'
                        'Commands: %s</p></section>' % (anchor(did), _h(did), info, len(fnd),
                                                        _html_table(['finding_id', 'check', 'severity', 'description'],
                                                                    fnd, ['ID', 'Check', 'Severity',
                                                                          'Description'], cls='findings')
                                                        if fnd else '<p>No findings.</p>',
                                                        _h(', '.join('%s=%d' % (k, cmd[k]) for k in sorted(cmd)))))
    body.append(sec('devices', 'Devices', ''.join(dev_html)))
    # Cobertura
    st = collections.Counter(c['status'] for c in tables['commands'])
    cov = '<p>Commands by status: %s.</p>' % _h(', '.join('%s=%d' % (k, st[k]) for k in sorted(st)))
    # C-22: resumen por verificación; el detalle por equipo está en la hoja Cobertura del libro Excel
    summ = collections.OrderedDict()
    for c in tables['checks_coverage']:
        e = summ.setdefault(c['check'], {'yes': 0, 'part': 0, 'no': 0})
        e['yes' if c['evaluated'] == 'yes' else 'part' if c['reason'].startswith(PARTE) else 'no'] += 1
    fcount = collections.Counter(f['check'] for f in tables['finding_items'])
    srows = [{'check': k, 'titulo': CHECKS[k][0] if k in CHECKS else '', 'estado': 'evaluated' if v['yes'] else
              'partly evaluated' if v['part'] else 'not evaluated', 'ev': v['yes'], 'part': v['part'],
              'noev': v['no'], 'occ': fcount.get(k, 0)} for k, v in summ.items()]
    cov += _html_table(['check', 'titulo', 'estado', 'ev', 'part', 'noev', 'occ'], srows,
                       ['Check', 'Condition', 'Status', 'Devices evaluated', 'Devices partly evaluated', 'Devices not evaluated',
                        'Occurrences'], cls='compact')
    cov += ('<p class="muted">The detail per device and the reason for each check not evaluated (%d rows) are in '
            'the %s sheet of the Excel workbook (checks_coverage.csv).</p>'
            % (len(tables['checks_coverage']), SHEET_COVERAGE))
    body.append(sec('coverage', 'Coverage', cov))
    if tables.get('changes'):
        body.append(sec('changes', 'Changes since the previous run', _html_table(
            TABLE_COLUMNS['changes'], tables['changes'], limit=500)))
    # Anexos
    ann = '<h3>Inputs</h3>' + _html_table(['file', 'sha256', 'size_bytes', 'status'], tables['files'],
                                          ['File', 'SHA-256', 'Bytes', 'Status'])
    for kind, items in external_rows(run).items():
        ann += '<h3>%s reports</h3>' % _h(kind.upper()) + _html_table(
            ['c%d' % i for i in range(len(items[0]))],
            [dict(('c%d' % i, v) for i, (_k, v) in enumerate(p)) for p in items], [k for k, _v in items[0]])
    red = collections.Counter((r['type'], r['classification']) for r in tables['redactions'])
    ann += '<h3>Redactions (without values)</h3>' + _html_table(
        ['type', 'classification', 'n'], [{'type': k[0], 'classification': k[1], 'n': v} for k, v in sorted(red.items())],
        ['Type', 'Classification', 'Count'])
    miss, otras = missing_command_rows(run, devices, tables), sin_lista_rows(devices)
    by_dev = collections.OrderedDict()
    for r in miss:
        by_dev.setdefault(r['device_id'], []).append(r['command'] + (' (%s)' % r['condition'] if r['condition']
                                                                     else ''))
    mrows = [{'d': k, 'n': len(v), 'c': ' · '.join(v)} for k, v in by_dev.items()]
    ann += '<h3>Missing commands (read-only)</h3>' + (_html_table(
        ['d', 'n', 'c'], mrows, ['Device', 'Count', 'Commands (the reason for each one is in missing_commands.txt '
                                 'and in the %s sheet)' % SHEET_MISSING], cls='compact') if miss else '<p>None%s.</p>' % (
        ' for the brands with a command list' if otras else ''))
    if otras:
        ann += '<h3>Devices without a command list</h3>' + _html_table(['device_id', 'platform', 'reason'], otras,
                                                                        ['Device', 'Platform', 'What to do'])
    exports = export_rows(devices)
    if exports:
        ann += '<h3>Missing configuration exports</h3>' + _html_table(['device_id', 'platform', 'command'], exports,
                                                                       ['Device', 'Platform', 'What is missing'])
    ann += '<h3>Glossary</h3>' + _html_table(['k', 'v'], [{'k': a, 'v': b} for a, b in GLOSSARY + (
        ACP_GLOSSARY if any(x[2].startswith(ACP_EVALUATED_PREFIX) for x in run.acp_status) else [])], ['Term', 'Meaning'])
    ann += '<h3>Review guide (00_README_REVIEW.md)</h3><div class="compact">' + _md_to_html(leeme) + '</div>'
    body.append(sec('annexes', 'Annexes', ann))
    toc = '<nav class="toc"><h2>Contents</h2><ol>%s</ol></nav>' % ''.join(
        '<li><a href="#%s">%s</a></li>' % (a, html.escape(t.split('. ', 1)[1])) for a, t in sections)
    aviso_t, aviso_x = ip_aviso(opts)
    aviso = '<div class="notice %s" id="notice-ip"><b>%s.</b> %s</div>' % (
        'ip-pseudo' if opts.pseudonymize else 'ip-real', html.escape(aviso_t), html.escape(aviso_x))
    cover = ('<div class="cover">%s<h1>%s</h1><div class="sub">%s</div>%s<div class="meta">%s<br/>Date (UTC): %s<br/>'
             'Generated by %s<br/>%s</div></div>'
             % (logo, html.escape(title), html.escape(opts.project_label or REPORT_SUBTITLE),
                aviso, html.escape(opts.org_label or ''), html.escape(run.started_iso), html.escape(short),
                html.escape(CONFIDENTIAL)))
    foot = CONFIDENTIAL + (' · ' + opts.org_label if opts.org_label else '')
    # C-19: encabezado y pie en thead/tfoot de una tabla marco: Chrome los repite en cada página sin solaparlos
    return ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" '
            'content="width=device-width, initial-scale=1"/><title>%s</title><style>%s</style></head><body>'
            '<table class="frame"><thead><tr><td><div class="runhead">%s · %s</div></td></tr></thead>'
            '<tfoot><tr><td><div class="runfoot">%s</div></td></tr></tfoot>'
            '<tbody><tr><td><main>%s%s%s</main></td></tr></tbody></table></body></html>\n'
            % (html.escape(title), HTML_CSS, html.escape(title), html.escape(short), html.escape(foot), cover, toc,
               ''.join(body)))


class _HtmlCheck(html.parser.HTMLParser):
    """Valida anidación de etiquetas y ausencia de URL externas en atributos y CSS."""
    VOID = set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source',
                'track', 'wbr', 'rect', 'path', 'circle', 'line'])

    def __init__(self):
        html.parser.HTMLParser.__init__(self, convert_charrefs=True)
        self.stack = []
        self.errors = []

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ('src', 'href', 'xlink:href', 'action') and v and re.match(r'^(?:https?:)?//', v):
                self.errors.append('external URL in %s/%s' % (tag, k))
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        for k, v in attrs:
            if k in ('src', 'href') and v and re.match(r'^(?:https?:)?//', v):
                self.errors.append('external URL in %s/%s' % (tag, k))

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append('closing </%s> out of order (open: %s)' % (tag, self.stack[-1] if self.stack
                                                                               else '-'))
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()

    def handle_data(self, data):
        if re.search(r'url\(\s*["\']?(?:https?:)?//', data):
            self.errors.append('external url() in CSS')


def validate_html(text):
    chk = _HtmlCheck()
    chk.feed(text)
    chk.close()
    errs = list(chk.errors)
    if chk.stack:
        errs.append('unclosed tags: %s' % ', '.join(chk.stack))
    return errs
