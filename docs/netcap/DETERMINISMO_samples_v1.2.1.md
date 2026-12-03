# Determinismo: corrida de samples

Dos corridas de `netcap_parser.py` 1.2.1 sobre la misma entrada, con la misma línea de comandos y en momentos distintos. El libro Excel se compara como `netcap_<fecha>.xlsx` porque su nombre lleva la fecha y hora de la corrida.

- Salidas: 94
- Idénticas byte a byte: 87
- Distintas: 7

## Salidas que difieren y qué cambia

### `export.zip`

```
  miembro export/00_LEEME_REVISION.md:
    - | netcap_20261202-235105.xlsx |  | libro Excel con todas las tablas |
    + | netcap_20261202-235109.xlsx |  | libro Excel con todas las tablas |
  miembro export/manifest.json:
    - "sha256": "5c5f400558ebb222709617160936ffc74dcd63fd8fbdf030d80190fdb0c42671",
    + "sha256": "74cba7edf368d14898a43c39929ff68bda3f881aa2a563a0a31f5aa5c6c4ce62",
    - "path": "netcap_20261202-235105.xlsx",
    - "sha256": "8a616bc027a7f964af262ae9fce9479d077d97ab5081285c052537bdbd3dc657",
    + "path": "netcap_20261202-235109.xlsx",
    + "sha256": "992644cec551c26c70838699e4dec74829b203c72a65774650264b804bec8ce7",
    - "sha256": "1283260807cce6c91b788421e9f07c3f71c37b57eff1811e3828eb568a3db8d9",
    + "sha256": "9a5d0124a3eecb13c5e03bf207922b58614e3ced3a3eec58b7e26f8ece3ae8e9",
  miembro export/netcap_<fecha>.xlsx (libro anidado; mismas diferencias que el .xlsx)
  miembro export/reporte.html:
    - </style></head><body><table class="frame"><thead><tr><td><div class="runhead">Análisis de configuración y estado de red · netcap_parser 1.2.1</div></td></tr></t
    + </style></head><body><table class="frame"><thead><tr><td><div class="runhead">Análisis de configuración y estado de red · netcap_parser 1.2.1</div></td></tr></t
    - <table class="compact"><thead><tr><th>Archivo</th><th>Registros</th><th>Qué contiene</th></tr></thead><tbody><tr><td>00_LEEME_REVISION.md</td><td></td><td>guía 
    + <table class="compact"><thead><tr><th>Archivo</th><th>Registros</th><th>Qué contiene</th></tr></thead><tbody><tr><td>00_LEEME_REVISION.md</td><td></td><td>guía 
  miembro export/tables/devices.csv:
    - lab-asa-01,lab-asa-01,cisco_asa,FPR-3105,9.20(2)10,,FLM2750ABCD;FLM2750ABCE,339 days 4 hours,2026-11-16 17:45:38 UTC by enable_15,,failover On,10.70.50.60/24,,s
    - lab-core-01,LAB-CORE-01,cisco_iosxe,C9300-48P,17.15.3,,FOC2401X0AA;FOC2401X0AB,"26 weeks, 2 days, 4 hours, 11 minutes",2026-11-25 17:42:42 EST by netadmin,Reloa
    + lab-asa-01,lab-asa-01,cisco_asa,FPR-3105,9.20(2)10,,FLM2750ABCD;FLM2750ABCE,339 days 4 hours,2026-11-16 17:45:38 UTC by enable_15,,failover On,10.70.50.60/24,,s
    + lab-core-01,LAB-CORE-01,cisco_iosxe,C9300-48P,17.15.3,,FOC2401X0AA;FOC2401X0AB,"26 weeks, 2 days, 4 hours, 11 minutes",2026-11-25 17:42:42 EST by netadmin,Reloa
    - lab-pf-01,lab-pf-01.lab.local,pfsense,,2.4.5-RELEASE,,,,,,,,,no,07_pfsense_lab-pf-01.txt,prompt,contenido,si,Mon Nov 30 09:40:12 EST 2026,-205853,
    + lab-pf-01,lab-pf-01.lab.local,pfsense,,2.4.5-RELEASE,,,,,,,,,no,07_pfsense_lab-pf-01.txt,prompt,contenido,si,Mon Nov 30 09:40:12 EST 2026,-205857,
    - lab-wan-r1,lab-wan-r1,edgeos,EdgeRouter Pro 8-Port,v2.0.8-hotfix.1,,7483C2AA0001,"210 days, 3:01",,,,,,si,04_edgeos_lab-wan-r1.txt,prompt,contenido,si,Mon Nov 3
    + lab-wan-r1,lab-wan-r1,edgeos,EdgeRouter Pro 8-Port,v2.0.8-hotfix.1,,7483C2AA0001,"210 days, 3:01",,,,,,si,04_edgeos_lab-wan-r1.txt,prompt,contenido,si,Mon Nov 3
```

### `export.zip.sha256`

```
  - f02f74ae61def91518e3f35f9c299e1de9ac3868e1b1464bfbfdf9422a20e23f  export.zip
  + 70db1b5ddebbf097cfc8f2d00f4a1d24993bc87924c7c3f3d28c177431cd58ac  export.zip
```

### `export/00_LEEME_REVISION.md`

```
  - | netcap_20261202-235105.xlsx |  | libro Excel con todas las tablas |
  + | netcap_20261202-235109.xlsx |  | libro Excel con todas las tablas |
```

### `export/manifest.json`

```
  - "sha256": "5c5f400558ebb222709617160936ffc74dcd63fd8fbdf030d80190fdb0c42671",
  + "sha256": "74cba7edf368d14898a43c39929ff68bda3f881aa2a563a0a31f5aa5c6c4ce62",
  - "path": "netcap_20261202-235105.xlsx",
  - "sha256": "8a616bc027a7f964af262ae9fce9479d077d97ab5081285c052537bdbd3dc657",
  + "path": "netcap_20261202-235109.xlsx",
  + "sha256": "992644cec551c26c70838699e4dec74829b203c72a65774650264b804bec8ce7",
  - "sha256": "1283260807cce6c91b788421e9f07c3f71c37b57eff1811e3828eb568a3db8d9",
  + "sha256": "9a5d0124a3eecb13c5e03bf207922b58614e3ced3a3eec58b7e26f8ece3ae8e9",
  - "sha256": "46b63c3b0e7ada6c07ab2835af009be151f993cafa143d36d3f3e0b99076ef4d",
  + "sha256": "8d577417273a047dbd500e58b63af3ff4aec8a640a994e3d0417d66f96207b06",
  - "run_utc": "2026-12-02T23:51:05Z",
  + "run_utc": "2026-12-02T23:51:09Z",
```

### `export/netcap_<fecha>.xlsx`

```
  miembro docProps/core.xml:
    '5' -> '9' (contexto: 'eated xsi:type="dcterms:W3CDTF">2026-12-02T23:51:0')
    '5' -> '9' (contexto: 'ified xsi:type="dcterms:W3CDTF">2026-12-02T23:51:0')
  miembro xl/worksheets/sheet1.xml:
    '5' -> '9' (contexto: 'tr"><is><t xml:space="preserve">2026-12-02T23:51:0')
  miembro xl/worksheets/sheet5.xml:
    - <row r="3"><c r="A3" s="11" t="inlineStr"><is><t xml:space="preserve">lab-asa-01</t></is></c><c r="B3" s="3" t="inlineStr"><is><t xml:space="preserve">lab-asa-0
    - <row r="4"><c r="A4" s="10" t="inlineStr"><is><t xml:space="preserve">lab-core-01</t></is></c><c r="B4" s="2" t="inlineStr"><is><t xml:space="preserve">LAB-CORE
    + <row r="3"><c r="A3" s="11" t="inlineStr"><is><t xml:space="preserve">lab-asa-01</t></is></c><c r="B3" s="3" t="inlineStr"><is><t xml:space="preserve">lab-asa-0
    + <row r="4"><c r="A4" s="10" t="inlineStr"><is><t xml:space="preserve">lab-core-01</t></is></c><c r="B4" s="2" t="inlineStr"><is><t xml:space="preserve">LAB-CORE
    - <row r="11"><c r="A11" s="11" t="inlineStr"><is><t xml:space="preserve">lab-pf-01</t></is></c><c r="B11" s="3" t="inlineStr"><is><t xml:space="preserve">lab-pf-
    + <row r="11"><c r="A11" s="11" t="inlineStr"><is><t xml:space="preserve">lab-pf-01</t></is></c><c r="B11" s="3" t="inlineStr"><is><t xml:space="preserve">lab-pf-
    - <row r="16"><c r="A16" s="10" t="inlineStr"><is><t xml:space="preserve">lab-wan-r1</t></is></c><c r="B16" s="2" t="inlineStr"><is><t xml:space="preserve">lab-wa
    + <row r="16"><c r="A16" s="10" t="inlineStr"><is><t xml:space="preserve">lab-wan-r1</t></is></c><c r="B16" s="2" t="inlineStr"><is><t xml:space="preserve">lab-wa
```

### `export/reporte.html`

```
  '5' -> '9' (contexto: ' class="meta"><br/>Fecha (UTC): 2026-12-02T23:51:0')
  '5' -> '9' (contexto: 'cha de la corrida (UTC)</td><td>2026-12-02T23:51:0')
  '5' -> '9' (contexto: 'M2750ABCE</td><td>Reloj (desfase s)</td><td>-10757')
  '4' -> '8' (contexto: 'C2401X0AB</td><td>Reloj (desfase s)</td><td>-20794')
  '3' -> '7' (contexto: '5-RELEASE</td><td>Reloj (desfase s)</td><td>-20585')
  '1' -> '5' (contexto: '-hotfix.1</td><td>Reloj (desfase s)</td><td>-20702')
  '5' -> '9' (contexto: 'autochequeo</td></tr><tr><td>netcap_20261202-23510')
```

### `export/tables/devices.csv`

```
  fila lab-asa-01, columna clock_offset_s: -107575 -> -107579
  fila lab-core-01, columna clock_offset_s: -207944 -> -207948
  fila lab-pf-01, columna clock_offset_s: -205853 -> -205857
  fila lab-wan-r1, columna clock_offset_s: -207021 -> -207025
```

## SHA-256 de cada salida en ambas corridas

| Salida | Corrida A | Corrida B | Igual |
|---|---|---|---|
| `export.zip` | `f02f74ae61def91518e3f35f9c299e1de9ac3868e1b1464bfbfdf9422a20e23f` | `70db1b5ddebbf097cfc8f2d00f4a1d24993bc87924c7c3f3d28c177431cd58ac` | **no** |
| `export.zip.sha256` | `059d942b273fb1c61dd340b261f70333e5baaab4246a938140572acc6be411f8` | `f87cc9c112cdc87cdbd1da1eae283788127e36cb5a1dea416cb1ec77206783ae` | **no** |
| `export/00_LEEME_REVISION.md` | `5c5f400558ebb222709617160936ffc74dcd63fd8fbdf030d80190fdb0c42671` | `74cba7edf368d14898a43c39929ff68bda3f881aa2a563a0a31f5aa5c6c4ce62` | **no** |
| `export/comandos_faltantes.txt` | `ae8da1bccd91ced7ec564b09a5ca19778cac3e01f13eb4a7e0eda810e14cd656` | `ae8da1bccd91ced7ec564b09a5ca19778cac3e01f13eb4a7e0eda810e14cd656` | sí |
| `export/configs_sanitized/lab-asa-01.meta.json` | `61e382b8e39017c0f22c4380ac64a82573a4916de5bcf68a0d28509724a3c493` | `61e382b8e39017c0f22c4380ac64a82573a4916de5bcf68a0d28509724a3c493` | sí |
| `export/configs_sanitized/lab-asa-01.txt` | `641c85c1b2ad78d41797312c7500222d2f410e13172fe024228c20e308a94c3f` | `641c85c1b2ad78d41797312c7500222d2f410e13172fe024228c20e308a94c3f` | sí |
| `export/configs_sanitized/lab-core-01.meta.json` | `2fe4bb62a1c9208f7e6948e2f8fe5c8316af3ad5706fb1a846bc9f67734ed670` | `2fe4bb62a1c9208f7e6948e2f8fe5c8316af3ad5706fb1a846bc9f67734ed670` | sí |
| `export/configs_sanitized/lab-core-01.txt` | `d103076801952e71b68310fc2aab4e2b5e4afb00029103b9596e14c4c3d0fb01` | `d103076801952e71b68310fc2aab4e2b5e4afb00029103b9596e14c4c3d0fb01` | sí |
| `export/configs_sanitized/lab-er-22.meta.json` | `6d3e5dd61af9731cb11a3cc606eeb368acba57f45974cc10b336c2504ba452b8` | `6d3e5dd61af9731cb11a3cc606eeb368acba57f45974cc10b336c2504ba452b8` | sí |
| `export/configs_sanitized/lab-er-22.txt` | `3ddaf7ef1f702e49acbf802bc0dc60c72442a0270b9b742a8f05eb051fef197b` | `3ddaf7ef1f702e49acbf802bc0dc60c72442a0270b9b742a8f05eb051fef197b` | sí |
| `export/configs_sanitized/lab-ftd-01.meta.json` | `a6f989fc7d697a53085fa307697ccdfa128f0f3f4ff64559a41be1f39af3dbe1` | `a6f989fc7d697a53085fa307697ccdfa128f0f3f4ff64559a41be1f39af3dbe1` | sí |
| `export/configs_sanitized/lab-ftd-01.txt` | `53e6ea3f6ae2d15b47abf7c827dc2eae403a1873ec8e74bc2aad326d7f492abb` | `53e6ea3f6ae2d15b47abf7c827dc2eae403a1873ec8e74bc2aad326d7f492abb` | sí |
| `export/configs_sanitized/lab-fw-24.meta.json` | `7f4955e5c28191369506723f61fc4fe92da8da6bd3decb6dc2666105c1e6a8da` | `7f4955e5c28191369506723f61fc4fe92da8da6bd3decb6dc2666105c1e6a8da` | sí |
| `export/configs_sanitized/lab-fw-24.txt` | `fdaed29fbccbb28122e7ddcd0cf3af26945f828989684a2dfff7428a8d846740` | `fdaed29fbccbb28122e7ddcd0cf3af26945f828989684a2dfff7428a8d846740` | sí |
| `export/configs_sanitized/lab-pf-01.meta.json` | `75c8065e86ad91dea2ecfa84cad14593e46d99f733890e8b376baf1651fcb9bb` | `75c8065e86ad91dea2ecfa84cad14593e46d99f733890e8b376baf1651fcb9bb` | sí |
| `export/configs_sanitized/lab-pf-01.txt` | `48985a6a2cb69bacb19e2da568432953fc8f7ec7acea9c0e7e82925f3a7553fb` | `48985a6a2cb69bacb19e2da568432953fc8f7ec7acea9c0e7e82925f3a7553fb` | sí |
| `export/configs_sanitized/lab-sw-21.meta.json` | `6c9204347dd1c3c3f93a2249f1189e4d17052b7efdea6629f79bdf863ff9e9c5` | `6c9204347dd1c3c3f93a2249f1189e4d17052b7efdea6629f79bdf863ff9e9c5` | sí |
| `export/configs_sanitized/lab-sw-21.txt` | `34b4b4828b7a5bba47ff9e25c195ecff591a4e5677ad33482346231a8d7514b6` | `34b4b4828b7a5bba47ff9e25c195ecff591a4e5677ad33482346231a8d7514b6` | sí |
| `export/configs_sanitized/lab-wan-r1.meta.json` | `45c96165082e33db78f40eb52bbb6e4f1e8a337c26aa3b9a8d51c74a9b0f5f45` | `45c96165082e33db78f40eb52bbb6e4f1e8a337c26aa3b9a8d51c74a9b0f5f45` | sí |
| `export/configs_sanitized/lab-wan-r1.txt` | `19de228a5ae4dd701e719adc51986fbd3aadd19982ce2bd67d91d9f8043011fb` | `19de228a5ae4dd701e719adc51986fbd3aadd19982ce2bd67d91d9f8043011fb` | sí |
| `export/devices/lab-acc-01.md` | `304ab13b43b032bb318e2d0585b0a8042f6842e366e7cb14792e03264688b6c5` | `304ab13b43b032bb318e2d0585b0a8042f6842e366e7cb14792e03264688b6c5` | sí |
| `export/devices/lab-asa-01.md` | `7bee98e20868b38efc6083efd2b33f54b93a360952edb79ddc20fbe10831256d` | `7bee98e20868b38efc6083efd2b33f54b93a360952edb79ddc20fbe10831256d` | sí |
| `export/devices/lab-core-01.md` | `5ad0ba29e0f4d6d09aaa399b2e9ef6d7ebaa27793759fa5ee2bb92d1b0686b32` | `5ad0ba29e0f4d6d09aaa399b2e9ef6d7ebaa27793759fa5ee2bb92d1b0686b32` | sí |
| `export/devices/lab-er-22.md` | `dd6168a1f6c1d4e28443e07449a4f6862b0678ebeb846a35bd7ba80b349991da` | `dd6168a1f6c1d4e28443e07449a4f6862b0678ebeb846a35bd7ba80b349991da` | sí |
| `export/devices/lab-er-23.md` | `fe13c888d034ed92563abc7c66c080379246c673ee566c1b12d1023d62178f48` | `fe13c888d034ed92563abc7c66c080379246c673ee566c1b12d1023d62178f48` | sí |
| `export/devices/lab-ftd-01.md` | `f23664ea7b4da56491f81e149f141c74ccaec2f5a241b64fdd8f9dd471ace0cc` | `f23664ea7b4da56491f81e149f141c74ccaec2f5a241b64fdd8f9dd471ace0cc` | sí |
| `export/devices/lab-ftd-02.md` | `fb11cf7fa4511fc83c441945a9fed129e179f08991a01631abe804713536f7c8` | `fb11cf7fa4511fc83c441945a9fed129e179f08991a01631abe804713536f7c8` | sí |
| `export/devices/lab-fw-24.md` | `83130a2ac6b2f2991f42c1ec18ed4bb1de62e307e4a595ccadc8db8f9bc42276` | `83130a2ac6b2f2991f42c1ec18ed4bb1de62e307e4a595ccadc8db8f9bc42276` | sí |
| `export/devices/lab-hub-01.md` | `cef95ea10af9fb691fdde00a7ea135c9a6edbffca9b26f081d0f97dd912386f7` | `cef95ea10af9fb691fdde00a7ea135c9a6edbffca9b26f081d0f97dd912386f7` | sí |
| `export/devices/lab-pf-01.md` | `cf2ebbedf8daa7cf7c706d9ba6b48097ead9ef37ad34f213a2b9e8a3969416ea` | `cf2ebbedf8daa7cf7c706d9ba6b48097ead9ef37ad34f213a2b9e8a3969416ea` | sí |
| `export/devices/lab-pf-25.md` | `48869f23fa858ab690cb66da5ee49c216331d89aeb2cd598a69d2fe090a0d126` | `48869f23fa858ab690cb66da5ee49c216331d89aeb2cd598a69d2fe090a0d126` | sí |
| `export/devices/lab-rfo-83.md` | `d81a2cf0d6475f71981fafa4efdd274e3c33b4794dbed47f0169aadebcd610df` | `d81a2cf0d6475f71981fafa4efdd274e3c33b4794dbed47f0169aadebcd610df` | sí |
| `export/devices/lab-rt-27.md` | `fe66d55a89e7c5f02bca125ceeee6da57adb622e6741c5d2a860935df4dbe952` | `fe66d55a89e7c5f02bca125ceeee6da57adb622e6741c5d2a860935df4dbe952` | sí |
| `export/devices/lab-sw-21.md` | `cf0b2c33731900a180ee8f6329cede5222f017c5622665a8f3f9f67b440a4d82` | `cf0b2c33731900a180ee8f6329cede5222f017c5622665a8f3f9f67b440a4d82` | sí |
| `export/devices/lab-wan-r1.md` | `f6fcbf5d16b898662a81c3c0352f0240cf3d9b961f19e495b7f584984839b8e5` | `f6fcbf5d16b898662a81c3c0352f0240cf3d9b961f19e495b7f584984839b8e5` | sí |
| `export/diagrams/flows.dot` | `33ae57817d3ea1116e05d13988782611d594244efebff34ba9b2094bb982d0d3` | `33ae57817d3ea1116e05d13988782611d594244efebff34ba9b2094bb982d0d3` | sí |
| `export/diagrams/ospf_graph.dot` | `7427fd722153d04e805f5ec91695fe09886a583efe4a7af8359982618ff5ee9d` | `7427fd722153d04e805f5ec91695fe09886a583efe4a7af8359982618ff5ee9d` | sí |
| `export/diagrams/topology.dot` | `db76ec3eb41dba3a2bca85d15d4e8870fe89bc3bfe6108ec48a83a9464ba0f0e` | `db76ec3eb41dba3a2bca85d15d4e8870fe89bc3bfe6108ec48a83a9464ba0f0e` | sí |
| `export/manifest.json` | `a176b3daefa8498083f4c1367a1021d48412edc78d9926ca3c87eb83609a8395` | `7c832774e8000a7fe0ee27e457d7a6d3caf0ddf6f802ce38d07f5eb2db1a49d8` | **no** |
| `export/netcap_<fecha>.xlsx` | `8a616bc027a7f964af262ae9fce9479d077d97ab5081285c052537bdbd3dc657` | `992644cec551c26c70838699e4dec74829b203c72a65774650264b804bec8ce7` | **no** |
| `export/reporte.html` | `1283260807cce6c91b788421e9f07c3f71c37b57eff1811e3828eb568a3db8d9` | `9a5d0124a3eecb13c5e03bf207922b58614e3ced3a3eec58b7e26f8ece3ae8e9` | **no** |
| `export/reports/cobertura.md` | `c51b39d80b630957989c8c92d4ab75ed99f3e1bdb7039969d5700bb8cddab023` | `c51b39d80b630957989c8c92d4ab75ed99f3e1bdb7039969d5700bb8cddab023` | sí |
| `export/reports/flujos.md` | `b9d51ca2972ddb9ba3b138d0c59c095be3f9b4a4dbd34c5492abf4721bfa7d4d` | `b9d51ca2972ddb9ba3b138d0c59c095be3f9b4a4dbd34c5492abf4721bfa7d4d` | sí |
| `export/reports/hallazgos.md` | `e4c146073a873af20a389b9727993c8ec6cc4817a7fd296a9e2bd31db58fc05c` | `e4c146073a873af20a389b9727993c8ec6cc4817a7fd296a9e2bd31db58fc05c` | sí |
| `export/reports/resumen.md` | `57796c19b180f52ad311418578dad8dcb32026cca80c8f95b447b88ad820ed7e` | `57796c19b180f52ad311418578dad8dcb32026cca80c8f95b447b88ad820ed7e` | sí |
| `export/reports/segmentacion.md` | `46f1200a921a080f560f95279bba14dbe4efcb349550dc48101aea459f7bfb77` | `46f1200a921a080f560f95279bba14dbe4efcb349550dc48101aea459f7bfb77` | sí |
| `export/tables/acl_entries.csv` | `a4fe2e26519a2e89245b6b1357eb9841e0a87048d4e16c22c141d4ff5003e0ec` | `a4fe2e26519a2e89245b6b1357eb9841e0a87048d4e16c22c141d4ff5003e0ec` | sí |
| `export/tables/arp.csv` | `08a001557698615665f62bbc57f5d393adeac2a59c9cecfb21b14f0ca9d32143` | `08a001557698615665f62bbc57f5d393adeac2a59c9cecfb21b14f0ca9d32143` | sí |
| `export/tables/bgp_advertised.csv` | `e3308448c33f56b176fb126de499a48b503b358fc07a20bc512c12c5d2c1786e` | `e3308448c33f56b176fb126de499a48b503b358fc07a20bc512c12c5d2c1786e` | sí |
| `export/tables/bgp_rib.csv` | `f5b6a95b6edd1cdb8c18a156c8ab487ea20cceedab9beeddfbca2cf646089cfc` | `f5b6a95b6edd1cdb8c18a156c8ab487ea20cceedab9beeddfbca2cf646089cfc` | sí |
| `export/tables/cambios.csv` | `2e97d3559efaf65d6fee1245023aade91b45b94b0afdfbbb1272e320f92a170c` | `2e97d3559efaf65d6fee1245023aade91b45b94b0afdfbbb1272e320f92a170c` | sí |
| `export/tables/checks_coverage.csv` | `3e5eb66d8bb63d6f17bb7397f0629d2c7bfbfe9f0afa828f514ff89c48c27459` | `3e5eb66d8bb63d6f17bb7397f0629d2c7bfbfe9f0afa828f514ff89c48c27459` | sí |
| `export/tables/commands.csv` | `35633a77caff21c3a08690038ca839b8c2ba461ad7e719c2d43b7be65f3b337f` | `35633a77caff21c3a08690038ca839b8c2ba461ad7e719c2d43b7be65f3b337f` | sí |
| `export/tables/devices.csv` | `46b63c3b0e7ada6c07ab2835af009be151f993cafa143d36d3f3e0b99076ef4d` | `8d577417273a047dbd500e58b63af3ff4aec8a640a994e3d0417d66f96207b06` | **no** |
| `export/tables/failover_events.csv` | `04a0e9e9afcbef6613e114eb3aeead861c6e507099c1a48288f933f8c5f2b020` | `04a0e9e9afcbef6613e114eb3aeead861c6e507099c1a48288f933f8c5f2b020` | sí |
| `export/tables/files.csv` | `ce082cacfba37457d60445ead9633e5b3c3c969709ffc22b60945e0474acf1d1` | `ce082cacfba37457d60445ead9633e5b3c3c969709ffc22b60945e0474acf1d1` | sí |
| `export/tables/finding_items.csv` | `88b853d9384f8ffa3e755eb61fcee952af9d2920506d962d70786f2c1362f369` | `88b853d9384f8ffa3e755eb61fcee952af9d2920506d962d70786f2c1362f369` | sí |
| `export/tables/findings.csv` | `a9d7e533a15aa9c3e03ebe1b49c34934e818b679a6600e1caaa889871a802713` | `a9d7e533a15aa9c3e03ebe1b49c34934e818b679a6600e1caaa889871a802713` | sí |
| `export/tables/flows.csv` | `5c74a124554509cbe9db6ee37c6bbf9f461a91a5727558e06d67f962f3018007` | `5c74a124554509cbe9db6ee37c6bbf9f461a91a5727558e06d67f962f3018007` | sí |
| `export/tables/interface_errors.csv` | `35976b4d864dbabd171ef241e89f3f8726e6d06d84b3e5ceea47f21fae304673` | `35976b4d864dbabd171ef241e89f3f8726e6d06d84b3e5ceea47f21fae304673` | sí |
| `export/tables/interfaces.csv` | `ff9259087e3565efc7babae12bfc42636676a97adddeea5461d7a496cfc7a287` | `ff9259087e3565efc7babae12bfc42636676a97adddeea5461d7a496cfc7a287` | sí |
| `export/tables/inventory_components.csv` | `5de04ea505fb178a9f7cc25d6661ee3912c671d7a4316341667cc4cd5b56fd3f` | `5de04ea505fb178a9f7cc25d6661ee3912c671d7a4316341667cc4cd5b56fd3f` | sí |
| `export/tables/mac_table.csv` | `f1157940fdfa9f669c21ee58c7de00a6475db5d643dfcaf2f20d99885e0e164e` | `f1157940fdfa9f669c21ee58c7de00a6475db5d643dfcaf2f20d99885e0e164e` | sí |
| `export/tables/mgmt_plane.csv` | `a35859f2fd28b8b39109a9759e2c9848b108b4ac9d981ce76fa2930c13fc907d` | `a35859f2fd28b8b39109a9759e2c9848b108b4ac9d981ce76fa2930c13fc907d` | sí |
| `export/tables/nat_rules.csv` | `fbd29cceb676573998cf8397b1fa03863f50f7391de0652b6186d661ee248d20` | `fbd29cceb676573998cf8397b1fa03863f50f7391de0652b6186d661ee248d20` | sí |
| `export/tables/nat_stats.csv` | `bbed9b6efc23e79e0e2ccbf7ca938b88e2aa81771f8b02b82b94e4426250d4bb` | `bbed9b6efc23e79e0e2ccbf7ca938b88e2aa81771f8b02b82b94e4426250d4bb` | sí |
| `export/tables/neighbors.csv` | `a40967f902c8641b5ede697f98892fdecfa8f20274c3b78e6e05d8881b895ef1` | `a40967f902c8641b5ede697f98892fdecfa8f20274c3b78e6e05d8881b895ef1` | sí |
| `export/tables/ntp_associations.csv` | `81f043834e708f11f518d19b017e59c37008d75003acb59c57636541aa37e3cf` | `81f043834e708f11f518d19b017e59c37008d75003acb59c57636541aa37e3cf` | sí |
| `export/tables/objects.csv` | `b519a0c33b59a1ac84196b8653ae6ec3ecc7fbd83a4af5c182e8489c36b42b4a` | `b519a0c33b59a1ac84196b8653ae6ec3ecc7fbd83a4af5c182e8489c36b42b4a` | sí |
| `export/tables/ospf_border_routers.csv` | `5c855545339100bd4b707bd4807f21717f50bd2acd92e5c7f189722406ae8185` | `5c855545339100bd4b707bd4807f21717f50bd2acd92e5c7f189722406ae8185` | sí |
| `export/tables/ospf_interfaces.csv` | `3de05abec094b75e0a7867e222407fd7de15c2e41214352d0251ce1cdf14f6cc` | `3de05abec094b75e0a7867e222407fd7de15c2e41214352d0251ce1cdf14f6cc` | sí |
| `export/tables/ospf_lsdb_external.csv` | `550eb5aa5e3ba028622e8d3dd3f35a371cb034f4a1cbc7134e44f28e60e4ba49` | `550eb5aa5e3ba028622e8d3dd3f35a371cb034f4a1cbc7134e44f28e60e4ba49` | sí |
| `export/tables/ospf_lsdb_network.csv` | `ff3f4d1758eaee31ad70d17db9dc2a499b04523d0126bbbe0af80e5eef8afe3c` | `ff3f4d1758eaee31ad70d17db9dc2a499b04523d0126bbbe0af80e5eef8afe3c` | sí |
| `export/tables/ospf_lsdb_router.csv` | `c76f2cb4123fbc515a1655ce2474a3fb3f6a532e7aac821bed3e0202ff5a7720` | `c76f2cb4123fbc515a1655ce2474a3fb3f6a532e7aac821bed3e0202ff5a7720` | sí |
| `export/tables/ospf_lsdb_summary.csv` | `40006fe5e1829d1d49a2bbfae1fb90c05be87940c850c72b23e73ae4b841d3c7` | `40006fe5e1829d1d49a2bbfae1fb90c05be87940c850c72b23e73ae4b841d3c7` | sí |
| `export/tables/ospf_routers.csv` | `b054b31baf727148e8871726034121d60ce685fcfa2a15d62025c60f8574d304` | `b054b31baf727148e8871726034121d60ce685fcfa2a15d62025c60f8574d304` | sí |
| `export/tables/pf_state_stats.csv` | `6734c74d54e935822ad72d312383a42de5a97ab0347abf7329a8a3c208e89b72` | `6734c74d54e935822ad72d312383a42de5a97ab0347abf7329a8a3c208e89b72` | sí |
| `export/tables/policy_rules.csv` | `cd6b42d1c2bc8d0ed487d9380ff535060e9d65b57c4a89e7de5d9eee189de6bd` | `cd6b42d1c2bc8d0ed487d9380ff535060e9d65b57c4a89e7de5d9eee189de6bd` | sí |
| `export/tables/port_channels.csv` | `916433168eb64aa614c6718fb03812a738b6ee917ed3967b3ab5948afd9d1f0c` | `916433168eb64aa614c6718fb03812a738b6ee917ed3967b3ab5948afd9d1f0c` | sí |
| `export/tables/rancid_inventory.csv` | `28665451f1b1834831f670d691d3b2e0850948e7c1b27102a874ab3feec797f4` | `28665451f1b1834831f670d691d3b2e0850948e7c1b27102a874ab3feec797f4` | sí |
| `export/tables/redactions.csv` | `e5fa7ad122b9c5c9a6b1eb673ab496e764cfa0a1fde43271a4bf255e4ec2b226` | `e5fa7ad122b9c5c9a6b1eb673ab496e764cfa0a1fde43271a4bf255e4ec2b226` | sí |
| `export/tables/route_lookups.csv` | `23b9e149ab3cec3f117f86d53d94539dd30cd439e77a12f428bc8bfea5e379af` | `23b9e149ab3cec3f117f86d53d94539dd30cd439e77a12f428bc8bfea5e379af` | sí |
| `export/tables/route_summary.csv` | `310bf9f88df380c24698b9a13c4c2b393d52534d540d7a0460aa0eecd8bb2949` | `310bf9f88df380c24698b9a13c4c2b393d52534d540d7a0460aa0eecd8bb2949` | sí |
| `export/tables/routes.csv` | `19c8aef06fe41a34953949add2ad70b6014c8369367c5c91aea8125cdebd0ff9` | `19c8aef06fe41a34953949add2ad70b6014c8369367c5c91aea8125cdebd0ff9` | sí |
| `export/tables/segmentation_matrix.csv` | `dd74d2e267f55ad2e68834dd8102af51fc3beda039cd507699dfb5cd48b256eb` | `dd74d2e267f55ad2e68834dd8102af51fc3beda039cd507699dfb5cd48b256eb` | sí |
| `export/tables/span_sessions.csv` | `e3bcd3963fff6fc7a4730d0e46ce2083cba89df519eb57b86ac0aa8110ad2e1a` | `e3bcd3963fff6fc7a4730d0e46ce2083cba89df519eb57b86ac0aa8110ad2e1a` | sí |
| `export/tables/stp.csv` | `c0e52904e9d0ba579a8d0fcf2fa942dcafec577cd5099563b39e97d385ed1479` | `c0e52904e9d0ba579a8d0fcf2fa942dcafec577cd5099563b39e97d385ed1479` | sí |
| `export/tables/topology_edges.csv` | `90ecfa6afcf8181483f713fe760233eeb541d55b1453ddfe1cf9a37ecfa02932` | `90ecfa6afcf8181483f713fe760233eeb541d55b1453ddfe1cf9a37ecfa02932` | sí |
| `export/tables/transceivers.csv` | `4a6cbd643dc47419f61537d3f95b95bcc9a2ff5a34f93e742d768de03853d538` | `4a6cbd643dc47419f61537d3f95b95bcc9a2ff5a34f93e742d768de03853d538` | sí |
| `export/tables/units.csv` | `c39be316a6cb1a24c9f8ac0093f00145dc6ead5074a55c3933bfcc0f456742ca` | `c39be316a6cb1a24c9f8ac0093f00145dc6ead5074a55c3933bfcc0f456742ca` | sí |
| `export/tables/vlans.csv` | `4c991dbb3981516c7e748e1fa31ac23479c8c3e1ed9fbaabda26c0b5b020d934` | `4c991dbb3981516c7e748e1fa31ac23479c8c3e1ed9fbaabda26c0b5b020d934` | sí |
| `export/tables/vpn_peers.csv` | `d17caa5cf62745a1760453dda2cc9564c3adadfe4d319dc1b669181f7852a089` | `d17caa5cf62745a1760453dda2cc9564c3adadfe4d319dc1b669181f7852a089` | sí |
| `export/tables/vrfs.csv` | `0affd3822a1913939630d8a1041fe12520f16b2e8576b001d72b1cd8ffa4ac18` | `0affd3822a1913939630d8a1041fe12520f16b2e8576b001d72b1cd8ffa4ac18` | sí |
| `local_only/run.log` | `e875072c8220ce0fbf584bf2fef30b89ba5352f23c329a5ecf572cc47fc2ba3d` | `e875072c8220ce0fbf584bf2fef30b89ba5352f23c329a5ecf572cc47fc2ba3d` | sí |
