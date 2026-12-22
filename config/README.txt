config\ - optional ConfigParser settings
=======================================

All files are optional and are detected by their exact name. If a file does
not exist, it is ignored. The *.example.* files (examples) are never used:
copy one with the exact name and edit it.

  File               What it is for
  -----------------  ----------------------------------------------------------
  options.ini        Run options, section [general]:
                       organization = text for the cover and footer of the
                                      report
                       project      = project name for the cover
                       pseudonymize = yes | no   (default: no; the package
                                      carries the real IP addresses)
                     An unknown option or an invalid value stops the run
                     with a message (code 1). The 1.6.0 options
                     (organizacion, proyecto, seudonimizar) are no longer
                     accepted: CFG-03 names the new option.
  zones_map.csv      Interface or zone -> domain (IT, OT, OT-DMZ, MGMT,
                     EXTERNAL, THIRD-PARTY). Columns:
                     device,interface_or_zone,domain
                     (device = * for all devices). THIRD-PARTY is for
                     networks of vendors and other third parties: it is
                     treated like EXTERNAL and is never inferred from a name.
                     vrf:<name> in interface_or_zone gives the domain to
                     every interface in that VRF (case does not matter). A
                     row with the name of the interface wins over its VRF,
                     and the VRF wins over networks_map.csv.
                     Example: zones_map.example.csv
  networks_map.csv   Network -> domain. Columns: cidr,domain.
                     Example: networks_map.example.csv
  lifecycle.csv      End of sale and end of support by model or version.
                     Columns: type,value,end_of_sale,end_of_support,note
                     (type = model | version; dates YYYY-MM-DD). A 1.6.0
                     file (columns tipo,valor,fin_venta,fin_soporte,nota) is
                     still read.
                     Example: lifecycle.example.csv (example dates: check them
                     with the vendor).
  logo.png           PNG logo for the cover of report.html.
  age_recipients.txt
                     age public keys (age1...) to encrypt the output
                     (recipients), one per line: one or two (the lead
                     consultant's always; the client's, if they provide
                     one;
                     at most 20). With only one, the console warns after
                     encrypting: that is expected if the client declined.
                     If it exists, each run leaves export.zip.age; see
                     "ENCRYPTED OUTPUT" in README.txt. An invalid line, a test
                     key or a post-quantum key (age1pq1...) stops the run
                     with a message (code 1). Never copy a private key here
                     (AGE-SECRET-KEY-1...).
                     Exact name: any other file whose name contains
                     "recipients" (or "destinatarios", from 1.6.0), except
                     the example (age-recipients.txt, .txt.txt...), gives
                     code 1. The 1.6.0 name gives CFG-11 (rename
                     age_destinatarios.txt to age_recipients.txt).
                     If it is missing, the console says
                     "Encryption: no (...)": do not process (see README.txt).
                     Example: age_recipients.example.txt
  expected_devices.txt
                     Expected devices in the site capture, one name per line
                     (# and empty lines are ignored; case does not matter
                     and the domain is dropped: lab-sw-01.example.com
                     = LAB-SW-01). The "SITE WRAP-UP" block says which ones
                     have no capture and which captured devices were not on
                     the list. It does not go into export\. UTF-8 text: if
                     it cannot be read, the run stops with a message
                     (code 1). Example: expected_devices.example.txt

The maps describe the client's network: do not share them outside the
project.
