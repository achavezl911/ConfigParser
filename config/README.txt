config\ - optional ConfigParser settings
=======================================

All files are optional and are detected by their exact name. If a file does
not exist, it is ignored. The *.example.* files (examples) are never used:
copy one with the exact name and edit it.

If the exact file is missing and there is one with almost the same name
(zones_map.csv.csv, zones-map.csv, zones_map.xlsx), the run stops with a
message (PRE-06, code 1) that gives the correct name: Windows may hide the
file extension. If the exact file is there too, or the file is the logo, the
console only warns.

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
                     The interface name can be short (Gi1/0/1) and the
                     device can have its domain or not. If two devices have
                     the same short name (fw1.corp.local, fw1.plant.local),
                     write the full name: a row that can be for either is
                     not applied, and run.log says so. For pfSense, write
                     the physical name (igb1, em0).
                     Example: zones_map.example.csv
  networks_map.csv   Network -> domain. Columns: cidr,domain. The most
                     specific network wins, and the network of an interface
                     that has its domain in zones_map.csv counts too: adding
                     10.0.0.0/8,IT does not hide an OT interface.
                     A network without its length (10.10.0.0) is one host.
                     Rows of the two maps that matched nothing are listed in
                     local_only\run.log.
                     Example: networks_map.example.csv
  lifecycle.csv      End of sale and end of support by model or version.
                     Columns: type,value,end_of_sale,end_of_support,note
                     (type = model | version; dates YYYY-MM-DD). Commas or
                     semicolons. A date like 01/02/2031 is not used: write
                     YYYY-MM-DD. A 1.6.0 file (columns tipo,valor,fin_venta,fin_soporte,nota) is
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
                     (# and empty lines are ignored; case does not matter).
                     Two names are the same device if they are equal or
                     one is the other with its domain: LAB-SW-01 and
                     lab-sw-01.example.com, sw1 and sw1.lab.site01.
                     One word after the dot is a domain only if it is a
                     usual one (local, lan, lab, com...): SW1 and SW1.2 are
                     two devices. GDL.SW.CORE and GDL.SW.ACCESS too.
                     The "SITE WRAP-UP" block says which ones
                     have no capture and which captured devices were not on
                     the list. It does not go into export\. UTF-8 text: if
                     it cannot be read, the run stops with a message
                     (code 1). Example: expected_devices.example.txt

The maps describe the client's network: do not share them outside the
project.
