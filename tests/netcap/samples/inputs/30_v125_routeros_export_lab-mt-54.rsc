# 2024-05-01 10:00:00 by RouterOS 7.12.1
# software id = LAB5-4MT0
#
# model = RB5009UG+S+
# serial number = LABSN0054
/interface bridge
add name=bridge-lab
/interface ethernet
set [ find default-name=ether1 ] comment=wan-lab
/interface wireguard
add listen-port=13231 mtu=1420 name=wg-lab private-key="CANARY-V125-WGKEY0000000000000000000000000="
/ppp secret
add name=lab-user password=CANARY-V125-PPP profile=default-encryption
/ip address
add address=10.54.0.1/24 interface=bridge-lab network=10.54.0.0
/ip route
add dst-address=0.0.0.0/0 gateway=10.54.0.254
/system identity
set name=lab-mt-54
/system scheduler
add interval=1d name=respaldo on-event="/system backup save name=lab password=CANARY-V125-SCH" policy=read,write start-time=03:00:00
/system script
add dont-require-permissions=no name=fetch-lab owner=admin policy=read,write source="/tool fetch url=\"https://10.54.0.9/x\" user=lab \
    password=CANARY-V125-SCR mode=https\r\
    \n:local clave \"CANARY-V125-LOCAL\"\r\
    \n:log info \$clave"
/tool e-mail
set address=10.54.0.25 from=lab@lab.example password=CANARY-V125-MAIL port=587 user=lab
