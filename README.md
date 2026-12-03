# Checkmk extension for Phion-MIB

This is based on the work of https://github.com/jiuka/checkmk_phion

## Description

Checks based on the Phion-MIB for the Barracuda CloudGen Firewall.

 * phion_firewall - Checks the number of firewall sessions and the data / packet Throughput.
 * phion_service - Checks the status of the services.
 * phion_vpnusers - Checks the number of concurrent VPN users.
 * phion_vpntunnels - Checks the status of site to site VPN tunnels (TINA and IPSec).
 * phion_hwsensors - Checks PSU, temperatures and fans.
 * phion_os - HW/SW inventory: firmware version of the firewall (Software > OS), read from PHION-MIB .1.3.6.1.4.1.10704.1.2.
