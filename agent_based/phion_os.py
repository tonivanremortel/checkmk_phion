#!/usr/bin/env python3
# -*- encoding: utf-8; py-indent-offset: 4 -*-
#
# HW/SW inventory: firmware version of a Barracuda CloudGen Firewall (Phion-MIB).
#
# Copyright (C) 2026  Toni Van Remortel <toni.van.remortel@brutex.com>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

# Fills software > os, so the OS no longer depends on sysDescr (which some
# firewalls report as their cluster / Control Center name, e.g. "AZWE").
#
# Example SNMP data:
# .1.3.6.1.4.1.10704.1.2 "GWAY-9.0.4-0097"  --> firmware 9.0.4-0097
# Note: the value sits on .1.2 itself, there is no .1.2.0 instance.

from cmk.agent_based.v2 import (
    Attributes,
    InventoryPlugin,
    SimpleSNMPSection,
    SNMPTree,
    exists,
)


def parse_phion_os(string_table):
    if not string_table or not string_table[0][0].strip():
        return None
    raw = string_table[0][0].strip()
    # "GWAY-9.0.4-0097" -> "9.0.4-0097"; keep the raw value if there is no prefix
    prefix, sep, version = raw.partition('-')
    if not (sep and version[:1].isdigit()):
        version = raw
    return {'raw': raw, 'version': version}


snmp_section_phion_os = SimpleSNMPSection(
    name='phion_os',
    detect=exists('.1.3.6.1.4.1.10704.1.2'),
    fetch=SNMPTree(
        base='.1.3.6.1.4.1.10704.1',
        oids=['2'],  # firmware release string, e.g. GWAY-9.0.4-0097
    ),
    parse_function=parse_phion_os,
)


def inventory_phion_os(section):
    yield Attributes(
        path=['software', 'os'],
        inventory_attributes={
            'name': 'Barracuda CloudGen Firewall',
            'vendor': 'Barracuda Networks',
            'type': 'Firewall',
            'version': section['version'],
            'build': section['raw'],
        },
    )


inventory_plugin_phion_os = InventoryPlugin(
    name='phion_os',
    inventory_function=inventory_phion_os,
)
