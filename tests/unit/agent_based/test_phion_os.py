#!/usr/bin/env python3
# -*- encoding: utf-8; py-indent-offset: 4 -*-

import pytest  # type: ignore[import]
from cmk.agent_based.v2 import Attributes
from cmk_addons.plugins.phion.agent_based import phion_os


@pytest.mark.parametrize('string_table, result', [
    ([], None),
    ([['']], None),
    ([['GWAY-9.0.4-0097']], {'raw': 'GWAY-9.0.4-0097', 'version': '9.0.4-0097'}),
    ([['8.3.2']], {'raw': '8.3.2', 'version': '8.3.2'}),
])
def test_parse_phion_os(string_table, result):
    assert phion_os.parse_phion_os(string_table) == result


def test_inventory_phion_os():
    section = {'raw': 'GWAY-9.0.4-0097', 'version': '9.0.4-0097'}
    assert list(phion_os.inventory_phion_os(section)) == [
        Attributes(
            path=['software', 'os'],
            inventory_attributes={
                'name': 'Barracuda CloudGen Firewall',
                'vendor': 'Barracuda Networks',
                'type': 'Firewall',
                'version': '9.0.4-0097',
                'build': 'GWAY-9.0.4-0097',
            },
        ),
    ]
