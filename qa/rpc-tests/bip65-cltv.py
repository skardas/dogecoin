#!/usr/bin/env python3
# Copyright (c) 2015-2016 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Test the CHECKLOCKTIMEVERIFY (BIP65) soft-fork logic
#

from test_framework.dogecoin_activation import BIP65_HEIGHT, VersionTransitionTest


class BIP65Test(VersionTransitionTest):
    activation = BIP65_HEIGHT
    version = 4


if __name__ == '__main__':
    BIP65Test().main()
