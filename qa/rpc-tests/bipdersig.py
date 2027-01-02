#!/usr/bin/env python3
# Copyright (c) 2014-2016 The Bitcoin Core developers
# Copyright (c) 2018-2022 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Test the BIP66 changeover logic
#

from test_framework.dogecoin_activation import BIP66_HEIGHT, VersionTransitionTest


class BIP66Test(VersionTransitionTest):
    activation = BIP66_HEIGHT
    version = 3


if __name__ == '__main__':
    BIP66Test().main()
