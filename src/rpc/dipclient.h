// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// JSON parameters of the DIP wallet RPCs for dogecoin-cli. Included inside
// the vRPCConvertParams table in rpc/client.cpp, only with
// --enable-dip-regtest. No include guard: this file is a table fragment.
    { "getnewp2mraddress", 1, "options" },
    { "listp2mrunspent", 0, "minconf" },
    { "listp2mrunspent", 1, "scan" },
    { "sendp2mr", 0, "outputs" },
    { "setp2mrseed", 2, "options" },
