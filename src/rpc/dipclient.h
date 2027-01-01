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
    { "pstbprepare", 0, "inputs" },
    { "pstbprepare", 1, "commitment" },
    { "pstbprepare", 2, "options" },
    { "pstbrefund", 2, "fee" },
    { "pstbrelease", 2, "options" },
    { "pstbrefund", 3, "options" },
    { "inspectpstbcoverage", 0, "seeds" },
    { "inspectpstbcoverage", 1, "options" },
    { "preparepstbgroup", 0, "seeds" },
    { "preparepstbgroup", 1, "options" },
    { "releasepstbgroup", 1, "options" },
    { "submitpackage", 0, "package" },
    { "submitpackage", 1, "maxfeerate" },
    { "submitpackage", 2, "maxburnamount" },
    { "createpstbcpfp", 1, "vout" },
    { "createpstbcpfp", 2, "child_fee_koinu" },
    { "createpstbcpfp", 3, "options" },
