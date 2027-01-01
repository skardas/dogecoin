// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Regtest DIP start-up checks, moved out of init.cpp. Built only with
// --enable-dip-regtest and called from one #ifdef line in AppInitMain.
#ifndef DOGECOIN_DIPINIT_H
#define DOGECOIN_DIPINIT_H

namespace dipinit {
// Called under the process lock before opening the block index. Returns
// false after InitError.
bool CheckSchedule();
}

#endif // DOGECOIN_DIPINIT_H
