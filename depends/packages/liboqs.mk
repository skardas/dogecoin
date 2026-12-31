# Opt-in (make DIP=1): Falcon-padded-1024 for DIP-P2MR suite 06.
# The DIP consensus code and wallet key derivation are pinned to 0.12.0.
package=liboqs
$(package)_version=0.12.0
$(package)_download_path=https://github.com/open-quantum-safe/liboqs/archive/refs/tags/
$(package)_download_file=$($(package)_version).tar.gz
$(package)_file_name=$(package)-$($(package)_version).tar.gz
$(package)_sha256_hash=df999915204eb1eba311d89e83d1edd3a514d5a07374745d6a9e5b2dd0d59c08

define $(package)_set_vars
  $(package)_cmake_opts=-DCMAKE_INSTALL_PREFIX=$(host_prefix) -DCMAKE_INSTALL_LIBDIR=lib
  $(package)_cmake_opts+=-DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  $(package)_cmake_opts+=-DOQS_MINIMAL_BUILD=SIG_falcon_padded_1024 -DOQS_USE_OPENSSL=OFF
  $(package)_cmake_opts+=-DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON
  $(package)_cmake_opts+=-DCMAKE_C_COMPILER="$($(package)_cc)" -DCMAKE_C_FLAGS="$($(package)_cflags) $($(package)_cppflags)"
  $(package)_cmake_opts+=-DCMAKE_ASM_COMPILER="$($(package)_cc)"
  $(package)_cmake_opts_darwin=-DCMAKE_SYSTEM_NAME=Darwin
  $(package)_cmake_opts_mingw32=-DCMAKE_SYSTEM_NAME=Windows
  $(package)_cmake_opts_linux=-DCMAKE_SYSTEM_NAME=Linux
endef

define $(package)_config_cmds
  cmake -S . -B build $($(package)_cmake_opts)
endef

define $(package)_build_cmds
  $(MAKE) -C build oqs
endef

define $(package)_stage_cmds
  $(MAKE) -C build DESTDIR=$($(package)_staging_dir) install
endef

define $(package)_postprocess_cmds
  rm -rf lib/cmake
endef
