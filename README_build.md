# Building waiwaiDPI

This guide covers configuring and compiling waiwaiDPI. For runtime configuration and launching the executable, see the [main README](README.md#quick-start).

## Requirements

The application currently targets Linux and uses Linux Netfilter APIs. A normal build needs:

- CMake 3.29 or newer.
- A C++23 compiler and standard library. GCC or Clang are the intended toolchains; use versions with working C++23 library support, including `<print>`.
- `pkg-config` (the `pkgconf` package is also suitable).
- Development headers and libraries for `libmnl` and `libnetfilter_queue`.
- Development headers and libraries for `libnftnl` when building the nftables backend.
- Git and network access during the first configure, because CMake CPM downloads the C++ dependencies that are not supplied by the system.

The configure step also checks optional build tools based on the enabled options. `clang-tidy`, `cppcheck`, and `ccache` are enabled by default for a top-level build, so install them or turn those options off as shown below.

For Debian or Ubuntu, the core system packages are typically installed with:

```sh
sudo apt install build-essential cmake ninja-build pkg-config libmnl-dev libnetfilter-queue-dev libnftnl-dev git
```

The fetched dependencies include spdlog, argh, toml++, Catch2, lefticus/tools, and Crypto++. You generally do not need to install these separately.

## Basic build

From the repository root, configure and compile the `main` executable:

```sh
cmake -S . -B build -G Ninja \
  -DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF \
  -DwaiwaiDPI_ENABLE_CPPCHECK=OFF
cmake --build build --target main
```

The executable is written to `build/src/main`. If you want CMake to use a different compiler, choose it on the first configure:

```sh
CC=clang CXX=clang++ cmake -S . -B build-clang -G Ninja \
  -DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF \
  -DwaiwaiDPI_ENABLE_CPPCHECK=OFF
cmake --build build-clang --target main
```

CMake caches the compiler choice in the build directory. Use a fresh directory when switching between GCC and Clang.

## Configure options

Options can be passed to CMake as `-Dname=value`. The project has different defaults for a top-level checkout and when included as a subproject. For a top-level build, the important defaults are:

| Option | Top-level default | What it controls |
| --- | --- | --- |
| `waiwaiDPI_ENABLE_NFTABLES` | `ON` | Build and link the nftables backend; requires `libnftnl`. |
| `waiwaiDPI_ENABLE_IPTABLES` | `ON` | Build the iptables backend. |
| `waiwaiDPI_ENABLE_HARDENING` | `ON` | Enable supported compiler and linker hardening. |
| `waiwaiDPI_ENABLE_GLOBAL_HARDENING` | `ON` | Apply hardening to fetched dependencies as well as project targets; only applies when hardening is enabled. |
| `waiwaiDPI_ENABLE_IPO` | `ON` | Enable interprocedural optimization (LTO) when supported. |
| `waiwaiDPI_WARNINGS_AS_ERRORS` | `ON` | Treat compiler warnings as errors. |
| `waiwaiDPI_ENABLE_SANITIZER_ADDRESS` | detected | Enable ASan when the compiler and platform support it. |
| `waiwaiDPI_ENABLE_SANITIZER_UNDEFINED` | detected | Enable UBSan when supported. |
| `waiwaiDPI_ENABLE_SANITIZER_LEAK` | `OFF` | Enable leak sanitizer. |
| `waiwaiDPI_ENABLE_SANITIZER_THREAD` | `OFF` | Enable thread sanitizer. |
| `waiwaiDPI_ENABLE_SANITIZER_MEMORY` | `OFF` | Enable memory sanitizer. |
| `waiwaiDPI_ENABLE_CLANG_TIDY` | `ON` | Run clang-tidy during compilation. |
| `waiwaiDPI_ENABLE_CPPCHECK` | `ON` | Run cppcheck during compilation. |
| `waiwaiDPI_ENABLE_CACHE` | `ON` | Use ccache when available. |
| `waiwaiDPI_ENABLE_COVERAGE` | `OFF` | Add coverage instrumentation. |
| `waiwaiDPI_ENABLE_UNITY_BUILD` | `OFF` | Combine source files into unity build units. |
| `waiwaiDPI_ENABLE_PCH` | `OFF` | Enable precompiled headers. |
| `waiwaiDPI_BUILD_FUZZ_TESTS` | detected | Build libFuzzer targets when supported and enabled by the detected compiler/sanitizers. |
| `BUILD_TESTING` | usually `ON` | Configure the Catch2 test target through CTest. |

At least one firewall backend must be enabled. For example, an iptables-only build does not need `libnftnl`:

```sh
cmake -S . -B build-iptables -G Ninja \
  -DwaiwaiDPI_ENABLE_NFTABLES=OFF \
  -DwaiwaiDPI_ENABLE_IPTABLES=ON \
  -DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF \
  -DwaiwaiDPI_ENABLE_CPPCHECK=OFF
cmake --build build-iptables --target main
```

To make a smaller build without tests, set `-DBUILD_TESTING=OFF`. For a build that favors compile speed and avoids optional analysis tools, you can also turn off IPO, cache, sanitizers, and warnings-as-errors explicitly:

```sh
cmake -S . -B build-local -G Ninja \
  -DBUILD_TESTING=OFF \
  -DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF \
  -DwaiwaiDPI_ENABLE_CPPCHECK=OFF \
  -DwaiwaiDPI_ENABLE_IPO=OFF \
  -DwaiwaiDPI_ENABLE_CACHE=OFF \
  -DwaiwaiDPI_ENABLE_SANITIZER_ADDRESS=OFF \
  -DwaiwaiDPI_ENABLE_SANITIZER_UNDEFINED=OFF \
  -DwaiwaiDPI_WARNINGS_AS_ERRORS=OFF
cmake --build build-local --target main
```

## Build types and generators

Without an explicit build type, single-configuration generators use `RelWithDebInfo`. To choose another type:

```sh
cmake -S . -B build-debug -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build-debug --target main
```

Ninja is convenient but not required; omit `-G Ninja` to use the platform's default generator. For multi-configuration generators such as Visual Studio, select the configuration at build time, for example `cmake --build build --config Release --target main`.

## CMake presets

`CMakePresets.json` includes `unixlike-gcc-debug`, `unixlike-gcc-release`, `unixlike-clang-debug`, and `unixlike-clang-release` presets. List presets and configure one with:

```sh
cmake --list-presets
cmake --preset unixlike-gcc-debug
cmake --build out/build/unixlike-gcc-debug --target main
```

The presets use Ninja and put generated files under `out/build/<preset-name>`. There are also Windows presets in the file, but the application depends on Linux Netfilter headers and APIs; those presets are generic project scaffolding, not a promise that the application builds or runs on Windows.

## Tests and fuzzers

The normal test executable is built when `BUILD_TESTING` is enabled. Build it with the rest of the configured targets:

```sh
cmake --build build --target tests
```

Catch2 unit tests are registered with the `unittests.` prefix and can be selected with:

```sh
ctest --test-dir build -R '^unittests\.' --output-on-failure
```

The repository also has libFuzzer harnesses under `fuzz_test/`. They require Clang with libFuzzer support. Enable them explicitly when needed:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja \
  -DwaiwaiDPI_BUILD_FUZZ_TESTS=ON \
  -DwaiwaiDPI_ENABLE_SANITIZER_ADDRESS=ON \
  -DwaiwaiDPI_ENABLE_SANITIZER_UNDEFINED=ON \
  -DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF \
  -DwaiwaiDPI_ENABLE_CPPCHECK=OFF
cmake --build build-fuzz
```

## Install and package

The top-level project defines install and CPack packaging rules for the `main` target. To install into a chosen prefix:

```sh
cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$PWD/stage"
cmake --build build --target main
cmake --install build
```

CPack package generators are available from the configured build directory; see `cpack --help` for the generators installed with your CMake. Package filenames include the project version, platform, build type, compiler, and Git revision when available.

## Common configure failures

- **A pkg-config module is missing:** install the development package for `libmnl`, `libnetfilter_queue`, or `libnftnl`. The last is needed only with nftables enabled.
- **The compiler rejects C++23 library headers or `std::print`:** use a newer GCC or Clang toolchain and its matching C++ standard library.
- **clang-tidy or cppcheck cannot be found:** install the tool or pass `-DwaiwaiDPI_ENABLE_CLANG_TIDY=OFF` / `-DwaiwaiDPI_ENABLE_CPPCHECK=OFF`.
- **Configure reports no supported firewall backend:** enable at least one of `waiwaiDPI_ENABLE_NFTABLES` or `waiwaiDPI_ENABLE_IPTABLES`.
- **Fuzzer configuration fails:** use Clang with libFuzzer support; leave `waiwaiDPI_BUILD_FUZZ_TESTS` off for GCC builds.
- **You changed compiler or major options in an existing build directory:** configure a clean build directory to avoid stale CMake cache entries.
