# argentarium

argentarium is a lightweight wallet for argentum, based on [Electrum](https://electrum.org/).

```
Licence: MIT Licence
Author: Thomas Voegtlin (Electrum)
Language: Python (>= 3.11)
Homepage: https://github.com/argentum925/argentarium
```

[![Tests](https://github.com/argentum925/argentarium/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/argentum925/argentarium/actions/workflows/tests.yml)


## Getting started

There is no official argentarium package on PyPI yet, so do not use `pip install argentarium`. The `pip` commands
below install it from the source code: [get that first](#development-version-git-clone) and run them in its folder.

argentarium itself is pure Python, and so are most of the required dependencies,
but not everything. The following sections describe how to run from source, but here
is a TL;DR:

```
$ sudo apt-get install libsecp256k1-dev
$ ELECTRUM_ECC_DONT_COMPILE=1 python3 -m pip install --user ".[gui,crypto]"
```
and build libargpow (see below).

### Not pure-python dependencies

#### Qt GUI

If you want to use the Qt interface, install the Qt dependencies:
```
$ sudo apt-get install python3-pyqt6
```

#### QR code scanning

QR code recognition uses QtMultimedia and [zxing-cpp](https://github.com/zxing-cpp/zxing-cpp/):
```
$ sudo apt-get install python3-pyqt6.qtmultimedia libzxing3  # (or libzxing4)
```

#### libsecp256k1

For elliptic curve operations,
[libsecp256k1](https://github.com/bitcoin-core/secp256k1)
is a required dependency.

If you install from source with `pip`, by default libsecp will get compiled locally,
as part of the `electrum-ecc` dependency. This can be opted-out of,
by setting the `ELECTRUM_ECC_DONT_COMPILE=1` environment variable.
For the compilation to work, besides a C compiler, you need at least:
```
$ sudo apt-get install automake libtool
```
If you opt out of the compilation, you need to provide libsecp in another way, e.g.:
```
$ sudo apt-get install libsecp256k1-dev
```

#### libargpow (argentum's proof-of-work hashes)

To check the mining work of argentum blocks, libargpow is a required dependency: argentum's own code for
the lyra2re2, groestl, argon2d and yescrypt hashes.
From source, build it (this needs git and a C++ compiler; the script fetches argentum's source at a fixed commit):
```
$ sudo apt-get install git g++
$ ./contrib/argpow/build.sh
```
This puts `libargpow.so` in the `electrum/` folder, where `./run_argentarium` and an editable install
(`pip install -e .`) find it, and checks it against argentum's known answers. For any other install,
build it into a folder of your choice and name the file in `ELECTRUM_ARGPOW_LIBRARY`:
```
$ ./contrib/argpow/build.sh ~/.local/lib/argpow
$ export ELECTRUM_ARGPOW_LIBRARY=~/.local/lib/argpow/libargpow.so
```
Without it, the wallet shows a warning and cannot follow the chain.

#### cryptography

Due to the need for fast symmetric ciphers,
[cryptography](https://github.com/pyca/cryptography) is required.
Install from your package manager (or from pip):
```
$ sudo apt-get install python3-cryptography
```

#### hardware-wallet support

Hardware wallets are not supported yet, but support is coming soon.


### Running from tar.gz

There is no official package (tar.gz) yet. Once you have downloaded one, you can run
argentarium from its root directory without installing it on your
system; all the pure python dependencies are included in the 'packages'
directory. To run argentarium from its root directory, just do:
```
$ ./run_argentarium
```

You can also install argentarium on your system, by running this command:
```
$ sudo apt-get install python3-setuptools python3-pip
$ python3 -m pip install --user .
```

This will download and install the Python dependencies used by
argentarium instead of using the 'packages' directory.
It will also place an executable named `argentarium` in `~/.local/bin`,
so make sure that is on your `PATH` variable.


### Development version (git clone)

_(For OS-specific instructions, see [here for Windows](contrib/build-wine/README_windows.md),
and [for macOS](contrib/osx/README_macos.md), which is not supported yet)_

Check out the code from GitHub:
```
$ git clone https://github.com/argentum925/argentarium.git
$ cd argentarium
$ git submodule update --init
```

Run install (this should install dependencies):
```
$ python3 -m pip install --user -e .
```

Create translations (optional):
```
$ sudo apt-get install gettext
$ ./contrib/locale/build_locale.sh electrum/locale/locale electrum/locale/locale
```

Finally, to start the wallet:
```
$ ./run_argentarium
```

### Run tests

Run unit tests with `pytest`:
```
$ pytest tests -v
```
(can be parallelized with `-n auto` option, using [`pytest-xdist`](https://github.com/pytest-dev/pytest-xdist) plugin)

To run a single file, specify it directly like this:
```
$ pytest tests/test_bitcoin.py -v
```

## Creating Binaries

- [Linux (tarball)](contrib/build-linux/sdist/README.md)
- [Linux (AppImage)](contrib/build-linux/appimage/README.md)
- [macOS](contrib/osx/README.md) (not supported yet)
- [Windows](contrib/build-wine/README.md)
- [Android](contrib/android/Readme.md)


## Contributing

Any help testing the software, reporting or fixing bugs, reviewing pull requests
and recent changes, writing tests, or helping with outstanding issues is very welcome.
Implementing new features, or improving/refactoring the codebase, is of course
also welcome, but to avoid wasted effort, especially for larger changes,
we encourage discussing these on the issue tracker first.
