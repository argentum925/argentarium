import os

import sh

from pythonforandroid.logger import shprint
from pythonforandroid.recipe import Recipe


class LibArgpowRecipe(Recipe):
    # argentum's source at the commit of argentum 5.26.2. Keep in sync with ARGENTUM_VERSION in contrib/argpow/build.sh.
    version = "2182167b5f81d40bd129bd86449f709aca1e30d4"
    url = "https://github.com/argentum925/argentum/archive/{version}.tar.gz"
    sha512sum = "cf74f50cfc7abe3db3a9c4c7b6bc03ca0dac9d96491b57cc088eefb772d96e8dab39522c685811c0b74cab84bf6e8dfb4beaa3dae1559b62b4150d3418518351"
    depends = []
    built_libraries = {'libargpow.so': '.'}

    def build_arch(self, arch):
        # contrib/argpow/build.sh holds the source list and the flags; it builds from the source downloaded here
        env = self.get_recipe_env(arch)
        build_dir = self.get_build_dir(arch.arch)
        env['ARGENTUM_SRC'] = build_dir
        env['GCC_TRIPLET_HOST'] = arch.command_prefix
        build_sh = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', '..', '..', 'argpow', 'build.sh'))
        shprint(sh.Command('sh'), build_sh, build_dir, _env=env)


recipe = LibArgpowRecipe()
