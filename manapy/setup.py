"""Build the same C++ analysis engine and plugins as the CLI."""
import os
import pathlib
import subprocess
import sys

import pybind11
from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext

ROOT = pathlib.Path(__file__).resolve().parent


class CMakeBuild(build_ext):
    def build_extension(self, ext):
        out = pathlib.Path(self.get_ext_fullpath(ext.name)).resolve().parent
        build = pathlib.Path(self.build_temp).resolve()
        config = "Debug" if self.debug else "Release"
        subprocess.check_call([
            "cmake", "-S", str(ROOT.parent), "-B", str(build),
            "-DGitHub=OFF", "-DMANALYZE_PYTHON=ON", "-DTests=OFF",
            f"-DCMAKE_BUILD_TYPE={config}", f"-DPython_EXECUTABLE={sys.executable}",
            f"-Dpybind11_DIR={pybind11.get_cmake_dir()}",
        ])
        subprocess.check_call([
            "cmake", "--build", str(build), "--target", "_manalyze", "--config", config,
            "--parallel", os.getenv("CMAKE_BUILD_PARALLEL_LEVEL", "3"),
        ])
        self.install_native(out)

    def install_native(self, out):
        subprocess.check_call([
            "cmake", "--install", str(pathlib.Path(self.build_temp).resolve()),
            "--component", "manapy", "--prefix", str(out),
            "--config", "Debug" if self.debug else "Release",
        ])

    def copy_extensions_to_source(self):
        # Editable builds also need the adjacent shared libraries and rule files.
        self.install_native(ROOT / "manalyze")


setup(
    name="manalyze",
    version="0.1.0",
    description="Python bindings for Manalyze PE analysis",
    packages=["manalyze"],
    package_data={"manalyze": ["py.typed", "*.pyi", "_manalyze/*.pyi"]},
    ext_modules=[Extension("manalyze._manalyze", sources=[])],
    cmdclass={"build_ext": CMakeBuild},
    python_requires=">=3.8",
)
