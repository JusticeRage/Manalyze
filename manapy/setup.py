"""Build the same C++ analysis engine and plugins as the CLI."""
import os
import pathlib
import platform
import subprocess
import sys

import pybind11
from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext

ROOT = pathlib.Path(__file__).resolve().parent

# A universal2 Python can drive a single-architecture CMake build. Give
# setuptools the target used by CMake instead of inheriting Python's tag.
wheel_options = {}
mac_args = []
if sys.platform == "darwin":
    arch = platform.machine()
    target = os.environ.get("MACOSX_DEPLOYMENT_TARGET") or platform.mac_ver()[0]
    target = ".".join(target.split(".")[:2])
    mac_args = [f"-DCMAKE_OSX_ARCHITECTURES={arch}", f"-DCMAKE_OSX_DEPLOYMENT_TARGET={target}"]
    wheel_options["bdist_wheel"] = {"plat_name": f"macosx-{target}-{arch}"}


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
            *mac_args,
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
    options=wheel_options,
    python_requires=">=3.8",
)
