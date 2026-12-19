import sys
import sysconfig

import setuptools

# Free-threaded Python has its own stable ABI, which appeared in Python 3.15.
# cffi makes the same choice when it compiles the extension module.
if not sysconfig.get_config_var("Py_GIL_DISABLED"):
    options = {"bdist_wheel": {"py_limited_api": "cp311"}}
elif sys.version_info >= (3, 15):
    options = {"bdist_wheel": {"py_limited_api": "cp315"}}
else:
    options = {}

setuptools.setup(
    cffi_modules=["src/_cffi_src/build_srtp.py:ffibuilder"],
    options=options,
)
