"""The memory layout of the webauthn.dll structures as python-fido2 2.2.1 declares them (fido2/client/win_api.py, the
code path that worked on the user's Windows pc in E43), computed here for 64-bit Windows, so that the C# mirror in
vsec-core-fixes/product-key/src/Mother_ui3_v3_H1D/src/Vsec.ProductKey/VsecWebAuthn.cs can be compared field by field.

win_api.py loads webauthn.dll at import and uses Windows type widths, so it cannot be imported on Linux. This reads its
source, replaces the type import with the Windows widths (DWORD and LONG 32 bits, BOOL 32 bits, WORD 16 bits, pointers
64 bits) and stops before the DLL is loaded. Only the _fields_ are used.
"""

import ctypes
import importlib.util
import json
import pathlib
import sys

WINDOWS_TYPES = ("BOOL = ctypes.c_int32\nDWORD = ctypes.c_uint32\nHWND = ctypes.c_void_p\nLONG = ctypes.c_int32\n"
                 "LPCWSTR = ctypes.c_void_p\nWORD = ctypes.c_uint16\n")


def layouts(source: str | None = None) -> dict:
    if source is None:
        spec = importlib.util.find_spec("fido2")
        source = (pathlib.Path(spec.origin).parent / "client" / "win_api.py").read_text()
    imp = "from ctypes.wintypes import BOOL, DWORD, HWND, LONG, LPCWSTR, WORD\n"
    assert source.count(imp) == 1, "python-fido2's win_api.py changed its type import"
    source = source.replace(imp, WINDOWS_TYPES)
    source = source.replace("PCWSTR = ctypes.c_wchar_p", "PCWSTR = ctypes.c_void_p")
    cut = source.index("HRESULT = cast(Any, ctypes).HRESULT")
    namespace: dict = {"__name__": "win_api_layout"}
    exec(compile(source[:cut], "win_api.py", "exec"), namespace)
    out = {}
    for name, obj in namespace.items():
        if isinstance(obj, type) and issubclass(obj, ctypes.Structure) and obj is not ctypes.Structure and name != "GUID":
            fields = {f[0]: getattr(obj, f[0]).offset for f in obj._fields_}
            out[name] = {"size": ctypes.sizeof(obj), "fields": fields}
    return out


if __name__ == "__main__":
    json.dump(layouts(), sys.stdout, indent=1, sort_keys=True)
