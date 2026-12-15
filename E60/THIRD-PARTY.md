# Bundled third-party packages

The following inventory describes the 20 Python wheels and one NuGet archive supplied unchanged in [offline](offline/). The original licence files are inside each ZIP-format distribution. [Machine-readable inventory](DEPENDENCIES.json) includes the exact paths and SHA-256 values. The list records the packages' own declarations. It does not certify every transitive or embedded component.

| Distribution | Version | Declared licence | Files inside package |
|---|---|---|---|
| [annotated-doc](offline/annotated_doc-0.0.7-py3-none-any.whl) | 0.0.7 | MIT | `LICENSE` |
| [annotated-types](offline/annotated_types-0.8.0-py3-none-any.whl) | 0.8.0 | MIT | `LICENSE` |
| [anyio](offline/anyio-4.16.0-py3-none-any.whl) | 4.16.0 | MIT | `LICENSE` |
| [BouncyCastle.Cryptography](offline/BouncyCastle.Cryptography.2.6.2.nupkg) | 2.6.2 | MIT | `LICENSE.md` |
| [cffi](offline/cffi-2.1.1-cp312-cp312-win_amd64.whl) | 2.1.1 | MIT-0 | `LICENSE` |
| [click](offline/click-8.5.1-py3-none-any.whl) | 8.5.1 | BSD-3-Clause | `LICENSE.txt` |
| [cryptography](offline/cryptography-50.0.2-cp311-abi3-win_amd64.whl) | 50.0.2 | Apache-2.0 OR BSD-3-Clause | `LICENSE`, `LICENSE.APACHE`, `LICENSE.BSD` |
| [duckdb](offline/duckdb-2.0.1-cp312-abi3-win_amd64.whl) | 2.0.1 | MIT (classifier) | `LICENSE`, `LICENSE` |
| [fastapi](offline/fastapi-0.168.1-py3-none-any.whl) | 0.168.1 | MIT | `LICENSE` |
| [fido2](offline/fido2-2.2.1-py3-none-any.whl) | 2.2.1 | BSD-2-Clause, Apache-2.0 and MPL-2.0 by file | `COPYING`, `COPYING.APLv2`, `COPYING.MPLv2` |
| [h11](offline/h11-0.16.0-py3-none-any.whl) | 0.16.0 | MIT | `LICENSE.txt` |
| [idna](offline/idna-3.22-py3-none-any.whl) | 3.22 | BSD-3-Clause | `LICENSE.md` |
| [opentelemetry-api](offline/opentelemetry_api-1.46.1-py3-none-any.whl) | 1.46.1 | Apache-2.0 | `LICENSE` |
| [pycparser](offline/pycparser-3.12-py3-none-any.whl) | 3.12 | BSD-3-Clause | `LICENSE` |
| [pydantic](offline/pydantic-2.14.4-py3-none-any.whl) | 2.14.4 | MIT | `LICENSE` |
| [pydantic_core](offline/pydantic_core-2.50.5-cp312-cp312-win_amd64.whl) | 2.50.5 | MIT | `LICENSE` |
| [starlette](offline/starlette-1.10.0-py3-none-any.whl) | 1.10.0 | BSD-3-Clause | `LICENSE.md` |
| [typing_extensions](offline/typing_extensions-4.16.0-py3-none-any.whl) | 4.16.0 | PSF-2.0 | `LICENSE` |
| [typing-inspection](offline/typing_inspection-0.4.5-py3-none-any.whl) | 0.4.5 | MIT | `LICENSE` |
| [tzdata](offline/tzdata-2026.6-py2.py3-none-any.whl) | 2026.6 | Apache-2.0 | `LICENSE`, `LICENSE_APACHE` |
| [uvicorn](offline/uvicorn-0.57.0-py3-none-any.whl) | 0.57.0 | BSD-3-Clause | `LICENSE.md` |

The fido2 distribution specifies different terms for particular files. See its METADATA and all three COPYING files. DuckDB also ships a licence under experimental/spark. Preserve the packages and their notices when redistributing this kit.

The TypeScript development tools are recorded in [package-lock.json](sdk/typescript/package-lock.json). Node.js, Python, the .NET SDK, the TypeScript compiler and development node_modules are not included. The frozen E59 reference includes an E53 ZIP. Keep the original notices in both. The three first-party SDK archives under packages belong to this preview and are intended for installation with the accompanying licence and attribution files.
