"""Stage the pinned skeleton ci/nginx-core files in a private directory.

Set CT_NGINX_CORE to the checkout's ci/nginx-core directory. Run without
arguments to check the pin. Use --stage with a fresh temporary directory
to keep verified files for a build. The caller owns cleanup. Use --stock
to check nginx source reuse without a skeleton checkout.
"""

import argparse
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory

CONTENT_SHA256 = "cf8e3bdcd8cc082a042a73d1e17bc80de17d84fa53f1388330cab785ef2ea3f5"


def _files(directory: Path):
    # iterdir propagates scan errors, including those in unexpected directories.
    for path in directory.iterdir():
        if path.is_symlink():
            raise ValueError(f"unexpected symlink in nginx-core: {path}")
        if path.is_dir():
            yield from _files(path)
        elif path.is_file():
            yield path
        else:
            raise ValueError(f"unexpected file in nginx-core: {path}")


def verified_tools(parent: Path) -> Path:
    """Copy the exact bytes hashed, preserving the tools and patches layout."""
    location = os.environ.get("CT_NGINX_CORE")
    if not location:
        raise ValueError("set CT_NGINX_CORE to nginx-skeleton-module/ci/nginx-core")
    root = Path(location).resolve(strict=True)
    snapshot = parent / "nginx-core"
    snapshot.mkdir(mode=0o700)
    digest = hashlib.sha256()
    for path in sorted(_files(root)):
        relative = path.relative_to(root)
        data = path.read_bytes()
        digest.update(os.fsencode(relative) + b"\0")
        digest.update(hashlib.sha256(data).digest())
        target = snapshot / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if digest.hexdigest() != CONTENT_SHA256:
        raise ValueError(f"nginx-core content mismatch at {root}: {digest.hexdigest()}")
    return snapshot / "tools"


def check_stock(source: Path) -> None:
    """Check linked source files but do not descend into linked directories."""
    def fail(error):
        raise error

    for directory, _, names in os.walk(source / "src", onerror=fail):
        for name in names:
            if not name.endswith((".c", ".h")):
                continue
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError(f"expected regular source file: {path}")
            if b"ngx_single_wait_mask" in path.read_bytes():
                raise ValueError(
                    f"{path} carries the CI-only asan sigmask correction; use a separate BUILD_ROOT"
                )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stage", type=Path)
    mode.add_argument("--stock", type=Path)
    args = parser.parse_args()
    try:
        if args.stock is not None:
            check_stock(args.stock)
        elif args.stage is not None:
            print(verified_tools(args.stage))
        else:
            with TemporaryDirectory() as temp:
                verified_tools(Path(temp))
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
