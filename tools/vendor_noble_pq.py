#!/usr/bin/env python3
# Copyright (c) 2026 Helder Manuel Viana and BotVow contributors
# SPDX-License-Identifier: Apache-2.0

"""Vendor the ML-DSA verifier of @noble/post-quantum into docs/js/vendor/ (no CDN, no network at runtime).

Usage: python3 tools/vendor_noble_pq.py DIR
DIR holds the three unpacked npm tarballs (npm pack @noble/post-quantum@0.7.1 @noble/hashes@2.4.0
@noble/curves@2.4.0; tar xzf each into a folder named like the tarball without .tgz).
Copies only the import closure of ml-dsa.js. The only change to each file is that bare import
specifiers (@noble/hashes/..., @noble/curves/...) are rewritten to relative paths so a browser can load
them without an import map. Writes VENDOR.json with the npm integrity of each tarball and the SHA-256 of
every upstream file and every vendored file, so anyone can re-check the copy.
"""
import base64, hashlib, json, os, posixpath, re, shutil, sys

PKGS = {"@noble/post-quantum": "0.7.1", "@noble/hashes": "2.4.0", "@noble/curves": "2.4.0"}
DIRNAME = {"@noble/post-quantum": "post-quantum", "@noble/hashes": "hashes", "@noble/curves": "curves"}
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "docs", "js", "vendor", "noble-post-quantum-0.7.1")
IMPORT_RE = re.compile(r"(?m)^((?:import|export)\b[^;]*?\bfrom\s*)(['\"])([^'\"]+)\2")

def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def main(src):
    pkgdir = {name: os.path.join(src, f"{name[1:].replace('/', '-')}-{ver}", "package") for name, ver in PKGS.items()}
    tarball = {name: os.path.join(src, f"{name[1:].replace('/', '-')}-{ver}.tgz") for name, ver in PKGS.items()}
    for name, d in pkgdir.items():
        meta = json.load(open(os.path.join(d, "package.json")))
        assert meta["name"] == name and meta["version"] == PKGS[name], (name, meta["version"])
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    todo, done, files = [("@noble/post-quantum", "ml-dsa.js")], set(), []
    while todo:
        pkg, rel = todo.pop()
        if (pkg, rel) in done:
            continue
        done.add((pkg, rel))
        text = open(os.path.join(pkgdir[pkg], rel), encoding="utf-8").read()
        here = posixpath.join(DIRNAME[pkg], rel)
        def fix(m):
            spec = m.group(3)
            if spec.startswith("."):
                tpkg, trel = pkg, posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
                new = spec
            else:
                tpkg = next(p for p in PKGS if spec.startswith(p + "/"))
                trel = spec[len(tpkg) + 1:]
                new = posixpath.relpath(posixpath.join(DIRNAME[tpkg], trel), posixpath.dirname(here))
                if not new.startswith("."):
                    new = "./" + new
            todo.append((tpkg, trel))
            return f"{m.group(1)}{m.group(2)}{new}{m.group(2)}"
        out = IMPORT_RE.sub(fix, text)
        dst = os.path.join(OUT, here)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "w", encoding="utf-8").write(out)
        files.append({"path": here, "package": pkg, "upstream_file": rel,
                      "upstream_sha256": sha256_file(os.path.join(pkgdir[pkg], rel)), "vendored_sha256": sha256_file(dst),
                      "changed": "import paths only" if out != text else "unchanged"})
    for pkg in PKGS:
        shutil.copy(os.path.join(pkgdir[pkg], "LICENSE"), os.path.join(OUT, DIRNAME[pkg], "LICENSE"))
    packages = []
    for pkg, ver in PKGS.items():
        raw = open(tarball[pkg], "rb").read()
        packages.append({"name": pkg, "version": ver, "license": "MIT",
                         "npm_integrity": "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode(),
                         "npm_shasum": hashlib.sha1(raw).hexdigest(),
                         "license_sha256": sha256_file(os.path.join(OUT, DIRNAME[pkg], "LICENSE"))})
    files.sort(key=lambda f: f["path"])
    vendor = {"purpose": "ML-DSA-87 verification fallback for docs/js/verify.js when the browser has no native WebCrypto ML-DSA",
              "entry": "post-quantum/ml-dsa.js",
              "audit": "@noble/post-quantum states in its README that it has NOT been independently audited.",
              "packages": packages, "files": files}
    json.dump(vendor, open(os.path.join(OUT, "VENDOR.json"), "w"), indent=2); open(os.path.join(OUT, "VENDOR.json"), "a").write("\n")
    print(f"vendored {len(files)} files into {os.path.relpath(OUT, ROOT)}")

if __name__ == "__main__":
    main(sys.argv[1])
