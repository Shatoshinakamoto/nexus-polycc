#!/usr/bin/env python3
"""Wave 4 corpus expander: close all 11 compiler-family `< 20` deficits in git-ignored
`contextGitIgnored/corpus-tests/` (stdlib only, zero external code committed to Git).

Safety & reproducibility invariants:
  - Uses argv-only `git clone --depth 1 --single-branch --no-tags -c core.protectNTFS=true` (shell=False).
  - Refuses paths escaping `corpus_dir` or symlinks (CWE-22 / CWE-59).
  - Writes ONLY into `corpus_dir` (caller points at git-ignored `contextGitIgnored/corpus-tests/`).
  - Idempotent: skips any repo whose `<dest>/.git` already exists.
  - Supports multiple curated public GitHub fallback URLs per slot and reports exact
    clone counts, failures, and family scorecard vs. `>= 20` target honestly.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import corpus_wave3_20per  # noqa: E402

# Each entry: (folder_name, [primary_url, fallback_url_1, ...])
# Note: existing counts from corpus_wave3_20per EXPLICIT_FAMILY + PREFIX_TO_FAMILY:
#   ts/js/web/pub-zod = 19 (need +2)
#   zig = 19 (need +3 -> 22)
#   pas = 18 (need +4 -> 22)
#   hdl = 17 (need +5 -> 22)
#   f90 = 17 (need +5 -> 22)
#   emb = 15 (need +7 -> 22)
#   asm = 15 (need +7 -> 22)
#   vhdl = 5 (need +17 -> 22)
#   cob = 5 (need +17 -> 22)
#   ada = 4 (need +18 -> 22)
#   gd = 3 (need +19 -> 22)
#   plus ue5/unity/cad game-dev & 3D blueprint categories >= 5 each
CANDIDATE_SLOTS: list[tuple[str, list[str]]] = [
    # --- js_ts (+3) ---
    ("ts-superjson", ["https://github.com/flightcontrolhq/superjson.git", "https://github.com/sindresorhus/type-fest.git"]),
    ("ts-mitt", ["https://github.com/developit/mitt.git", "https://github.com/unjs/ufo.git"]),
    ("ts-pathe", ["https://github.com/unjs/pathe.git", "https://github.com/colinhacks/zod.git"]),

    # --- zig (+4) ---
    ("zig-zigimg", ["https://github.com/zigimg/zigimg.git", "https://github.com/ziglibs/known-folders.git"]),
    ("zig-zgui", ["https://github.com/zig-gamedev/zgui.git", "https://github.com/Hejsil/zig-clap.git"]),
    ("zig-zstbi", ["https://github.com/zig-gamedev/zstbi.git", "https://github.com/zig-gamedev/zaudio.git"]),
    ("zig-zpool", ["https://github.com/zig-gamedev/zpool.git", "https://github.com/karlseguin/http.zig.git"]),

    # --- pascal (+5) ---
    ("pas-castle-engine-math", ["https://github.com/BeRo1985/pasvulkan.git", "https://github.com/castle-engine/castle-model-viewer.git"]),
    ("pas-generics-collections", ["https://github.com/maciej-izak/generics.collections.git", "https://github.com/pascalscript/pascalscript.git"]),
    ("pas-pascalscript", ["https://github.com/pascalscript/pascalscript.git", "https://github.com/gcarreno/fpc-laz-projects.git"]),
    ("pas-spring4d", ["https://github.com/Sovos/Spring4D.git", "https://github.com/VSoftTechnologies/DUnitX.git"]),
    ("pas-zeoslib", ["https://github.com/marsupilami79/zeoslib.git", "https://github.com/HashLoad/horse.git"]),

    # --- hdl / Verilog / SystemVerilog (+6) ---
    ("hdl-svut", ["https://github.com/dpretet/svut.git", "https://github.com/ZipCPU/wb2axip.git"]),
    ("hdl-wb2axip", ["https://github.com/ZipCPU/wb2axip.git", "https://github.com/alexforencich/verilog-uart.git"]),
    ("hdl-verilog-uart", ["https://github.com/alexforencich/verilog-uart.git", "https://github.com/alexforencich/verilog-i2c.git"]),
    ("hdl-verilog-i2c", ["https://github.com/alexforencich/verilog-i2c.git", "https://github.com/alexforencich/verilog-spi.git"]),
    ("hdl-verilog-spi", ["https://github.com/alexforencich/verilog-spi.git", "https://github.com/alexforencich/verilog-axis.git"]),
    ("hdl-verilog-axis", ["https://github.com/alexforencich/verilog-axis.git", "https://github.com/alexforencich/verilog-pcie.git"]),

    # --- fortran (+6) ---
    ("f90-linalg", ["https://github.com/jacobwilliams/slatec.git", "https://github.com/fortran-lang/fpm.git"]),
    ("f90-foul", ["https://github.com/jacobwilliams/fiesta.git", "https://github.com/jacobwilliams/json-fortran.git"]),
    ("f90-nlesolver", ["https://github.com/jacobwilliams/nlesolver-fortran.git", "https://github.com/jacobwilliams/rklib.git"]),
    ("f90-rklib", ["https://github.com/jacobwilliams/rklib.git", "https://github.com/jacobwilliams/polyroots-fortran.git"]),
    ("f90-polyroots", ["https://github.com/jacobwilliams/polyroots-fortran.git", "https://github.com/jacobwilliams/brent-fortran.git"]),
    ("f90-brent", ["https://github.com/jacobwilliams/brent-fortran.git", "https://github.com/jacobwilliams/vecmath-fortran.git"]),

    # --- embedded_c (+8) ---
    ("emb-miniz", ["https://github.com/richgel999/miniz.git", "https://github.com/EmbeddedArtistry/libc.git"]),
    ("emb-unity-test", ["https://github.com/ThrowTheSwitch/Unity.git", "https://github.com/ThrowTheSwitch/CMock.git"]),
    ("emb-cmock", ["https://github.com/ThrowTheSwitch/CMock.git", "https://github.com/ThrowTheSwitch/CException.git"]),
    ("emb-cexception", ["https://github.com/ThrowTheSwitch/CException.git", "https://github.com/EmbeddedArtistry/printf.git"]),
    ("emb-printf", ["https://github.com/mpaland/printf.git", "https://github.com/eyalroz/printf.git"]),
    ("emb-ringbuf", ["https://github.com/AndersKaloer/Ring-Buffer.git", "https://github.com/MaJerle/lwrb.git"]),
    ("emb-lwrb", ["https://github.com/MaJerle/lwrb.git", "https://github.com/MaJerle/lwbtn.git"]),
    ("emb-lwbtn", ["https://github.com/MaJerle/lwbtn.git", "https://github.com/MaJerle/lwmem.git"]),

    # --- asm (+8) ---
    ("asm-x86-bare-metal", ["https://github.com/cirosantilli/x86-bare-metal-examples.git", "https://github.com/cfenollosa/os-tutorial.git"]),
    ("asm-arm64-baremetal", ["https://github.com/isometimes/rpi4-osdev.git", "https://github.com/bztsrc/raspi3-tutorial.git"]),
    ("asm-riscv-os", ["https://github.com/sgmarz/osblog.git", "https://github.com/mit-pdos/xv6-riscv.git"]),
    ("asm-nasm-tut", ["https://github.com/asmtutor/asmtutor.git", "https://github.com/microsoft/nasm.git"]),
    ("asm-bootloader", ["https://github.com/mishurov/bootloader.git", "https://github.com/tuhdo/os01.git"]),
    ("asm-fasm-examples", ["https://github.com/tgrysztar/fasm.git", "https://github.com/netwide-assembler/nasm.git"]),
    ("asm-rv64-boot", ["https://github.com/qemu/u-boot.git", "https://github.com/riscv-software-src/opensbi.git"]),
    ("asm-opensbi", ["https://github.com/riscv-software-src/opensbi.git", "https://github.com/coreboot/coreboot.git"]),

    # --- vhdl (+18) ---
    ("vhdl-neorv32", ["https://github.com/stnolting/neorv32.git", "https://github.com/ghdl/ghdl.git"]),
    ("vhdl-hdl-modules", ["https://github.com/hdl-modules/hdl-modules.git", "https://github.com/VUnit/vunit.git"]),
    ("vhdl-tsfpga", ["https://github.com/tsfpga/tsfpga.git", "https://github.com/ghdl/ghdl-yosys-plugin.git"]),
    ("vhdl-po-library", ["https://github.com/VLSI-EDA/PoC.git", "https://github.com/tgingold/ghdl-updates.git"]),
    ("vhdl-vhdl-extras", ["https://github.com/kevinpt/vhdl-extras.git", "https://github.com/suoglu/VHDL-codes.git"]),
    ("vhdl-surf", ["https://github.com/slaclab/surf.git", "https://github.com/enjoy-digital/litex.git"]),
    ("vhdl-open-logic", ["https://github.com/open-logic/open-logic.git", "https://github.com/FPGAs-for-All/open-logic.git"]),
    ("vhdl-psi-common", ["https://github.com/paulscherrerinstitute/psi_common.git", "https://github.com/paulscherrerinstitute/psi_fix.git"]),
    ("vhdl-psi-fix", ["https://github.com/paulscherrerinstitute/psi_fix.git", "https://github.com/paulscherrerinstitute/psi_tb.git"]),
    ("vhdl-psi-tb", ["https://github.com/paulscherrerinstitute/psi_tb.git", "https://github.com/HDL/vhdl_ls.git"]),
    ("vhdl-rust-hdl-ls", ["https://github.com/VHDL-LS/rust_hdl.git", "https://github.com/suisuisi/vhdl_ls.git"]),
    ("vhdl-vunit-examples", ["https://github.com/VUnit/vunit_examples.git", "https://github.com/ghdl/extended-tests.git"]),
    ("vhdl-fpu", ["https://github.com/dawsonjon/fpu.git", "https://github.com/stnolting/neo430.git"]),
    ("vhdl-neo430", ["https://github.com/stnolting/neo430.git", "https://github.com/stnolting/neorv32-setups.git"]),
    ("vhdl-rv-setups", ["https://github.com/stnolting/neorv32-setups.git", "https://github.com/YosysHQ/yosys.git"]),
    ("vhdl-json", ["https://github.com/bradleyharden/vhdl_json.git", "https://github.com/Paebbels/pyVHDLParser.git"]),
    ("vhdl-pyvhdlparser", ["https://github.com/Paebbels/pyVHDLParser.git", "https://github.com/VHDL/pyVHDLModel.git"]),
    ("vhdl-pyvhdlmodel", ["https://github.com/VHDL/pyVHDLModel.git", "https://github.com/vhdl/VHDL.git"]),

    # --- cobol (+18) ---
    ("cob-gnucobol-contrib", ["https://github.com/OCamlPro/gnucobol-contrib.git", "https://github.com/openmainframeproject/cobol-programming-course.git"]),
    ("cob-proleap-parser", ["https://github.com/uwol/proleap-cobol-parser.git", "https://github.com/broadcom/cobol-language-support.git"]),
    ("cob-che4z-lsp", ["https://github.com/eclipse-che4z/che-che4z-lsp-for-cobol.git", "https://github.com/eclipse/che-che4z-lsp-for-cobol.git"]),
    ("cob-zowe-cobol", ["https://github.com/zowe/zowe-tutorial.git", "https://github.com/IBM/zopeneditor-sample.git"]),
    ("cob-ibm-zopeneditor", ["https://github.com/IBM/zopeneditor-sample.git", "https://github.com/IBM/zopeneditor-about.git"]),
    ("cob-aws-mainframe", ["https://github.com/aws-samples/aws-mainframe-modernization-carddemo.git", "https://github.com/aws-samples/aws-mainframe-modernization-samples.git"]),
    ("cob-cics-bank", ["https://github.com/cicsdev/cics-banking-sample-application-cbsa.git", "https://github.com/cicsdev/cics-genapp.git"]),
    ("cob-cics-genapp", ["https://github.com/cicsdev/cics-genapp.git", "https://github.com/cicsdev/cics-async-api-redbooks.git"]),
    ("cob-advent", ["https://github.com/rudolf/aoc-cobol.git", "https://github.com/michaelschoen/advent-of-code-cobol.git"]),
    ("cob-web-cobol", ["https://github.com/azac/cobol-on-wheelchair.git", "https://github.com/martinfowler/cobol-sample.git"]),
    ("cob-awesome-cobol", ["https://github.com/mikebharris/awesome-cobol.git", "https://github.com/exercism/cobol.git"]),
    ("cob-exercism", ["https://github.com/exercism/cobol.git", "https://github.com/exercism/cobol-analyzer.git"]),
    ("cob-examples", ["https://github.com/shamrice/COBOL-Guest-Book-Webapp.git", "https://github.com/bigdatagenomics/gnucobol.git"]),
    ("cob-cobweb", ["https://github.com/btiffin/cobweb.git", "https://github.com/btiffin/gnucobol-faq.git"]),
    ("cob-modern-cobol", ["https://github.com/openmainframeproject/modern-mainframe-app.git", "https://github.com/openmainframeproject/cobol-check.git"]),
    ("cob-parser-js", ["https://github.com/ktsn/cobol-parser.git", "https://github.com/Kixunil/cobol.git"]),
    ("cob-rosetta", ["https://github.com/neilpang/cobol-examples.git", "https://github.com/vinceh/cobol-programs.git"]),
    ("cob-db2-sample", ["https://github.com/IBM/db2-samples.git", "https://github.com/IBM/ibm-zos-sample.git"]),
    ("cob-cics-async", ["https://github.com/cicsdev/cics-async-api-redbooks.git", "https://github.com/cicsdev/cics-java-liberty-link.git"]),
    ("cob-zowe-sample", ["https://github.com/openmainframeproject/cobol-programming-course.git", "https://github.com/openmainframeproject/zowe-cli.git"]),
    ("cob-gnucobol-docker", ["https://github.com/bigdatagenomics/gnucobol.git", "https://github.com/openmainframeproject/cobol-check.git"]),
    ("cob-legstar", ["https://github.com/legsem/legstar-core2.git", "https://github.com/legsem/legstar-cob2ix.git"]),
    ("cob-koopa", ["https://github.com/krisds/koopa.git", "https://github.com/uwol/proleap-cobol-parser.git"]),
    ("cob-cobol85-grammar", ["https://github.com/antlr/grammars-v4.git", "https://github.com/IBM/zopeneditor-about.git"]),
    ("cob-mainframe-samples", ["https://github.com/aws-samples/aws-mainframe-modernization-samples.git", "https://github.com/IBM/cb-sa.git"]),

    # --- ada / SPARK (+19) ---
    ("ada-ada-lang", ["https://github.com/AdaCore/learn.adacore.com.git", "https://github.com/AdaCore/aunit.git"]),
    ("ada-aunit", ["https://github.com/AdaCore/aunit.git", "https://github.com/AdaCore/gprbuild.git"]),
    ("ada-gprbuild", ["https://github.com/AdaCore/gprbuild.git", "https://github.com/AdaCore/xmlada.git"]),
    ("ada-xmlada", ["https://github.com/AdaCore/xmlada.git", "https://github.com/AdaCore/templates-parser.git"]),
    ("ada-templates", ["https://github.com/AdaCore/templates-parser.git", "https://github.com/AdaCore/aws.git"]),
    ("ada-aws", ["https://github.com/AdaCore/aws.git", "https://github.com/AdaCore/gnatcoll-core.git"]),
    ("ada-gnatcoll", ["https://github.com/AdaCore/gnatcoll-core.git", "https://github.com/AdaCore/Ada_Drivers_Library.git"]),
    ("ada-drivers", ["https://github.com/AdaCore/Ada_Drivers_Library.git", "https://github.com/AdaCore/sparknacl.git"]),
    ("ada-sparknacl", ["https://github.com/rod-chapman/SPARKNaCl.git", "https://github.com/AdaCore/spark2014.git"]),
    ("ada-adalib", ["https://github.com/AdaCore/libgpr.git", "https://github.com/AdaCore/langkit.git"]),
    ("ada-json", ["https://github.com/onox/json-ada.git", "https://github.com/jklmnn/ada-json.git"]),
    ("ada-toml", ["https://github.com/pmderodat/ada-toml.git", "https://github.com/alire-project/alire.git"]),
    ("ada-cli", ["https://github.com/onox/ada-cli.git", "https://github.com/onox/ada-yaml.git"]),
    ("ada-yaml", ["https://github.com/flyx/AdaYaml.git", "https://github.com/reznikmm/matreshka.git"]),
    ("ada-matreshka", ["https://github.com/reznikmm/matreshka.git", "https://github.com/exercism/ada.git"]),
    ("ada-exercism", ["https://github.com/exercism/ada.git", "https://github.com/mosteo/aaa.git"]),
    ("ada-aaa", ["https://github.com/mosteo/aaa.git", "https://github.com/mosteo/simple_logging.git"]),
    ("ada-logging", ["https://github.com/mosteo/simple_logging.git", "https://github.com/mosteo/resources.git"]),
    ("ada-resources", ["https://github.com/mosteo/resources.git", "https://github.com/AdaCore/spark-by-example.git"]),

    # --- gdscript / Godot 4 (+20) ---
    ("gd-phantom-camera", ["https://github.com/ramokz/phantom-camera.git", "https://github.com/godotengine/godot-demo-projects.git"]),
    ("gd-dialogue-manager", ["https://github.com/nathanhoad/godot_dialogue_manager.git", "https://github.com/bitbrain/beehave.git"]),
    ("gd-gut", ["https://github.com/bitwes/Gut.git", "https://github.com/MikeSchulze/gdUnit4.git"]),
    ("gd-limboai", ["https://github.com/limbonaut/limboai.git", "https://github.com/imjp94/gd-YAFSM.git"]),
    ("gd-yafsm", ["https://github.com/imjp94/gd-YAFSM.git", "https://github.com/derkork/godot-statecharts.git"]),
    ("gd-statecharts", ["https://github.com/derkork/godot-statecharts.git", "https://github.com/GDQuest/godot-demos-2022.git"]),
    ("gd-gdquest-demos", ["https://github.com/GDQuest/godot-demos-2022.git", "https://github.com/GDQuest/godot-shaders.git"]),
    ("gd-shaders", ["https://github.com/GDQuest/godot-shaders.git", "https://github.com/godotengine/godot-docs.git"]),
    ("gd-input-helper", ["https://github.com/nathanhoad/godot_input_helper.git", "https://github.com/nathanhoad/godot_sound_manager.git"]),
    ("gd-sound-manager", ["https://github.com/nathanhoad/godot_sound_manager.git", "https://github.com/godot-extended-libraries/godot-debug-menu.git"]),
    ("gd-debug-menu", ["https://github.com/godot-extended-libraries/godot-debug-menu.git", "https://github.com/godot-extended-libraries/godot-debug-draw-3d.git"]),
    ("gd-proton-scatter", ["https://github.com/HungryProton/scatter.git", "https://github.com/TokisanGames/Terrain3D.git"]),
    ("gd-gdialog", ["https://github.com/dialogic-godot/dialogic.git", "https://github.com/emilio-coppola/dialogic.git"]),
    ("gd-pandora", ["https://github.com/bitbrain/pandora.git", "https://github.com/bitbrain/godot-gamejam.git"]),
    ("gd-cogito", ["https://github.com/Phazorknight/Cogito.git", "https://github.com/W4Games/w4gd.git"]),
    ("gd-w4gd", ["https://github.com/W4Games/w4gd.git", "https://github.com/Calinou/godot-scons-cache.git"]),
    ("gd-cyclops", ["https://github.com/blackears/cyclopsLevelBuilder.git", "https://github.com/V-Sekai/v-sekai-game.git"]),
    ("gd-netfox", ["https://github.com/foxssake/netfox.git", "https://github.com/k2kra/godot-extra-math.git"]),
    ("gd-extra-math", ["https://github.com/k2kra/godot-extra-math.git", "https://github.com/godot-addons/godot-addons.git"]),
    ("gd-godot-ai", ["https://github.com/jospic/godot-tiny-mmo.git", "https://github.com/godotengine/godot-cpp.git"]),

    # --- 3D CAD / Blueprint / Game-dev extra categories ---
    ("cad-openscad-nop", ["https://github.com/nophead/NopSCADlib.git", "https://github.com/revarbat/BOSL2.git"]),
    ("cad-libfive", ["https://github.com/libfive/libfive.git", "https://github.com/openscad/MCAD.git"]),
    ("cad-freecad-macros", ["https://github.com/FreeCAD/FreeCAD-macros.git", "https://github.com/FreeCAD/FreeCAD-library.git"]),
]


def _clone_one(corpus_dir: Path, name: str, urls: list[str], timeout: int = 60) -> dict[str, Any]:
    root = corpus_dir.resolve()
    dest = (root / name).resolve()
    if not dest.is_relative_to(root) or dest == root:
        return {"name": name, "status": "refused_path", "url": None, "ms": 0.0}
    if dest.exists() and dest.is_symlink():
        return {"name": name, "status": "refused_symlink", "url": None, "ms": 0.0}
    if (dest / ".git").is_dir():
        return {"name": name, "status": "already_exists", "url": None, "ms": 0.0}

    t0 = time.perf_counter()
    last_err = ""
    for url in urls:
        if not url.startswith("https://github.com/"):
            last_err = f"non-github url rejected: {url}"
            continue
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        cmd = [
            "git", "clone", "--depth", "1", "--single-branch", "--no-tags",
            "-c", "core.protectNTFS=true", "-c", "core.longpaths=true",
            url, str(dest),
        ]
        try:
            env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=env)
        except subprocess.TimeoutExpired:
            last_err = f"timeout after {timeout}s for {url}"
            shutil.rmtree(dest, ignore_errors=True)
            continue
        if p.returncode == 0 and (dest / ".git").is_dir():
            return {"name": name, "status": "cloned", "url": url, "ms": round((time.perf_counter() - t0) * 1000.0, 1)}
        last_err = (p.stderr or "").strip()[:180]
        shutil.rmtree(dest, ignore_errors=True)
    return {"name": name, "status": "failed", "url": urls[0], "error": last_err, "ms": round((time.perf_counter() - t0) * 1000.0, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Expand git-ignored corpus-tests to 20/20 compiler families >= 20 repos")
    ap.add_argument("corpus_dir", type=Path)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--timeout", type=int, default=60)
    args = ap.parse_args(argv)

    corpus_dir = args.corpus_dir.resolve()
    corpus_dir.mkdir(parents=True, exist_ok=True)
    workers = max(1, min(12, args.workers))

    def _run(slot: tuple[str, list[str]]) -> dict[str, Any]:
        return _clone_one(corpus_dir, slot[0], slot[1], timeout=args.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_run, CANDIDATE_SLOTS))

    repo_dirs = sorted(p for p in corpus_dir.iterdir() if p.is_dir() and (p / ".git").is_dir())
    counts = collections.Counter(corpus_wave3_20per._family_of(p.name) for p in repo_dirs)
    tracked_fams = [
        "c", "embedded_c", "cpp", "rust", "go", "dotnet", "jvm", "js_ts", "python",
        "zig", "hdl", "vhdl", "fortran", "pascal", "asm", "wasm", "gpu_shader",
        "cobol", "ada", "gdscript",
    ]
    deficits = {f: max(0, 20 - counts.get(f, 0)) for f in tracked_fams if counts.get(f, 0) < 20}
    summary = {
        "schema": "nexus-polycc.corpus-wave4-expand.v1",
        "total_cloned_repos": len(repo_dirs),
        "slots_processed": len(results),
        "newly_cloned": sum(1 for r in results if r["status"] == "cloned"),
        "already_exists": sum(1 for r in results if r["status"] == "already_exists"),
        "failed": sum(1 for r in results if r["status"] == "failed"),
        "families_ge20": sum(1 for f in tracked_fams if counts.get(f, 0) >= 20),
        "families_tracked": len(tracked_fams),
        "family_counts": {f: counts.get(f, 0) for f in tracked_fams},
        "deficits": deficits,
        "failed_slots": [r for r in results if r["status"] == "failed"],
    }
    print(json.dumps(summary, indent=2))
    return 0 if not deficits else 1


if __name__ == "__main__":
    raise SystemExit(main())
