"""Replay the E12/E13 native sources with a manifest relay for workload projections."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SOURCES = {
    "E12": ("compact_jumper/CompactContainer.cs", "jumper_scale/MatchedB2.cs", "jumper_scale/JumperScale.csproj"),
    "E13": ("jumper_v2/Placement.cs", "jumper_v2/Storage.cs", "jumper_v2/JumperV2.csproj"),
}
SIZES = {"E12": [4096, 32768, 65536, 98304, 131072, 262144, 1048576],
         "E13": [4096, 131072, 262144, 1048576]}


SINGLE_READ_READER = {
    # E12 reader (compact_jumper/CompactContainer.cs): split Read into ReadSealed and OpenSealed; Read keeps
    # its behaviour by calling both.
    "CompactContainer.cs": (
        """        long offset = blockStart + (long)block * CompactContainer.BlockBytes;
        byte[] ciphertext = ReadAt(offset, CompactContainer.BlockBytes);
""",
        """        long offset = blockStart + (long)block * CompactContainer.BlockBytes;
        return OpenSealed(block, identity, blockKey, ReadAt(offset, CompactContainer.BlockBytes));
    }

    public byte[] ReadSealed(int block)
    {
        if (block < 0 || block >= layout.BlockCount)
            throw new InvalidDataException("Block falls outside the container.");
        return ReadAt(blockStart + (long)block * CompactContainer.BlockBytes, CompactContainer.BlockBytes);
    }

    public BlockRead OpenSealed(int block, string identity, byte[] blockKey, byte[] ciphertext)
    {
        _ = CompactContainer.RegionIndex(layout, identity);
        if (block < 0 || block >= layout.BlockCount || ciphertext.Length != CompactContainer.BlockBytes)
            throw new InvalidDataException("Block falls outside the container.");
        long offset = blockStart + (long)block * CompactContainer.BlockBytes;
"""),
    # E13 reader (jumper_v2/Storage.cs)
    "Storage.cs": (
        """            long offset = blockStart + (long)block * CompactContainer.BlockBytes;
            byte[] bytes = At(offset, CompactContainer.BlockBytes);
""",
        """            long offset = blockStart + (long)block * CompactContainer.BlockBytes;
            return OpenSealed(block, identity, key, At(offset, CompactContainer.BlockBytes));
        }

        public byte[] ReadSealed(int block)
        {
            if (block < 0 || block >= VerifiedLayout.BlockCount)
                throw new InvalidDataException("Block falls outside the grant range.");
            return At(blockStart + (long)block * CompactContainer.BlockBytes, CompactContainer.BlockBytes);
        }

        public BlockRead OpenSealed(int block, string identity, byte[] key, byte[] bytes)
        {
            _ = CompactContainer.RegionIndex(VerifiedLayout, identity);
            if (block < 0 || block >= VerifiedLayout.BlockCount || bytes.Length != CompactContainer.BlockBytes)
                throw new InvalidDataException("Block falls outside the grant range.");
            long offset = blockStart + (long)block * CompactContainer.BlockBytes;
"""),
}


def single_read_reader(name: str, source: str) -> str:
    """Let the reader hand the ciphertext it read to the manifest check instead of the relay reading it again."""
    if name not in SINGLE_READ_READER:
        return source
    before, after = SINGLE_READ_READER[name]
    if source.count(before) != 1:
        raise ValueError(f"Native reader differs from the E12/E13 fixture: {name}")
    return source.replace(before, after)


def insert_relay(source: str, single_read: bool = False) -> str:
    changes = (
        ("using var reader = new CompactReader(path, layout);",
         """using var reader = new CompactReader(path, layout);
                    using var relay = mode == Mode.VsecUnit ? new NativeManifestRelay(
                        path, "native-scale:" + layout.FileId, layout.SourceVersion,
                        new FileInfo(path).Length - (long)layout.BlockCount * CompactContainer.BlockBytes,
                        CompactContainer.BlockBytes,
                        queries.Where(q => q.ExpectedBlock.HasValue).Select(q => q.ExpectedBlock.GetValueOrDefault())
                            .Concat(Enumerable.Range(0, regions.Length)).Distinct()
                            .Select(slot => (slot, Grants.Key(mode, keys[records[slot][..4]], layout,
                                                             "block", slot, Identity(records[slot]))))
                    ) : null;"""),
        ("filters, records, false)).ToList()", "filters, records, false, relay)).ToList()"),
        ("filters, records, true)).ToList()", "filters, records, true, relay)).ToList()"),
        ("object audit = Audit(reader, mode, layout, records, keys);",
         """var manifestWorkload = relay?.Meter();
                    object audit = Audit(reader, mode, layout, records, keys, relay);"""),
        ("file_bytes = commonBytes, build_ms = buildMs, key_audit = audit,",
         """file_bytes = commonBytes, build_ms = buildMs, key_audit = audit,
                        manifest_workload = manifestWorkload, manifest_with_key_audit = relay?.Meter(),"""),
        ("string[] records, bool forceExact)", "string[] records, bool forceExact, NativeManifestRelay? relay)"),
        ('grant = Grants.Key(mode, root, layout, "block", block, query.Identity);',
         'grant = relay?.Release(block) ?? Grants.Key(mode, root, layout, "block", block, query.Identity);'),
        ("static object Audit(CompactReader reader, Mode mode, Layout layout, string[] records, IReadOnlyDictionary<string, byte[]> keys)",
         """static object Audit(CompactReader reader, Mode mode, Layout layout, string[] records,
    IReadOnlyDictionary<string, byte[]> keys, NativeManifestRelay? relay)"""),
        ('byte[] blockKey = Grants.Key(mode, keys[region], layout, "block", firstBlock, id);',
         'byte[] blockKey = relay?.Release(firstBlock) ?? Grants.Key(mode, keys[region], layout, "block", firstBlock, id);'),
    )
    if single_read:
        changes = tuple(c for c in changes if not c[0].startswith("grant = Grants.Key(mode, root")) + (
            ("""    grant = Grants.Key(mode, root, layout, "block", block, query.Identity);
    BlockRead answer;
    try { answer = reader.Read(block, query.Identity, grant); }""",
             """    byte[]? sealedBlock = relay is null ? null : reader.ReadSealed(block);
    grant = sealedBlock is null ? Grants.Key(mode, root, layout, "block", block, query.Identity)
        : relay!.Release(block, sealedBlock);
    BlockRead answer;
    try { answer = sealedBlock is null ? reader.Read(block, query.Identity, grant)
        : reader.OpenSealed(block, query.Identity, grant, sealedBlock); }"""),)
    for before, after in changes:
        if source.count(before) != 1:
            raise ValueError(f"Native source differs from the E12/E13 fixture: {before}")
        source = source.replace(before, after)
    return source


def run_state():
    """Where this run came from: commit, dirty flag and the hashes of the scripts of this experiment.
    Taken before the build, so a commit made while the native program runs does not change it."""
    def git(*a):
        try:
            return subprocess.run(["git", *a], cwd=HERE, capture_output=True, text=True, check=True).stdout.strip()
        except Exception:
            return "unknown"

    def tool(*a):
        try:
            return subprocess.run(a, capture_output=True, text=True, check=True, timeout=60).stdout.strip()
        except Exception:
            return "unknown"

    status = git("status", "--porcelain")
    return {"git_commit": git("rev-parse", "HEAD"), "git_dirty": None if status == "unknown" else bool(status),
            "script_sha256": {name: sha256((HERE / name).read_bytes()).hexdigest()
                              for name in ("native_scale.py", "native_relay.py", "NativeManifestRelay.cs")},
            "dotnet_sdk": tool("dotnet", "--version"), "python": sys.version.split()[0]}


def main():
    state = run_state()
    parser = argparse.ArgumentParser()
    parser.add_argument("experiment", choices=SIZES)
    parser.add_argument("--sizes", nargs="+", type=int)
    parser.add_argument("--native-reference", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--single-read", action="store_true",
                        help="the native reader passes the ciphertext it read to the manifest check (one read per hit)")
    args = parser.parse_args()
    sizes = args.sizes or SIZES[args.experiment]
    if len(set(sizes)) != len(sizes) or any(size not in SIZES[args.experiment] for size in sizes):
        parser.error("Choose distinct sizes from the original experiment")
    originals = [args.native_reference / path for path in SOURCES[args.experiment]]
    main = args.native_reference / "jumper_scale/Program.cs"
    with tempfile.TemporaryDirectory(prefix="native-pq-", dir=args.out.parent) as temp:
        work = Path(temp).resolve()
        build = work / "build"
        fixture = work / "data"
        build.mkdir()
        fixture.mkdir()
        for path in originals:
            text = path.read_text(encoding="utf-8-sig")
            if args.single_read:
                text = single_read_reader(path.name, text)
                (build / path.name).write_text(text, encoding="utf-8")
            else:
                shutil.copyfile(path, build / path.name)
        shutil.copyfile(HERE / "NativeManifestRelay.cs", build / "NativeManifestRelay.cs")
        adapted = insert_relay(main.read_text(encoding="utf-8-sig"), args.single_read)
        (build / main.name).write_text(adapted, encoding="utf-8")
        config = build / "NuGet.Config"
        config.write_text("<configuration><packageSources><clear /></packageSources></configuration>", encoding="utf-8")
        env = dict(os.environ, DOTNET_CLI_HOME=str(work / "dotnet-home"),
                   DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_NOLOGO="1",
                   VSEC_PQ_PYTHON=sys.executable, VSEC_PQ_RELAY=str(HERE / "native_relay.py"))
        subprocess.run(["dotnet", "build", "--nologo", "-v", "quiet", "-c", "Release",
                        f"-p:RestoreConfigFile={config}"], cwd=build, env=env, check=True, timeout=120)
        binary = build / "bin/Release/net8.0" / originals[-1].with_suffix(".dll").name
        outcome = subprocess.run(["dotnet", str(binary), str(fixture), *map(str, sizes)],
                                 stdout=subprocess.PIPE, text=True, encoding="utf-8", env=env, check=True, timeout=900)
    report = json.loads(outcome.stdout)
    for scale in report["scales"]:
        if scale["status"] != "measured":
            continue
        arm = scale["arms"]["VsecUnit"]
        hits = sum(case["status"] == "ok" for case in arm["cases"])
        meter = arm["manifest_workload"]
        assert meter["releases"] == hits and meter["token_operations"] == hits * 2 and meter["denied"] == 0
        reader_bytes = sum(c["protected_source_bytes"] for c in arm["cases"])
        if args.single_read:
            assert meter["manifest_ciphertext_read_bytes"] == 0
            assert meter["manifest_ciphertext_received_bytes"] == reader_bytes
        else:
            assert meter["manifest_ciphertext_read_bytes"] == reader_bytes
    report["source_sha256"] = {p.relative_to(args.native_reference).as_posix(): sha256(p.read_bytes()).hexdigest()
                               for p in [main, *originals]}
    report["adapted_program_sha256"] = sha256(adapted.encode()).hexdigest()
    report["single_read"] = args.single_read
    report.update(state)
    report["manifest_scope"] = "Predeclared workload projection objects and key-audit objects, not a full-scale wrap census."
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
