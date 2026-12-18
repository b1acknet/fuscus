#!/usr/bin/python3
"""Build a type-2 AppImage with the matching Debian root and static writer."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

arch, root, package, runtime, writer, target = sys.argv[1:]
root = Path(root).resolve()
target = Path(target).resolve()
triplet, loader = {
    "amd64": ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
    "i386": ("i386-linux-gnu", "ld-linux.so.2"),
    "arm64": ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
}[arch]
if subprocess.check_output(["dpkg-deb","-f",package,"Architecture"],text=True).strip()!=arch:
    raise SystemExit("Package architecture does not match the AppImage")
def check_elf(path):
    with open(path,"rb") as stream:
        header=stream.read(20)
    if len(header)!=20 or header[:4]!=b"\x7fELF" or header[5:7]!=b"\x01\x01":
        raise SystemExit(f"Unsupported ELF file: {path}")
    abi=(header[4],int.from_bytes(header[18:20],"little"))
    if abi!={"amd64":(2,62),"arm64":(2,183),"i386":(1,3)}[arch]:
        raise SystemExit(f"Architecture mismatch for {arch}: {path}")

def from_root(path):
    # Absolute symlinks in a foreign Debian root refer to that root.
    for _ in range(40):
        if not path.is_symlink():
            if not path.resolve().is_relative_to(root):
                raise SystemExit(f"File outside Debian root: {path}")
            return path
        link=path.readlink()
        path=root/link.relative_to("/") if link.is_absolute() else path.parent/link
    raise SystemExit(f"Too many symbolic links: {path}")

for binary in (runtime,writer):
    check_elf(binary)
if "INTERP" in subprocess.check_output(["readelf","-l",writer],text=True,env={**os.environ,"LC_ALL":"C"}):
    raise SystemExit("AppImage writer must be statically linked")
tmp = tempfile.TemporaryDirectory()
# Embed the matching runtime in a static launcher so that double-clicking
# works without a FUSE device. The ELF section table still ends at SquashFS.
launcher=Path(tmp.name)/"launcher"
shutil.copyfile(runtime,Path(tmp.name)/"runtime.bin")
compiler=os.environ.get("FUSCUS_APPIMAGE_CC",triplet+"-gcc")
subprocess.run([compiler,"-static","-Os","-s",Path(__file__).resolve().with_name("appimage-launch.c"),
                "-o",launcher],cwd=tmp.name,check=True)
check_elf(launcher)
with launcher.open("r+b") as stream:
    stream.seek(8)
    stream.write(b"AI\x02")
app = Path(tmp.name)/"Fuscus.AppDir"
subprocess.run(["dpkg-deb","-x",package,app],check=True)
shutil.copy2(writer, app/"usr/lib/fuscus/writer")
(app/"usr/lib/fuscus/writer").chmod(0o755)
shutil.copy2(app/"usr/share/applications/fuscus.desktop",app/"fuscus.desktop")
shutil.copy2(app/"usr/share/icons/hicolor/256x256/apps/rufus.png",app/"rufus.png")
lib = root/"usr/lib"/triplet
for folder in ["lib","libexec","tools"]:
    (app/folder).mkdir()

def script(file, body):
    file.write_text("#!/bin/sh\nset -eu\n"+body)
    file.chmod(0o755)

bins=[app/"usr/bin/fuscus",app/"usr/lib/fuscus/fuscus-syslinux"]
script(app/"tools/fuscus-syslinux", f'''D="${{FUSCUS_APPDIR:-}}"
if [ -z "$D" ]; then
    D=$(dirname "$(dirname "$(readlink -f "$0")")")
fi
exec "$D/lib/{loader}" --library-path "$D/lib" "$D/usr/lib/fuscus/fuscus-syslinux" "$@"
''')
module=Path("usr/lib/syslinux/modules/bios/ldlinux.c32")
if (root/module).is_file():
    (app/module).parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(root/module,app/module)
for name in ["platforms","imageformats","tls","networkinformation","xcbglintegrations","platforminputcontexts","wayland-shell-integration","wayland-decoration-client","wayland-graphics-integration-client"]:
    for plugin in (lib/"qt6/plugins"/name).glob("*.so"):
        dest=app/"plugins"/name/plugin.name
        dest.parent.mkdir(exist_ok=True,parents=True)
        shutil.copy2(from_root(plugin),dest)
        bins.append(dest)
if not any((app/"plugins/platforms"/name).is_file() for name in ("libqxcb.so","libqwayland.so")):
    raise SystemExit("Missing Qt 6 X11 or Wayland platform plugin")

for tool in ["curl","sfdisk","mkfs.fat","fsck.fat","mkfs.ntfs","ntfscp","ntfscat","mkfs.ext2","mkfs.ext3","mkfs.ext4",
             "mkfs.exfat","mkudffs","ntfscluster","mcopy","mdir","mmd","mdel","7z","wimlib-imagex","gzip","bzip2","xz","zstd","qemu-img"]:
    places=["usr/lib/7zip"] if tool=="7z" else ["usr/sbin","usr/bin"]
    src=next((p for where in places if (p:=from_root(root/where/tool)).is_file()),None)
    if src is None:
        if tool=="7z":
            raise SystemExit("Missing 7zip executable in usr/lib/7zip")
        print("host utility:",tool)
        continue
    dest=app/"libexec"/tool
    shutil.copy2(src,dest)
    bins.append(dest)
    script(app/"tools"/tool, f'''D="$FUSCUS_APPDIR"
exec "$D/lib/{loader}" --library-path "$D/lib" --argv0 "$D/libexec/{tool}" "$D/libexec/{tool}" "$@"
''')
shutil.copy2(from_root(root/"usr/lib/7zip/7z.so"),app/"libexec/7z.so")
bins.append(app/"libexec/7z.so")
shutil.copy2(from_root(lib/loader),app/"lib"/loader)
check_elf(app/"lib"/loader)
needed=subprocess.check_output(["readelf","-d",app/"usr/bin/fuscus"],text=True)
if "libQt6WebEngineWidgets.so" in needed:
    search=[lib/"qt6",root/"usr/lib/qt6",root/"usr/share/qt6"]
    process=next((path/"libexec/QtWebEngineProcess" for path in search
                  if (path/"libexec/QtWebEngineProcess").is_file()),None)
    if process is None:
        raise SystemExit("Qt WebEngine is linked but its process executable is missing")
    process_dest=app/"libexec/QtWebEngineProcess"
    shutil.copy2(from_root(process),process_dest)
    bins.append(process_dest)
    script(app/"tools/QtWebEngineProcess", f'''D="$FUSCUS_APPDIR"
exec "$D/lib/{loader}" --library-path "$D/lib" "$D/libexec/QtWebEngineProcess" "$@"
''')
    for folder in ("resources","translations/qtwebengine_locales"):
        source=next((path/folder for path in search if (path/folder).is_dir()),None)
        if source is None:
            raise SystemExit(f"Qt WebEngine data missing: {folder}")
        shutil.copytree(source,app/"qt6"/folder)


seen={loader}
while bins:
    src=bins.pop()
    check_elf(src)
    output=subprocess.check_output(["readelf","-d",src],text=True,env={**os.environ,"LC_ALL":"C"})
    for name in re.findall(r"NEEDED.*?\[(.+?)\]",output):
        if name in seen:
            continue
        seen.add(name)
        dest=app/"lib"/name
        if Path(name).name!=name:
            raise SystemExit(f"Expected a library name in {src}: {name}")
        source=from_root(lib/name)
        if name=="libpxbackend-1.0.so" and not source.is_file():
            source=from_root(lib/"libproxy"/name)
        if not source.is_file():
            raise SystemExit(f"Missing {arch} dependency {name} of {src.name}")
        shutil.copy2(source,dest)
        bins.append(dest)
for doc in (root/"usr/share/doc").glob("*/copyright"):
    if doc.is_file():
        dest=app/"usr/share/doc"/doc.parent.name/"copyright"
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(doc,dest)
script(app/"AppRun", f'''D=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export FUSCUS_APPDIR="$D" QT_PLUGIN_PATH="$D/plugins"
if [ -x "$D/tools/QtWebEngineProcess" ]; then
    export QTWEBENGINEPROCESS_PATH="$D/tools/QtWebEngineProcess"
    export QTWEBENGINE_RESOURCES_PATH="$D/qt6/resources"
    export QTWEBENGINE_LOCALES_PATH="$D/qt6/translations/qtwebengine_locales"
fi
if [ -z "${{QT_QPA_PLATFORM:-}}" ] && [ -n "${{DISPLAY:-}}" ] && [ -f "$D/plugins/platforms/libqxcb.so" ]; then export QT_QPA_PLATFORM=xcb; fi
exec "$D/lib/{loader}" --library-path "$D/lib" "$D/usr/bin/fuscus" "$@"
''')
squash=Path(tmp.name)/"root.squashfs"
subprocess.run(["mksquashfs",app,squash,"-root-owned","-noappend","-comp","zstd","-processors","1","-mem","256M","-no-progress"],check=True)
with target.open("wb") as out:
    for src in [launcher,squash]:
        with open(src,"rb") as part:
            shutil.copyfileobj(part,out)
target.chmod(0o755)
